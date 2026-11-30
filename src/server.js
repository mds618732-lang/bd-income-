import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {z} from 'zod';
import {pool,migrate} from './db.js';

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Trust proxy
app.set('trust proxy', 1);

const secret = process.env.JWT_SECRET;

if (!secret || secret.length < 32) {
  throw new Error('JWT_SECRET must be at least 32 characters');
}

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'20kb'}));
app.use(cookieParser());

app.use('/api', rateLimit({
  windowMs:15*60*1000,
  limit:150,
  standardHeaders:true,
  legacyHeaders:false
}));

app.use('/api/auth', rateLimit({
  windowMs:15*60*1000,
  limit:25,
  standardHeaders:true,
  legacyHeaders:false
}));

const cookieOptions = {
  httpOnly:true,
  sameSite:'strict',
  secure:process.env.COOKIE_SECURE === 'true',
  path:'/'
};

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const fail = (res,status,error) => res.status(status).json({error});

async function issue(res,user) {
  const token = jwt.sign(
    {sub:String(user.id)},
    secret,
    {expiresIn:'7d'}
  );

  await pool.query(
    "INSERT INTO sessions(user_id,token_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '7 days')",
    [user.id,sha(token)]
  );

  res.cookie('bdip_session',token,{
    ...cookieOptions,
    maxAge:7*86400000
  });
}

async function auth(req,res,next) {
  try {
    const token = req.cookies.bdip_session;

    if (!token) return fail(res,401,'লগইন প্রয়োজন');

    const payload = jwt.verify(token,secret);

    const {rows} = await pool.query(`
      SELECT u.id,u.name,u.phone,u.email,u.role,u.status
      FROM users u
      JOIN sessions s ON s.user_id=u.id
      WHERE u.id=$1
      AND s.token_hash=$2
      AND s.expires_at>NOW()
    `,[payload.sub,sha(token)]);

    if (!rows[0] || rows[0].status !== 'active') {
      return fail(res,401,'সেশন নেই অথবা অ্যাকাউন্ট ব্লক');
    }

    req.user = rows[0];
    next();

  } catch {
    return fail(res,401,'সেশন মেয়াদোত্তীর্ণ; আবার লগইন করুন');
  }
}

const admin = (req,res,next) =>
  req.user?.role === 'admin'
    ? next()
    : fail(res,403,'Admin অনুমতি প্রয়োজন');

// Register validation
const registerSchema = z.object({
  name:z.string().trim().min(2).max(100),
  phone:z.string().trim().regex(/^\+?[0-9]{8,15}$/),
  email:z.string().trim().email().max(254),
  password:z.string().min(8).max(72)
});

// Register
app.post('/api/auth/register',async(req,res)=>{
  const p = registerSchema.safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'নাম, ফোন, ইমেইল ও কমপক্ষে ৮ অক্ষরের পাসওয়ার্ড দিন');
  }

  try {
    const {name,phone,email,password} = p.data;
    const hash = await bcrypt.hash(password,12);

    const {rows} = await pool.query(
      'INSERT INTO users(name,phone,email,password_hash) VALUES($1,$2,$3,$4) RETURNING id,name,phone,email,role,status',
      [name,phone,email,hash]
    );

    await issue(res,rows[0]);

    res.status(201).json({user:rows[0]});

  } catch(e) {
    if (e.code === '23505') {
      return fail(res,409,'এই ফোন বা ইমেইলে অ্যাকাউন্ট আছে');
    }

    console.error(e);
    fail(res,500,'অ্যাকাউন্ট তৈরি হয়নি');
  }
});

// Login
app.post('/api/auth/login',async(req,res)=>{
  const p = z.object({
    identifier:z.string().trim().min(3).max(254),
    password:z.string().min(1).max(72)
  }).safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'ফোন/ইমেইল ও পাসওয়ার্ড দিন');
  }

  try {
    const {rows} = await pool.query(
      'SELECT id,name,phone,email,role,status,password_hash FROM users WHERE lower(email)=lower($1) OR phone=$1',
      [p.data.identifier]
    );

    const u = rows[0];

    if (!u || !(await bcrypt.compare(p.data.password,u.password_hash))) {
      return fail(res,401,'তথ্য সঠিক নয়');
    }

    if (u.status !== 'active') {
      return fail(res,403,'অ্যাকাউন্ট ব্লক করা হয়েছে');
    }

    const user = {
      id:u.id,
      name:u.name,
      phone:u.phone,
      email:u.email,
      role:u.role,
      status:u.status
    };

    await issue(res,user);
    res.json({user});

  } catch(e) {
    console.error(e);
    fail(res,500,'লগইন করা যায়নি');
  }
});

// Current user
app.get('/api/auth/me',auth,(req,res)=>{
  res.json({user:req.user});
});

// Logout
app.post('/api/auth/logout',auth,async(req,res)=>{
  await pool.query(
    'DELETE FROM sessions WHERE token_hash=$1',
    [sha(req.cookies.bdip_session)]
  );

  res.clearCookie('bdip_session',cookieOptions);
  res.json({ok:true});
});

// Wallet
app.get('/api/wallet',auth,async(req,res)=>{
  const {rows} = await pool.query(
    `SELECT COALESCE(SUM(amount),0)::numeric(12,2) AS balance
     FROM wallet_ledger WHERE user_id=$1`,
    [req.user.id]
  );

  res.json({balance:rows[0].balance});
});

// History
app.get('/api/history',auth,async(req,res)=>{
  const {rows} = await pool.query(
    `SELECT id,amount,kind,note,created_at
     FROM wallet_ledger
     WHERE user_id=$1 ORDER BY id DESC LIMIT 100`,
    [req.user.id]
  );

  const w = await pool.query(
    `SELECT id,amount,method,status,created_at
     FROM withdrawals
     WHERE user_id=$1 ORDER BY id DESC LIMIT 50`,
    [req.user.id]
  );

  const d = await pool.query(
    `SELECT id,amount,method,status,transaction_ref,created_at
     FROM deposits
     WHERE user_id=$1 ORDER BY id DESC LIMIT 50`,
    [req.user.id]
  );

  res.json({
    ledger:rows,
    withdrawals:w.rows,
    deposits:d.rows
  });
});

// Tasks
app.get('/api/tasks',auth,async(req,res)=>{
  const {rows} = await pool.query(`
    SELECT t.id,t.title,t.description,t.task_url,t.reward,
    EXISTS(
      SELECT 1 FROM submissions s
      WHERE s.task_id=t.id AND s.user_id=$1
    ) AS submitted
    FROM tasks t
    WHERE t.status='active'
    ORDER BY t.id DESC
  `,[req.user.id]);

  res.json({tasks:rows});
});

// Submit task
app.post('/api/tasks/:id/submit',auth,async(req,res)=>{
  const p = z.object({
    proof:z.string().trim().min(3).max(2000)
  }).safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'কাজের প্রমাণ বা বিবরণ লিখুন');
  }

  try {
    const t = await pool.query(
      "SELECT id FROM tasks WHERE id=$1 AND status='active'",
      [req.params.id]
    );

    if (!t.rowCount) {
      return fail(res,404,'কাজটি পাওয়া যায়নি বা বন্ধ');
    }

    const {rows} = await pool.query(
      'INSERT INTO submissions(task_id,user_id,proof) VALUES($1,$2,$3) RETURNING id,status',
      [req.params.id,req.user.id,p.data.proof]
    );

    res.status(201).json({
      submission:rows[0],
      message:'জমা হয়েছে; যাচাইয়ের পর অনুমোদিত হলে আয় যোগ হবে'
    });

  } catch(e) {
    if (e.code === '23505') {
      return fail(res,409,'এই কাজের জমা ইতিমধ্যে অপেক্ষমাণ');
    }

    console.error(e);
    fail(res,500,'জমা দেওয়া যায়নি');
  }
});

// Deposit
app.post('/api/deposits',auth,async(req,res)=>{
  const p = z.object({
    amount:z.coerce.number().min(10).max(100000),
    method:z.enum(['bKash','Nagad','Rocket']),
    sender_number:z.string().trim().regex(/^[0-9]{10,16}$/),
    transaction_ref:z.string().trim().min(4).max(100)
  }).safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'কমপক্ষে ১০ টাকা, সঠিক পেমেন্ট পদ্ধতি, প্রেরকের নম্বর ও Transaction ID দিন');
  }

  try {
    const {rows} = await pool.query(`
      INSERT INTO deposits(user_id,amount,method,sender_number,transaction_ref)
      VALUES($1,$2,$3,$4,$5)
      RETURNING id,status,amount,method,created_at
    `,[
      req.user.id,
      p.data.amount,
      p.data.method,
      p.data.sender_number,
      p.data.transaction_ref
    ]);

    res.status(201).json({
      deposit:rows[0],
      message:'আবেদন জমা হয়েছে। টাকা পাওয়ার পর অ্যাডমিন যাচাই করে ব্যালেন্স যোগ করবেন।'
    });

  } catch(e) {
    console.error(e);
    fail(res,500,'Add Money অনুরোধ জমা হয়নি');
  }
});

// Withdrawal
app.post('/api/withdrawals',auth,async(req,res)=>{
  const p = z.object({
    amount:z.coerce.number().min(100).max(2500),
    method:z.enum(['bKash','Nagad','Rocket']),
    account_number:z.string().trim().regex(/^[0-9]{10,16}$/)
  }).safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'উত্তোলনের পরিমাণ ১০০–২,৫০০ টাকা হতে হবে; সঠিক পেমেন্ট পদ্ধতি ও নম্বর দিন');
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    await client.query(
      'SELECT id FROM users WHERE id=$1 FOR UPDATE',
      [req.user.id]
    );

    const bal = await client.query(
      'SELECT COALESCE(SUM(amount),0)::numeric AS balance FROM wallet_ledger WHERE user_id=$1',
      [req.user.id]
    );

    const pending = await client.query(
      "SELECT id FROM withdrawals WHERE user_id=$1 AND status='pending' FOR UPDATE",
      [req.user.id]
    );

    if (pending.rowCount) {
      await client.query('ROLLBACK');
      return fail(res,409,'আগের উত্তোলন অনুরোধ নিষ্পত্তি হওয়া পর্যন্ত অপেক্ষা করুন');
    }

    const daily = await client.query(`
      SELECT id FROM withdrawals
      WHERE user_id=$1
      AND (created_at AT TIME ZONE 'Asia/Dhaka')::date =
          (NOW() AT TIME ZONE 'Asia/Dhaka')::date
      LIMIT 1
    `,[req.user.id]);

    if (daily.rowCount) {
      await client.query('ROLLBACK');
      return fail(res,409,'আজকের উত্তোলন অনুরোধ ইতিমধ্যে জমা হয়েছে। আগামীকাল আবার চেষ্টা করুন');
    }

    if (Number(bal.rows[0].balance) < p.data.amount) {
      await client.query('ROLLBACK');
      return fail(res,400,'ওয়ালেটে পর্যাপ্ত অনুমোদিত ব্যালেন্স নেই');
    }

    const {rows} = await client.query(`
      INSERT INTO withdrawals(user_id,amount,method,account_number)
      VALUES($1,$2,$3,$4)
      RETURNING id,status,amount,method,account_number,created_at
    `,[
      req.user.id,
      p.data.amount,
      p.data.method,
      p.data.account_number
    ]);

    await client.query('COMMIT');

    res.status(201).json({
      withdrawal:rows[0],
      message:'অনুরোধ জমা হয়েছে। সাধারণত ৩ ঘণ্টার মধ্যে প্রক্রিয়া করার চেষ্টা করা হবে; এটি নিশ্চিত সময় নয়।'
    });

  } catch(e) {
    await client.query('ROLLBACK');
    console.error(e);
    fail(res,500,'অনুরোধ জমা হয়নি');

  } finally {
    client.release();
  }
});

// Admin tasks
app.get('/api/admin/tasks',auth,admin,async(req,res)=>{
  const {rows} = await pool.query(
    'SELECT * FROM tasks ORDER BY id DESC'
  );

  res.json({tasks:rows});
});

app.post('/api/admin/tasks',auth,admin,async(req,res)=>{
  const p = z.object({
    title:z.string().trim().min(2).max(160),
    description:z.string().max(4000).default(''),
    task_url:z.string().url().optional().or(z.literal('')),
    reward:z.coerce.number().min(0).max(100000)
  }).safeParse(req.body);

  if (!p.success) {
    return fail(res,400,'টাস্কের তথ্য সঠিক নয়');
  }

  const {rows} = await pool.query(`
    INSERT INTO tasks(title,description,task_url,reward)
    VALUES($1,$2,$3,$4) RETURNING *
  `,[
    p.data.title,
    p.data.description,
    p.data.task_url || null,
    p.data.reward
  ]);

  res.status(201).json({task:rows[0]});
});

// Update task
app.patch('/api/admin/tasks/:id',auth,admin,async(req,res)=>{
  const status = req.body.status;

  if (!['active','paused'].includes(status)) {
    return fail(res,400,'status active অথবা paused হতে হবে');
  }

  const {rows} = await pool.query(
    'UPDATE tasks SET status=$1 WHERE id=$2 RETURNING *',
    [status,req.params.id]
  );

  if (!rows[0]) {
    return fail(res,404,'টাস্ক পাওয়া যায়নি');
  }

  res.json({task:rows[0]});
});

// Admin submissions
app.get('/api/admin/submissions',auth,admin,async(req,res)=>{
  const {rows} = await pool.query(`
    SELECT s.*,u.name,u.phone,t.title,t.reward
    FROM submissions s
    JOIN users u ON u.id=s.user_id
    JOIN tasks t ON t.id=s.task_id
    ORDER BY s.id DESC LIMIT 300
  `);

  res.json({submissions:rows});
});

// Review submissions
app.post('/api/admin/submissions/:id/review',auth,admin,async(req,res)=>{
  const decision = req.body.decision;

  if (!['approved','rejected'].includes(decision)) {
    return fail(res,400,'approved অথবা rejected দিন');
  }

  const c = await pool.connect();

  try {
    await c.query('BEGIN');

    const q = await c.query(`
      SELECT s.*,t.reward
      FROM submissions s
      JOIN tasks t ON t.id=s.task_id
      WHERE s.id=$1
      FOR UPDATE OF s
    `,[req.params.id]);

    const s = q.rows[0];

    if (!s) {
      await c.query('ROLLBACK');
      return fail(res,404,'সাবমিশন নেই');
    }

    if (s.status !== 'pending') {
      await c.query('ROLLBACK');
      return fail(res,409,'এটি আগে যাচাই হয়েছে');
    }

    await c.query(
      'UPDATE submissions SET status=$1,reviewed_by=$2,reviewed_at=NOW() WHERE id=$3',
      [decision,req.user.id,s.id]
    );

    if (decision === 'approved') {
      await c.query(`
        INSERT INTO wallet_ledger(user_id,amount,kind,reference_type,reference_id,note)
        VALUES($1,$2,'task_reward','submission',$3,'অ্যাডমিন অনুমোদিত কাজের পুরস্কার')
      `,[s.user_id,s.reward,s.id]);
    }

    await c.query('COMMIT');

    res.json({
      ok:true,
      status:decision,
      credited:decision === 'approved' ? s.reward : 0
    });

  } catch(e) {
    await c.query('ROLLBACK');
    console.error(e);
    fail(res,500,'যাচাই সম্পন্ন হয়নি');

  } finally {
    c.release();
  }
});

// Admin deposits
app.get('/api/admin/deposits',auth,admin,async(req,res)=>{
  const {rows} = await pool.query(`
    SELECT d.*,u.name,u.phone AS user_phone
    FROM deposits d
    JOIN users u ON u.id=d.user_id
    ORDER BY d.id DESC LIMIT 300
  `);

  res.json({deposits:rows});
});

// Review deposits
app.post('/api/admin/deposits/:id/review',auth,admin,async(req,res)=>{
  const decision = req.body.decision;
  const note = String(req.body.note || '').slice(0,500);

  if (!['approved','rejected'].includes(decision)) {
    return fail(res,400,'approved অথবা rejected দিন');
  }

  const c = await pool.connect();

  try {
    await c.query('BEGIN');

    const q = await c.query(
      'SELECT * FROM deposits WHERE id=$1 FOR UPDATE',
      [req.params.id]
    );

    const d = q.rows[0];

    if (!d) {
      await c.query('ROLLBACK');
      return fail(res,404,'Add Money আবেদন পাওয়া যায়নি');
    }

    if (d.status !== 'pending') {
      await c.query('ROLLBACK');
      return fail(res,409,'আবেদনটি আগে নিষ্পত্তি হয়েছে');
    }

    if (decision === 'approved') {
      await c.query(`
        INSERT INTO wallet_ledger(user_id,amount,kind,reference_type,reference_id,note)
        VALUES($1,$2,'deposit','deposit',$3,'অ্যাডমিন টাকা পাওয়ার পর Add Money অনুমোদন করেছেন')
      `,[d.user_id,d.amount,d.id]);
    }

    await c.query(`
      UPDATE deposits
      SET status=$1,admin_note=$2,reviewed_by=$3,reviewed_at=NOW()
      WHERE id=$4
    `,[decision,note,req.user.id,d.id]);

    await c.query('COMMIT');

    res.json({
      ok:true,
      status:decision,
      credited:decision === 'approved' ? d.amount : 0
    });

  } catch(e) {
    await c.query('ROLLBACK');
    console.error(e);
    fail(res,500,'Add Money যাচাই সম্পন্ন হয়নি');

  } finally {
    c.release();
  }
});

// Admin withdrawals
app.get('/api/admin/withdrawals',auth,admin,async(req,res)=>{
  const {rows} = await pool.query(`
    SELECT w.*,u.name,u.phone AS user_phone
    FROM withdrawals w
    JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC LIMIT 300
  `);

  res.json({withdrawals:rows});
});

// Review withdrawals
app.post('/api/admin/withdrawals/:id/review',auth,admin,async(req,res)=>{
  const decision = req.body.decision;
  const note = String(req.body.note || '').slice(0,500);

  if (!['paid','rejected'].includes(decision)) {
    return fail(res,400,'decision paid অথবা rejected দিন');
  }

  const c = await pool.connect();

  try {
    await c.query('BEGIN');

    const q = await c.query(
      'SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',
      [req.params.id]
    );

    const w = q.rows[0];

    if (!w) {
      await c.query('ROLLBACK');
      return fail(res,404,'অনুরোধ পাওয়া যায়নি');
    }

    if (w.status !== 'pending') {
      await c.query('ROLLBACK');
      return fail(res,409,'অনুরোধটি আগে নিষ্পত্তি হয়েছে');
    }

    if (decision === 'paid') {
      const b = await c.query(
        'SELECT COALESCE(SUM(amount),0)::numeric AS balance FROM wallet_ledger WHERE user_id=$1',
        [w.user_id]
      );

      if (Number(b.rows[0].balance) < Number(w.amount)) {
        await c.query('ROLLBACK');
        return fail(res,409,'বর্তমান ব্যালেন্স কম; টাকা পাঠানো হয়নি');
      }

      await c.query(`
        INSERT INTO wallet_ledger(user_id,amount,kind,reference_type,reference_id,note)
        VALUES($1,$2,'withdrawal','withdrawal',$3,'অ্যাডমিন ম্যানুয়ালি পেমেন্ট সম্পন্ন করেছেন')
      `,[w.user_id,-w.amount,w.id]);
    }

    await c.query(`
      UPDATE withdrawals
      SET status=$1,admin_note=$2,reviewed_by=$3,reviewed_at=NOW()
      WHERE id=$4
    `,[decision,note,req.user.id,w.id]);

    await c.query('COMMIT');

    res.json({
      ok:true,
      status:decision,
      message:decision === 'paid'
        ? 'অ্যাডমিন পেমেন্ট সম্পন্ন হিসেবে চিহ্নিত করেছেন'
        : 'অনুরোধ বাতিল হয়েছে'
    });

  } catch(e) {
    await c.query('ROLLBACK');
    console.error(e);
    fail(res,500,'অনুরোধ নিষ্পত্তি হয়নি');

  } finally {
    c.release();
  }
});

// Admin users
app.get('/api/admin/users',auth,admin,async(req,res)=>{
  const {rows} = await pool.query(
    'SELECT id,name,phone,email,role,status,created_at FROM users ORDER BY created_at DESC LIMIT 500'
  );

  res.json({users:rows});
});

// Static files
app.use(express.static(path.join(__dirname,'../public')));

app.get('*',(req,res)=>{
  res.sendFile(path.join(__dirname,'../public/index.html'));
});

// Database migration
await migrate();

// Create initial admin
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const email = process.env.ADMIN_EMAIL.toLowerCase();

  const exists = await pool.query(
    'SELECT id FROM users WHERE email=$1',
    [email]
  );

  if (!exists.rowCount) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD,12);

    await pool.query(
      "INSERT INTO users(name,phone,email,password_hash,role) VALUES('Administrator','ADMIN-INITIAL',$1,$2,'admin')",
      [email,hash]
    );
  }
}

// Start server
app.listen(
  Number(process.env.PORT || 3000),
  ()=>console.log(`BD INCOME POINT running on port ${process.env.PORT || 3000}`)
);
