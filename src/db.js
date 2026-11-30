import pg from 'pg';
const {Pool}=pg;
export const pool=new Pool({
  connectionString:process.env.DATABASE_URL,
  ssl:process.env.DATABASE_URL?.includes('localhost')?false:{rejectUnauthorized:false}
});
export async function migrate(){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS users(
  id BIGSERIAL PRIMARY KEY,name VARCHAR(100) NOT NULL,phone VARCHAR(25) NOT NULL UNIQUE,
  email VARCHAR(254) NOT NULL UNIQUE,password_hash TEXT NOT NULL,
  role VARCHAR(10) NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
  status VARCHAR(12) NOT NULL DEFAULT 'active' CHECK(status IN ('active','blocked')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS sessions(
  id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
 CREATE TABLE IF NOT EXISTS tasks(
  id BIGSERIAL PRIMARY KEY,title VARCHAR(160) NOT NULL,description TEXT NOT NULL DEFAULT '',
  task_url TEXT,reward NUMERIC(12,2) NOT NULL CHECK(reward>=0),
  status VARCHAR(12) NOT NULL DEFAULT 'active' CHECK(status IN ('active','paused')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS submissions(
  id BIGSERIAL PRIMARY KEY,task_id BIGINT NOT NULL REFERENCES tasks(id),
  user_id BIGINT NOT NULL REFERENCES users(id),proof TEXT NOT NULL,
  status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  reviewed_by BIGINT REFERENCES users(id),reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE UNIQUE INDEX IF NOT EXISTS one_pending_submission_per_task_user
  ON submissions(task_id,user_id) WHERE status='pending';
 CREATE TABLE IF NOT EXISTS wallet_ledger(
  id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),
  amount NUMERIC(12,2) NOT NULL CHECK(amount<>0),kind VARCHAR(30) NOT NULL,
  reference_type VARCHAR(30) NOT NULL,reference_id BIGINT,
  note TEXT NOT NULL DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(reference_type,reference_id,kind));
 CREATE INDEX IF NOT EXISTS wallet_user_idx ON wallet_ledger(user_id,created_at DESC);
 CREATE TABLE IF NOT EXISTS deposits(
  id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),
  amount NUMERIC(12,2) NOT NULL CHECK(amount>=10),
  method VARCHAR(10) NOT NULL CHECK(method IN ('bKash','Nagad','Rocket')),
  sender_number VARCHAR(25) NOT NULL,
  transaction_ref VARCHAR(100) NOT NULL,
  status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  admin_note TEXT NOT NULL DEFAULT '',reviewed_by BIGINT REFERENCES users(id),
  reviewed_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE INDEX IF NOT EXISTS deposits_user_idx ON deposits(user_id,created_at DESC);
 CREATE TABLE IF NOT EXISTS withdrawals(
  id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),
  amount NUMERIC(12,2) NOT NULL CHECK(amount>0),
  method VARCHAR(10) NOT NULL CHECK(method IN ('bKash','Nagad','Rocket')),
  account_number VARCHAR(25) NOT NULL,
  status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','paid')),
  admin_note TEXT NOT NULL DEFAULT '',reviewed_by BIGINT REFERENCES users(id),
  reviewed_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 `);
}
