
BD INCOME POINT — Manual wallet & task review release
Included in this source package
PostgreSQL-backed registration/login and server sessions.
Admin-created tasks with a reward amount.
Users submit proof; the reward is credited only after admin approval.
Persistent wallet ledger and transaction history.
Add Money/deposit requests for bKash, Nagad and Rocket; admin verifies receipt before crediting the wallet.
Withdrawal requests for bKash, Nagad and Rocket, with ৳100 minimum, ৳2,500 maximum and one request per Dhaka calendar day.
User-facing estimate says the team will try to process within 3 hours; it is explicitly not a guarantee.
Admin review of task submissions and withdrawal requests.
Admin marks a withdrawal paid only after the money has actually been sent outside the website.
Duplicate task approvals and duplicate withdrawal settlement are guarded by database transactions and unique ledger references.
Important limits — read before publishing
This is a working development foundation, not a hosted production service and not an automatic payment gateway.
Task proof is manually reviewed. Merely opening a link/video or clicking an ad does not earn money.
No advertiser/ad-network integration is included. Use only an advertising provider that explicitly allows cash-rewarded tasks in Bangladesh.
bKash/Nagad/Rocket withdrawals are requests only. An authorized operator must verify the request and send money manually through an account they are legally allowed to operate. The site does not send money.
No automatic deposit/top-up API, referral commission, OTP/phone verification, automated task verification, or provider API keys are included. Add Money is a manual request and must be verified against the actual incoming payment before approval.
Do not display guaranteed earnings. Rewards must be funded and approved before they are promised.
A legally eligible adult/business operator must handle payment accounts, hosting contracts and real payouts. Do not collect users' PINs, OTPs, passwords or secret credentials.
Have the ledger, fraud controls, privacy policy, terms, age requirements and payment-provider permissions reviewed before accepting real users or money.
Setup
Install Node.js 20+ and PostgreSQL.
Create a PostgreSQL database.
Copy .env.example to .env and set DATABASE_URL, a random JWT_SECRET of at least 32 characters, ADMIN_EMAIL, and a strong ADMIN_PASSWORD.
Run npm install, then npm start.
Open http://localhost:3000.
For HTTPS production set COOKIE_SECURE=true. Never upload .env or share admin credentials.
