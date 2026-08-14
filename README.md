# SkillConnect — Real Working Full-Stack Website

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env`.
3. Set a strong `JWT_SECRET`.
4. For real online payments, add your Razorpay test/live `RZP_KEY_ID` and `RZP_KEY_SECRET`.
5. Run `npm install`.
6. Run `npm start`.
7. Open `http://localhost:3000`.

## Included backend
- Real registration/login with bcrypt password hashing
- JWT authentication
- Persistent JSON database via lowdb
- Customer projects
- Customer support/problems
- Professional discovery API
- Messaging API scoped to projects
- Secure media uploads with size/type validation
- Razorpay order creation + server-side signature verification
- No card/CVV/UPI PIN storage

## Production
Use a managed database/object storage for scale and configure HTTPS, a real domain, secure secrets, rate limiting/WAF, email verification, password reset, moderation, backups, and production payment webhooks before launch.
