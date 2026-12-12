# Self-Hosted Multi-App Email OTP & Password Auth Server

A lightweight, **zero-dependency, \$0-cost** Node.js authentication module supporting:
- **Sign-Up** with salted `scrypt` password storage + Email OTP verification
- **2-Step Sign-In** (Email/Username + Password -> generates & emails 6-digit OTP -> user enters OTP to complete sign-in)
- **Forgot Password** (Email OTP verification -> set new password & revoke old sessions)
- **Forgot Email** (Recover masked email hint + inbox reminder via username or phone number)
- **Passwordless OTP** (Email, SMS, WhatsApp)
- **Multi-App Ready** with Shared SSO or Isolated user pools, JWT access tokens, and rotating refresh tokens.

---

## \$0-Cost Real Email Setup

Copy `.env.example` to `.env` and choose either free provider:

### Option A: Gmail SMTP (Free — ~500 emails/day, no domain needed)
1. Enable **2-Step Verification** on your Google account.
2. Create a 16-character App Password at https://myaccount.google.com/apppasswords.
3. Add to `.env`:
```env
EMAIL_PROVIDER=gmail
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=youraddress@gmail.com
SMTP_PASS=your_16_char_app_password
SMTP_FROM=My App <youraddress@gmail.com>
```

### Option B: Brevo (Free — 300 emails/day, no domain needed)
1. Sign up free at https://www.brevo.com and create an API key.
2. Add to `.env`:
```env
EMAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-your-key
BREVO_SENDER_EMAIL=youraddress@gmail.com
BREVO_SENDER_NAME=My App
```

### Option C: Local Dev (`console`, default)
Leave `EMAIL_PROVIDER=console` — OTP codes print directly in your terminal with zero configuration.

---

## Quick Start

```bash
# 1. Copy environment config (optional for local dev)
cp .env.example .env

# 2. Start the server
npm start

# 3. Run automated tests
npm test
```

Open **http://localhost:4100/** to test Sign-In (Password + Email OTP), Sign-Up, Forgot Password, Forgot Email, and Passwordless OTP.

---

## JavaScript SDK Usage (`sdk/otp-auth-client.js`)

```js
import { OtpAuthClient } from './sdk/otp-auth-client.js';

const auth = new OtpAuthClient({
  baseUrl: 'http://localhost:4100',
  appKey: 'demo_app_key_change_me',
});

// 1. Sign Up (stores scrypt-hashed password & emails verification OTP)
await auth.signUp({
  email: 'user@gmail.com',
  password: 'Password123',
  username: 'myuser', // optional, enables Forgot Email
});
await auth.verifySignUp({ email: 'user@gmail.com', otp: '123456' });

// 2. Sign In (Step 1: verify password & email OTP -> Step 2: verify OTP)
await auth.signIn({ email: 'user@gmail.com', password: 'Password123' });
const session = await auth.verifySignIn({ email: 'user@gmail.com', otp: '654321' });

// 3. Forgot Password
await auth.forgotPassword({ email: 'user@gmail.com' });
await auth.resetPassword({ email: 'user@gmail.com', otp: '789012', newPassword: 'NewPassword456' });

// 4. Forgot Email
const recovery = await auth.forgotEmail({ username: 'myuser' });
// -> { found: true, maskedEmail: 'us***@gmail.com', reminderSent: true }
```

---

## REST API Endpoints

| Method | Endpoint | Headers | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/signup` | `X-App-Key` | Register with email, password (+ optional username/phone/name) & send verification OTP |
| `POST` | `/api/v1/auth/signup/verify` | `X-App-Key` | Verify signup OTP & issue JWT + refresh token |
| `POST` | `/api/v1/auth/signin` | `X-App-Key` | Step 1: Verify email/username + password & email 6-digit OTP |
| `POST` | `/api/v1/auth/signin/verify` | `X-App-Key` | Step 2: Verify emailed OTP & complete sign-in |
| `POST` | `/api/v1/auth/password/forgot` | `X-App-Key` | Send password reset OTP to email |
| `POST` | `/api/v1/auth/password/reset` | `X-App-Key` | Verify reset OTP, update password & revoke old sessions |
| `POST` | `/api/v1/auth/password/change` | `Authorization: Bearer` | Change password while signed in |
| `POST` | `/api/v1/auth/email/forgot` | `X-App-Key` | Recover masked email hint & send reminder via username or phone |
| `POST` | `/api/v1/auth/otp/request` | `X-App-Key` | Passwordless OTP request (`email` / `sms` / `whatsapp`) |
| `POST` | `/api/v1/auth/otp/verify` | `X-App-Key` | Passwordless OTP verify |
| `POST` | `/api/v1/auth/token/refresh` | `X-App-Key` | Rotate refresh token |
| `POST` | `/api/v1/auth/logout` | `X-App-Key` | Revoke session (`allDevices` optional) |
| `GET` / `PUT` | `/api/v1/auth/me` | `Authorization: Bearer` | Read / update user profile metadata |
| `POST` | `/api/v1/auth/verify-token` | `X-App-Key` | Introspect JWT from external backend services |

---

## Going to Production
1. Set `NODE_ENV=production` and `DEV_RETURN_OTP=false` in `.env`.
2. Generate strong secrets for `JWT_SECRET`, `OTP_SECRET`, and `ADMIN_SECRET`:
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
3. Configure `EMAIL_PROVIDER=gmail` or `EMAIL_PROVIDER=brevo` in `.env`.
4. Run behind HTTPS (Cloudflare Tunnel, Render, Railway, or any VPS with Caddy/Nginx).
