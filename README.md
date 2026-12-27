# Gmail OTP Verification (Railway)

A small Express app that sends a 6-digit email OTP through your Gmail account and verifies it. OTPs expire after 5 minutes, are stored as HMAC hashes, and have a five-attempt verification limit plus request rate limits.

## Railway variables

Set these on the service in Railway (do not commit them):
- `GMAIL_USER`: your Gmail address
- `GMAIL_APP_PASSWORD`: a Google App Password (16 characters; not your normal Gmail password)
- `OTP_SECRET`: a long random secret, e.g. generate one with `openssl rand -hex 32`

Railway supplies `PORT` automatically.

## Gmail setup
1. Enable 2-Step Verification on your Google account.
2. Create an App Password in your Google Account security settings (if your account is eligible).
3. Put that app password in Railway as `GMAIL_APP_PASSWORD`. Do not share it in chat or commit it.

## Deploy
Create a Railway service from this project/repository. Railway detects Node.js and runs `npm start`.
After deployment, open the generated Railway domain. Test with an email address you control.

## Notes
This is a small demo. OTPs are held in process memory, so they are cleared on restart and are not shared across multiple replicas. For production, use Redis or a database, add CSRF/origin protections as appropriate, and integrate verification with your actual signup/login flow. Add CAPTCHA/abuse controls before exposing publicly.
