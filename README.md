# Apple-inspired storefront

This project includes a local Node.js server, PostgreSQL-backed contact, trade-in, and product inquiry forms, newsletter double opt-in, and email-verified accounts with password reset.

Forms share one fragment and have standalone URLs such as `/forms.html?type=contact` and `/forms.html?type=account`. On screens wider than 760px, storefront links open the selected form in a centered dialog; at 760px and below, the link opens the standalone form page instead.

## Local setup

Requirements: Node.js 20+, the local PostgreSQL service, and SMTP settings for email confirmation and account features.

1. Install packages with `npm install`.
2. Copy `.env.example` to `.env`. Keep `.env` local; it is ignored by Git.
3. Generate a session secret locally with:

   ```powershell
   node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"
   ```

   Put the result in `SESSION_SECRET` in `.env`. Do not reuse the example value.

4. Create a dedicated PostgreSQL role and database. Connect to your local PostgreSQL instance as its administrator, then run:

   ```powershell
   & 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h 127.0.0.1 -U postgres -d postgres
   ```

   Enter the administrator password at the prompt; do not put it in this command or share it in chat. If your admin role is not `postgres`, use its existing role name.

   ```sql
   CREATE ROLE apple_website_app LOGIN;
   ```

   Set its password interactively in `psql` using `\password apple_website_app`, then create the database:

   ```sql
   CREATE DATABASE apple_website OWNER apple_website_app;
   ```

   Set the resulting database name, role, and password in `PGDATABASE`, `PGUSER`, and `PGPASSWORD` in `.env`. Do not put database credentials in source code or commit `.env`. The app creates its tables at startup; the role needs permission to create tables and indexes in that database.

5. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM` in `.env` using your mail provider's TLS SMTP settings. These features deliberately return a configuration error until mail delivery is available; verification and reset links are never shown in the page or server logs.
6. Run `npm start` and open the `APP_ORIGIN` shown in `.env` (default `http://127.0.0.1:3000`).
7. Run `npm test` for the focused security and configuration tests.

The local PostgreSQL service is not enough by itself to connect: the app role and password must be configured. If the PostgreSQL administrator password is unknown, use the machine's existing PostgreSQL admin workflow; do not change `pg_hba.conf` to trust or disable authentication.

## Security notes

- Passwords use salted scrypt hashes; verification and reset tokens are random, single-use, short-lived, and stored only as SHA-256 digests.
- Login sessions are stored in PostgreSQL and use `HttpOnly`, `SameSite=Lax` cookies; cookies are `Secure` in production.
- Requests are parameterized, JSON-size limited, same-origin checked, rate limited, and served with restrictive security headers.
- Account verification, password reset, and newsletter signup use SMTP links. Newsletter emails include an unsubscribe link, and password reset invalidates existing sessions.
- Contact and product forms do not collect payment details. Product inquiry is not an order or payment flow.
- Run the local HTTP server on loopback only. A public deployment needs HTTPS, PostgreSQL TLS, a trusted TLS reverse proxy if used (`TRUST_PROXY=1`), production SMTP, a strong unique session secret, privacy/retention policies, monitoring, and regular dependency/database maintenance.
