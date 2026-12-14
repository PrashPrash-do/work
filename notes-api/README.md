# Secure Notes

Notes app with a REST API: scrypt password hashing, short-lived JWTs, roles checked from the database, per-user access control, parameterized SQL, rate-limited login and security headers. Node.js, Express, PostgreSQL.

    npm install
    DATABASE_URL=postgres://... JWT_SECRET=<32+ random characters> npm start
    DATABASE_URL=<throwaway database> npm test   # drops the tables first

Make yourself admin: `UPDATE users SET role = 'admin' WHERE email = 'you@example.com';`

## Beginner mode

Without `DATABASE_URL`, `npm start` keeps data in `notes-api/data/` and needs no database server:

    npm install
    npm start
