const fs = require('fs');
const path = require('path');
const createApp = require('./app');

async function main() {
  const port = process.env.PORT || 3000;
  let db, secret = process.env.JWT_SECRET, host;
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    db = new Pool({ connectionString: process.env.DATABASE_URL });
    await db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  } else {
    db = await require('./local')();
    secret ??= db.secret;
    host = '127.0.0.1'; // only this computer can open it
  }
  createApp(db, secret).listen(port, host, () => console.log(`Secure Notes is running. Open http://localhost:${port}`));
}
main().catch((e) => { console.error(e.message); process.exit(1); });
