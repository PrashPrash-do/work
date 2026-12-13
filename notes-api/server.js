const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const createApp = require('./app');

const db = new Pool({ connectionString: process.env.DATABASE_URL });
db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => {
    const port = process.env.PORT || 3000;
    createApp(db, process.env.JWT_SECRET).listen(port, () => console.log(`http://localhost:${port}`));
  })
  .catch((e) => { console.error(e.message); process.exit(1); });
