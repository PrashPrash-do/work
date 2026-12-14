// Beginner mode: no database server to install. Data is kept in the ./data folder on your computer.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

module.exports = async function localDatabase(dir = path.join(__dirname, 'data')) {
  const { PGlite } = await import('@electric-sql/pglite');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'secret');
  if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  const pg = new PGlite(path.join(dir, 'db'));
  await pg.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  return {
    secret: fs.readFileSync(file, 'utf8'),
    query: async (sql, params) => {
      const r = await pg.query(sql, params);
      return { rows: r.rows, rowCount: r.affectedRows || r.rows.length };
    },
    end: () => pg.close(),
  };
};
