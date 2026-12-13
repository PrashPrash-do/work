const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');

const scrypt = promisify(crypto.scrypt);

async function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return `${salt}:${(await scrypt(password, salt, 64)).toString('hex')}`;
}
async function checkPassword(password, stored) {
  const again = await hashPassword(password, stored.split(':')[0]);
  return crypto.timingSafeEqual(Buffer.from(again), Buffer.from(stored));
}

module.exports = function createApp(db, secret, { loginLimit = 10 } = {}) {
  if (!secret || secret.length < 32) throw new Error('JWT_SECRET must be at least 32 characters');
  const app = express();
  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(express.json({ limit: '10kb' }));
  app.use(express.static(path.join(__dirname, 'public')));

  const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: loginLimit });
  const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);
  const credentials = (body) => {
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body?.password === 'string' ? body.password : '';
    return /^\S+@\S+\.\S+$/.test(email) && email.length <= 200 && password.length >= 8 && password.length <= 100
      ? { email, password } : null;
  };
  const token = (user) => jwt.sign({ sub: String(user.id) }, secret, { algorithm: 'HS256', expiresIn: '1h' });

  app.post('/api/register', limiter, wrap(async (req, res) => {
    const c = credentials(req.body);
    if (!c) return res.status(400).json({ error: 'Use a valid email and a password of 8 to 100 characters.' });
    const { rows } = await db.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
      [c.email, await hashPassword(c.password)]);
    if (!rows[0]) return res.status(409).json({ error: 'Could not register with that email.' });
    res.status(201).json({ token: token(rows[0]) });
  }));

  app.post('/api/login', limiter, wrap(async (req, res) => {
    const c = credentials(req.body);
    const user = c && (await db.query('SELECT * FROM users WHERE email = $1', [c.email])).rows[0];
    if (!user || !(await checkPassword(c.password, user.password_hash))) {
      return res.status(401).json({ error: 'Wrong email or password.' });
    }
    res.json({ token: token(user) });
  }));

  // The role is read from the database on every request, never trusted from the token.
  const auth = wrap(async (req, res) => {
    let id;
    try {
      id = jwt.verify((req.headers.authorization || '').replace(/^Bearer /, ''), secret, { algorithms: ['HS256'] }).sub;
    } catch { return res.status(401).json({ error: 'Please log in.' }); }
    req.user = (await db.query('SELECT id, email, role FROM users WHERE id = $1', [id])).rows[0];
    if (!req.user) return res.status(401).json({ error: 'Please log in.' });
    req.next();
  });
  const signedIn = (req, res, next) => { req.next = next; auth(req, res, next); };

  app.get('/api/notes', signedIn, wrap(async (req, res) => {
    res.json((await db.query('SELECT id, body, created_at FROM notes WHERE user_id = $1 ORDER BY id DESC', [req.user.id])).rows);
  }));
  app.post('/api/notes', signedIn, wrap(async (req, res) => {
    const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
    if (!body || body.length > 2000) return res.status(400).json({ error: 'A note needs 1 to 2000 characters.' });
    const { rows } = await db.query('INSERT INTO notes (user_id, body) VALUES ($1, $2) RETURNING id, body', [req.user.id, body]);
    res.status(201).json(rows[0]);
  }));
  app.delete('/api/notes/:id', signedIn, wrap(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1 || id > 2147483647) return res.status(404).end();
    const { rowCount } = await db.query('DELETE FROM notes WHERE id = $1 AND user_id = $2', [id, req.user.id]);
    res.status(rowCount ? 204 : 404).end();
  }));
  app.get('/api/admin/users', signedIn, wrap(async (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only.' });
    res.json((await db.query('SELECT id, email, role FROM users ORDER BY id')).rows);
  }));

  app.use((err, req, res, next) => {
    console.error(err.message);
    res.status(err.status || 500).json({ error: 'Something went wrong.' });
  });
  return app;
};
