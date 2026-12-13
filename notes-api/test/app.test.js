const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const { Pool } = require('pg');
const createApp = require('../app');

const db = new Pool({ connectionString: process.env.DATABASE_URL });
let server, base;
before(async () => {
  await db.query('DROP TABLE IF EXISTS notes, users'); // use a throwaway database
  await db.query(fs.readFileSync(`${__dirname}/../schema.sql`, 'utf8'));
  server = createApp(db, 'x'.repeat(32), { loginLimit: 8 }).listen(0);
  base = `http://localhost:${server.address().port}/api/`;
});
after(async () => { server.close(); await db.end(); });

const call = (path, method, token, body) => fetch(base + path, {
  method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: body && JSON.stringify(body),
});

test('users only reach their own notes, admin route is protected, logins are limited', async () => {
  const signUp = async (email) => (await (await call('register', 'POST', '', { email, password: 'password123' })).json()).token;
  const a = await signUp('a@x.io');
  const b = await signUp('b@x.io');
  const note = await (await call('notes', 'POST', a, { body: 'private' })).json();
  assert.deepStrictEqual(await (await call('notes', 'GET', b)).json(), []);
  assert.strictEqual((await call(`notes/${note.id}`, 'DELETE', b)).status, 404);
  assert.strictEqual((await call('admin/users', 'GET', a)).status, 403);
  await db.query("UPDATE users SET role = 'admin' WHERE email = 'a@x.io'");
  assert.strictEqual((await call('admin/users', 'GET', a)).status, 200);
  assert.strictEqual((await call('notes', 'GET', 'bad.token')).status, 401);
  assert.strictEqual((await call('login', 'POST', '', { email: "' OR 1=1 --", password: 'password123' })).status, 401);
  const tries = [];
  for (let i = 0; i < 8; i++) tries.push((await call('login', 'POST', '', { email: 'a@x.io', password: 'wrongpass1' })).status);
  assert.ok(tries.includes(429));
});
