const $ = (id) => document.getElementById(id);
let token = ''; // kept in memory only, so a reload logs you out

async function api(path, method = 'GET', data) {
  const res = await fetch(`/api/${path}`, {
    method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: data && JSON.stringify(data),
  });
  const out = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || 'Too many tries or a server problem. Try again later.');
  return out;
}
const run = (fn) => async (e) => { e.preventDefault(); $('msg').textContent = ''; try { await fn(e); } catch (err) { $('msg').textContent = err.message; } };

async function load() {
  $('notes').replaceChildren(...(await api('notes')).map((n) => {
    const li = document.createElement('li');
    const del = Object.assign(document.createElement('button'), { textContent: 'Delete' });
    del.onclick = run(async () => { await api(`notes/${n.id}`, 'DELETE'); await load(); });
    li.append(`${n.body} `, del);
    return li;
  }));
}
$('auth').onsubmit = run(async (e) => {
  token = (await api(e.submitter.value, 'POST', { email: $('email').value, password: $('password').value })).token;
  $('auth').hidden = true; $('app').hidden = false; $('password').value = '';
  await load();
});
$('add').onsubmit = run(async () => { await api('notes', 'POST', { body: $('body').value }); $('body').value = ''; await load(); });
$('logout').onclick = () => location.reload();
