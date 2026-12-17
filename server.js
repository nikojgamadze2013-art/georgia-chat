const express = require('express'), { DatabaseSync } = require('node:sqlite'), crypto = require('crypto'), path = require('path');
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'database.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, avatar TEXT, bio TEXT DEFAULT '', created INTEGER);
CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS friends(user_id INTEGER, friend_id INTEGER, PRIMARY KEY(user_id, friend_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, from_id INTEGER, to_id INTEGER, text TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS likes(post_id INTEGER, user_id INTEGER, PRIMARY KEY(post_id, user_id));
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER, user_id INTEGER, text TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, image TEXT, created INTEGER);
`);
const app = express();
app.use(express.json({ limit: '3mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const hash = (p, s) => crypto.scryptSync(p, s, 32).toString('hex');
const wrap = f => (q, r) => { try { f(q, r); } catch (e) { r.status(400).json({ error: e.message }); } };
const err = (r, c, m) => r.status(c).json({ error: m });
function auth(q, r, n) {
  const t = (q.headers.authorization || '').replace('Bearer ', '');
  const row = db.prepare('SELECT user_id FROM tokens WHERE token=?').get(t);
  if (!row) return err(r, 401, 'გაიარეთ ავტორიზაცია');
  q.uid = row.user_id; n();
}
const login = uid => { const t = crypto.randomBytes(24).toString('hex'); db.prepare('INSERT INTO tokens VALUES(?,?)').run(t, uid); return t; };
const isFriend = (a, b) => !!db.prepare('SELECT 1 FROM friends WHERE user_id=? AND friend_id=?').get(a, b);

app.post('/api/register', wrap((q, r) => {
  const u = (q.body.username || '').trim(), p = q.body.password || '';
  if (u.length < 3 || u.length > 20) return err(r, 400, 'სახელი: 3-20 სიმბოლო');
  if (p.length < 6) return err(r, 400, 'პაროლი: მინიმუმ 6 სიმბოლო');
  if (db.prepare('SELECT 1 FROM accounts WHERE username=?').get(u)) return err(r, 400, 'ეს სახელი დაკავებულია');
  const salt = crypto.randomBytes(16).toString('hex');
  const id = db.prepare('INSERT INTO accounts(username,salt,hash,created) VALUES(?,?,?,?)').run(u, salt, hash(p, salt), Date.now()).lastInsertRowid;
  r.json({ token: login(id) });
}));
app.post('/api/login', wrap((q, r) => {
  const a = db.prepare('SELECT * FROM accounts WHERE username=?').get((q.body.username || '').trim());
  if (!a || a.hash !== hash(q.body.password || '', a.salt)) return err(r, 401, 'არასწორი სახელი ან პაროლი');
  r.json({ token: login(a.id) });
}));
app.use('/api', auth);
app.get('/api/me', (q, r) => r.json(db.prepare('SELECT id,username,avatar,bio FROM accounts WHERE id=?').get(q.uid)));
app.put('/api/me', wrap((q, r) => {
  const { avatar, bio } = q.body;
  if (avatar !== undefined) db.prepare('UPDATE accounts SET avatar=? WHERE id=?').run(String(avatar).slice(0, 400000), q.uid);
  if (bio !== undefined) db.prepare('UPDATE accounts SET bio=? WHERE id=?').run(String(bio).slice(0, 200), q.uid);
  r.json({ ok: 1 });
}));
app.post('/api/logout', (q, r) => { db.prepare('DELETE FROM tokens WHERE user_id=?').run(q.uid); r.json({ ok: 1 }); });
app.get('/api/users', (q, r) => r.json(db.prepare(
  `SELECT a.id,a.username,a.avatar,a.bio,EXISTS(SELECT 1 FROM friends f WHERE f.user_id=? AND f.friend_id=a.id) AS friend
   FROM accounts a WHERE a.id!=? AND a.username LIKE ? ORDER BY a.id DESC LIMIT 50`).all(q.uid, q.uid, '%' + (q.query.q || '') + '%')));
app.get('/api/friends', (q, r) => r.json(db.prepare(
  'SELECT a.id,a.username,a.avatar,a.bio,1 AS friend FROM friends f JOIN accounts a ON a.id=f.friend_id WHERE f.user_id=?').all(q.uid)));
app.post('/api/friends/:id', wrap((q, r) => {
  const f = +q.params.id;
  if (f === q.uid || !db.prepare('SELECT 1 FROM accounts WHERE id=?').get(f)) return err(r, 400, 'არასწორი მომხმარებელი');
  if (isFriend(q.uid, f)) db.prepare('DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)').run(q.uid, f, f, q.uid);
  else { const i = db.prepare('INSERT OR IGNORE INTO friends VALUES(?,?)'); i.run(q.uid, f); i.run(f, q.uid); }
  r.json({ friend: isFriend(q.uid, f) });
}));
app.get('/api/messages/:id', (q, r) => {
  const o = +q.params.id;
  r.json(db.prepare('SELECT id,from_id,text,created FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 100').all(q.uid, o, o, q.uid).reverse());
});
app.post('/api/messages/:id', wrap((q, r) => {
  const o = +q.params.id, t = (q.body.text || '').trim().slice(0, 1000);
  if (!t) return err(r, 400, 'ცარიელი შეტყობინება');
  if (!isFriend(q.uid, o)) return err(r, 403, 'ჯერ დაამატეთ მეგობრად');
  db.prepare('INSERT INTO messages(from_id,to_id,text,created) VALUES(?,?,?,?)').run(q.uid, o, t, Date.now());
  r.json({ ok: 1 });
}));
app.get('/api/posts', (q, r) => r.json(db.prepare(
  `SELECT p.id,p.user_id,p.text,p.image,p.created,a.username,a.avatar,
   (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
   EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked,
   (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS ccount
   FROM posts p JOIN accounts a ON a.id=p.user_id ORDER BY p.id DESC LIMIT 40`).all(q.uid)));
app.post('/api/posts/:id/like', (q, r) => {
  const id = +q.params.id;
  if (db.prepare('SELECT 1 FROM likes WHERE post_id=? AND user_id=?').get(id, q.uid)) db.prepare('DELETE FROM likes WHERE post_id=? AND user_id=?').run(id, q.uid);
  else db.prepare('INSERT INTO likes VALUES(?,?)').run(id, q.uid);
  r.json({ liked: !!db.prepare('SELECT 1 FROM likes WHERE post_id=? AND user_id=?').get(id, q.uid), count: db.prepare('SELECT COUNT(*) AS n FROM likes WHERE post_id=?').get(id).n });
});
app.get('/api/posts/:id/comments', (q, r) => r.json(db.prepare(
  'SELECT c.id,c.user_id,c.text,c.created,a.username,a.avatar FROM comments c JOIN accounts a ON a.id=c.user_id WHERE c.post_id=? ORDER BY c.id').all(+q.params.id)));
app.post('/api/posts/:id/comments', wrap((q, r) => {
  const t = (q.body.text || '').trim().slice(0, 500);
  if (!t) return err(r, 400, 'ცარიელი კომენტარი');
  db.prepare('INSERT INTO comments(post_id,user_id,text,created) VALUES(?,?,?,?)').run(+q.params.id, q.uid, t, Date.now());
  r.json({ ok: 1 });
}));
app.post('/api/posts', wrap((q, r) => {
  const t = (q.body.text || '').trim().slice(0, 1000), img = q.body.image ? String(q.body.image).slice(0, 1500000) : null;
  if (!t && !img) return err(r, 400, 'დაწერეთ რამე ან დაამატეთ ფოტო');
  db.prepare('INSERT INTO posts(user_id,text,image,created) VALUES(?,?,?,?)').run(q.uid, t, img, Date.now());
  r.json({ ok: 1 });
}));
app.delete('/api/posts/:id', (q, r) => { const d = db.prepare('DELETE FROM posts WHERE id=? AND user_id=?').run(+q.params.id, q.uid); if (d.changes) { db.prepare('DELETE FROM likes WHERE post_id=?').run(+q.params.id); db.prepare('DELETE FROM comments WHERE post_id=?').run(+q.params.id); } r.json({ ok: 1 }); });
app.listen(process.env.PORT || 3000, () => console.log('Georgian Chat გაშვებულია'));
