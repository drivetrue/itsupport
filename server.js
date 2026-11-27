import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { DatabaseSync } from 'node:sqlite';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import path from 'path';
import fs from 'fs';

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-production';
const BCRYPT_SALT = 10;

fs.mkdirSync('./data', { recursive: true });

// --- Database (native node:sqlite, Node 22+) ---
const db = new DatabaseSync('./data/database.sqlite');
db.exec('PRAGMA journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer',
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS tickets (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'medium',
  requester_id TEXT NOT NULL,
  assigned_to TEXT,
  created_at TEXT DEFAULT (datetime('now')),
  updated_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (requester_id) REFERENCES users(id),
  FOREIGN KEY (assigned_to) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS comments (
  id TEXT PRIMARY KEY,
  ticket_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (ticket_id) REFERENCES tickets(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);
`);

if (db.prepare('SELECT COUNT(*) AS c FROM users').get().c === 0) {
  const ins = db.prepare('INSERT INTO users (id,name,email,password,role) VALUES (?,?,?,?,?)');
  ins.run(uuidv4(), 'Admin', 'admin@local', bcrypt.hashSync('admin123', BCRYPT_SALT), 'admin');
  ins.run(uuidv4(), 'Agent', 'agent@local', bcrypt.hashSync('agent123', BCRYPT_SALT), 'agent');
  ins.run(uuidv4(), 'Customer', 'customer@local', bcrypt.hashSync('customer123', BCRYPT_SALT), 'customer');
}

// --- Middleware ---
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.set('view engine', 'ejs');
app.set('views', path.join(process.cwd(), 'views'));
app.use('/static', express.static(path.join(process.cwd(), 'public')));

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function authMiddleware(req, res, next) {
  const bearer = req.headers['authorization']?.split(' ')[1];
  const token = bearer || parseCookies(req).token;
  if (!token) {
    if (req.path.startsWith('/api')) return res.status(401).json({ error: 'Login diperlukan' });
    return res.redirect('/login');
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    if (req.path.startsWith('/api')) return res.status(401).json({ error: 'Sesi tidak valid' });
    res.redirect('/login');
  }
}

function roleMiddleware(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Akses ditolak' });
    next();
  };
}

// --- Login (browser) ---
app.get('/login', (req, res) => res.render('login', { error: null }));
app.post('/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.render('login', { error: 'Email atau password salah' });
  }
  const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '8h' });
  res.setHeader('Set-Cookie', `token=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800`);
  res.redirect('/');
});
app.get('/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'token=; Path=/; HttpOnly; Max-Age=0');
  res.redirect('/login');
});

// --- JSON API ---
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: 'Email atau password salah' });
  }
  const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

app.post('/api/auth/register', authMiddleware, roleMiddleware('admin'), (req, res) => {
  const { name, email, password, role } = req.body;
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    return res.status(400).json({ error: 'Email sudah terdaftar' });
  }
  const id = uuidv4();
  db.prepare('INSERT INTO users (id,name,email,password,role) VALUES (?,?,?,?,?)')
    .run(id, name, email, bcrypt.hashSync(password, BCRYPT_SALT), role || 'customer');
  res.status(201).json({ id, name, email, role: role || 'customer' });
});

app.get('/api/tickets', authMiddleware, (req, res) => {
  const { status } = req.query;
  let sql = 'SELECT t.*, u.name AS requester_name, a.name AS assignee_name FROM tickets t LEFT JOIN users u ON t.requester_id=u.id LEFT JOIN users a ON t.assigned_to=a.id WHERE 1=1';
  const params = [];
  if (status) { sql += ' AND t.status=?'; params.push(status); }
  if (req.user.role === 'customer') { sql += ' AND t.requester_id=?'; params.push(req.user.id); }
  sql += ' ORDER BY t.created_at DESC';
  res.json(db.prepare(sql).all(...params));
});

app.post('/api/tickets', authMiddleware, (req, res) => {
  const { title, description, priority } = req.body;
  if (!title || !description) return res.status(400).json({ error: 'Judul dan deskripsi wajib' });
  const id = uuidv4();
  db.prepare('INSERT INTO tickets (id,title,description,priority,requester_id) VALUES (?,?,?,?,?)')
    .run(id, title, description, priority || 'medium', req.user.id);
  res.status(201).json(db.prepare('SELECT * FROM tickets WHERE id=?').get(id));
});

app.get('/api/tickets/:id', authMiddleware, (req, res) => {
  const ticket = db.prepare('SELECT t.*, u.name AS requester_name, a.name AS assignee_name FROM tickets t LEFT JOIN users u ON t.requester_id=u.id LEFT JOIN users a ON t.assigned_to=a.id WHERE t.id=?').get(req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Tiket tidak ditemukan' });
  const comments = db.prepare('SELECT c.*, u.name AS user_name FROM comments c JOIN users u ON c.user_id=u.id WHERE c.ticket_id=? ORDER BY c.created_at').all(req.params.id);
  res.json({ ticket, comments });
});

app.patch('/api/tickets/:id/status', authMiddleware, roleMiddleware('admin', 'agent'), (req, res) => {
  const { status } = req.body;
  if (!['open', 'in-progress', 'resolved', 'closed'].includes(status)) return res.status(400).json({ error: 'Status tidak valid' });
  if (!db.prepare('SELECT id FROM tickets WHERE id=?').get(req.params.id)) return res.status(404).json({ error: 'Tiket tidak ditemukan' });
  db.prepare('UPDATE tickets SET status=?, updated_at=datetime("now") WHERE id=?').run(status, req.params.id);
  res.json({ status });
});

app.post('/api/tickets/:id/comments', authMiddleware, (req, res) => {
  const { body } = req.body;
  if (!body) return res.status(400).json({ error: 'Komentar wajib' });
  if (!db.prepare('SELECT id FROM tickets WHERE id=?').get(req.params.id)) return res.status(404).json({ error: 'Tiket tidak ditemukan' });
  const id = uuidv4();
  db.prepare('INSERT INTO comments (id,ticket_id,user_id,body) VALUES (?,?,?,?)').run(id, req.params.id, req.user.id, body);
  res.status(201).json(db.prepare('SELECT c.*, u.name AS user_name FROM comments c JOIN users u ON c.user_id=u.id WHERE c.id=?').get(id));
});

// --- Web views ---
app.get('/', authMiddleware, (req, res) => {
  const statusFilter = req.query.status || 'all';
  let sql = 'SELECT t.*, u.name AS requester_name, a.name AS assignee_name FROM tickets t LEFT JOIN users u ON t.requester_id=u.id LEFT JOIN users a ON t.assigned_to=a.id WHERE 1=1';
  const params = [];
  if (statusFilter !== 'all') { sql += ' AND t.status=?'; params.push(statusFilter); }
  if (req.user.role === 'customer') { sql += ' AND t.requester_id=?'; params.push(req.user.id); }
  sql += ' ORDER BY t.created_at DESC';
  res.render('dashboard', { user: req.user, tickets: db.prepare(sql).all(...params), statusFilter });
});

app.get('/tickets/new', authMiddleware, (req, res) => res.render('new-ticket', { user: req.user }));
app.post('/tickets/new', authMiddleware, (req, res) => {
  const { title, description, priority } = req.body;
  if (title && description) {
    db.prepare('INSERT INTO tickets (id,title,description,priority,requester_id) VALUES (?,?,?,?,?)')
      .run(uuidv4(), title, description, priority || 'medium', req.user.id);
  }
  res.redirect('/');
});
app.get('/tickets/:id/view', authMiddleware, (req, res) => {
  const ticket = db.prepare('SELECT t.*, u.name AS requester_name, a.name AS assignee_name FROM tickets t LEFT JOIN users u ON t.requester_id=u.id LEFT JOIN users a ON t.assigned_to=a.id WHERE t.id=?').get(req.params.id);
  if (!ticket) return res.status(404).send('Tiket tidak ditemukan');
  const comments = db.prepare('SELECT c.*, u.name AS user_name FROM comments c JOIN users u ON c.user_id=u.id WHERE c.ticket_id=? ORDER BY c.created_at').all(req.params.id);
  res.render('ticket-detail', { user: req.user, ticket, comments });
});
app.post('/tickets/:id/view', authMiddleware, (req, res) => {
  if (req.body.body) db.prepare('INSERT INTO comments (id,ticket_id,user_id,body) VALUES (?,?,?,?)').run(uuidv4(), req.params.id, req.user.id, req.body.body);
  res.redirect(`/tickets/${req.params.id}/view`);
});

app.get('/health', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

app.listen(PORT, () => console.log(`IT Ticketing berjalan di http://localhost:${PORT}`));
export default app;