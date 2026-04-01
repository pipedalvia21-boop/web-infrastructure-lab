const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const cookieParser = require('cookie-parser');
const path = require('path');

const app = express();
const PORT = 5002;
const INSTANCE = 'backend-node-2';

app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: ['http://localhost:8080', 'null'], credentials: true }));

// Rate limiter
const store = new Map();
function rateLimit(req, res, next) {
  const ip = req.ip;
  const now = Date.now();
  const hits = (store.get(ip) || []).filter(t => now - t < 60000);
  if (hits.length >= 30) return res.status(429).json({ error: 'Rate limit exceeded' });
  hits.push(now);
  store.set(ip, hits);
  next();
}

// WAF
function waf(req, res, next) {
  const data = JSON.stringify(req.body) + req.url;
  const blocked = [/<script/i, /javascript:/i, /UNION.*SELECT/i, /DROP.*TABLE/i];
  for (const p of blocked) {
    if (p.test(data)) {
      console.log(`[WAF] Blocked: ${p} from ${req.ip}`);
      return res.status(403).json({ error: 'Blocked by WAF', reason: p.toString() });
    }
  }
  next();
}

// Logging
app.use((req, res, next) => {
  const start = Date.now();
  console.log(`[REQ] ${req.method} ${req.path} from ${req.ip}`);
  res.on('finish', () => {
    console.log(`[RES] ${res.statusCode} | ${Date.now()-start}ms | instance: ${INSTANCE}`);
  });
  next();
});

app.use(waf);

// DB
const db = new Database(path.join(__dirname, '../database/db.sqlite3'));

function sanitize(text) {
  return String(text).replace(/<[^>]*>/g, '').trim().substring(0, 2000);
}

function requireAuth(req, res, next) {
  const user = req.cookies?.session;
  if (!user) return res.status(401).json({ error: 'Authentication required' });
  const row = db.prepare('SELECT * FROM users WHERE username=?').get(user);
  if (!row) return res.status(401).json({ error: 'Invalid session' });
  req.user = row;
  next();
}

// Routes
app.get('/', (req, res) => res.json({ status: 'online', instance: INSTANCE }));

app.post('/api/register', rateLimit, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.length < 3 || password.length < 6)
    return res.status(400).json({ error: 'Username min 3 chars, password min 6' });
  const hashed = bcrypt.hashSync(password, 10);
  try {
    db.prepare('INSERT INTO users (username, password) VALUES (?,?)').run(sanitize(username), hashed);
    res.status(201).json({ message: 'Account created' });
  } catch {
    res.status(409).json({ error: 'Username already taken' });
  }
});

app.post('/api/login', rateLimit, (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(sanitize(username));
  if (user && bcrypt.compareSync(password, user.password)) {
    res.cookie('session', user.username, { httpOnly: true, sameSite: 'lax', maxAge: 86400000 });
    return res.json({ message: 'Login successful', user: { username: user.username } });
  }
  res.status(401).json({ error: 'Invalid credentials' });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('session');
  res.json({ message: 'Logged out' });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: { username: req.user.username } });
});

app.get('/api/posts', rateLimit, (req, res) => {
  const posts = db.prepare('SELECT * FROM posts ORDER BY created_at DESC').all();
  res.json({ posts });
});

app.post('/api/posts', requireAuth, rateLimit, (req, res) => {
  const { title, content } = req.body;
  if (!title || !content) return res.status(400).json({ error: 'Title and content required' });
  db.prepare('INSERT INTO posts (title, content, author) VALUES (?,?,?)')
    .run(sanitize(title), sanitize(content), req.user.username);
  res.status(201).json({ message: 'Post created' });
});

app.get('/api/stats', (req, res) => {
  const users = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  const posts = db.prepare('SELECT COUNT(*) as c FROM posts').get().c;
  res.json({ users, posts, waf_status: 'active', rate_limit: '30 req/60s', instance: INSTANCE });
});

app.listen(PORT, () => console.log(`[SERVER] ${INSTANCE} running on port ${PORT}`));
