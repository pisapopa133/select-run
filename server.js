const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const initSqlJs = require('sql.js');

const app = express();
const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN || '';
const ADMIN_USERNAME = 'pisapopa133';
const DB_PATH = path.join(__dirname, 'game.db');

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let SQL = null;
let db = null;

function saveDb() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

function queryAll(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function queryOne(sql, params = []) {
  const rows = queryAll(sql, params);
  return rows.length ? rows[0] : null;
}

function runSql(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.run(params);
  stmt.free();
  saveDb();
}

function verifyInitData(initData) {
  if (!initData || !BOT_TOKEN) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');

  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(BOT_TOKEN)
    .digest();

  const computedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  if (computedHash !== hash) return null;

  const userRaw = params.get('user');
  if (!userRaw) return null;
  try {
    return JSON.parse(userRaw);
  } catch {
    return null;
  }
}

function getOrCreateUser(tgUser) {
  const tgId = String(tgUser.id);
  const username = (tgUser.username || '').toLowerCase();
  const firstName = tgUser.first_name || 'Player';
  const isAdmin = username === ADMIN_USERNAME ? 1 : 0;

  let user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  if (!user) {
    runSql(
      'INSERT INTO users (tg_id, username, first_name, best_score, is_admin) VALUES (?, ?, ?, 0, ?)',
      [tgId, username, firstName, isAdmin]
    );
    user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  } else {
    runSql(
      'UPDATE users SET username = ?, first_name = ?, is_admin = ? WHERE tg_id = ?',
      [username, firstName, isAdmin, tgId]
    );
    user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  }
  return user;
}

app.post('/api/auth', (req, res) => {
  const userData = verifyInitData(req.body?.initData);
  if (!userData) {
    return res.status(401).json({ error: 'Invalid Telegram initData' });
  }
  const user = getOrCreateUser(userData);
  res.json({
    uid: user.id,
    username: user.username,
    first_name: user.first_name,
    best_score: user.best_score,
    is_admin: Boolean(user.is_admin),
  });
});

app.post('/api/score', (req, res) => {
  const userData = verifyInitData(req.body?.initData);
  if (!userData) {
    return res.status(401).json({ error: 'Invalid Telegram initData' });
  }
  const score = Number(req.body?.score);
  if (!Number.isFinite(score) || score < 0) {
    return res.status(400).json({ error: 'Invalid score' });
  }
  const user = getOrCreateUser(userData);
  const newBest = Math.max(user.best_score, Math.floor(score));
  runSql('UPDATE users SET best_score = ? WHERE id = ?', [newBest, user.id]);
  res.json({ uid: user.id, best_score: newBest });
});

app.get('/api/leaderboard', (req, res) => {
  const rows = queryAll(
    'SELECT id AS uid, first_name, username, best_score FROM users WHERE is_admin = 0 ORDER BY best_score DESC, id ASC LIMIT 50'
  );
  res.json({ leaderboard: rows });
});

app.post('/api/admin/users', (req, res) => {
  const userData = verifyInitData(req.body?.initData);
  if (!userData || (userData.username || '').toLowerCase() !== ADMIN_USERNAME) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const users = queryAll('SELECT id AS uid, tg_id, username, first_name, best_score, is_admin FROM users ORDER BY id ASC');
  res.json({ users });
});

async function start() {
  SQL = await initSqlJs();
  db = fs.existsSync(DB_PATH)
    ? new SQL.Database(fs.readFileSync(DB_PATH))
    : new SQL.Database();

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tg_id TEXT UNIQUE NOT NULL,
      username TEXT DEFAULT '',
      first_name TEXT DEFAULT '',
      best_score INTEGER DEFAULT 0,
      is_admin INTEGER DEFAULT 0
    );
  `);
  saveDb();

  app.listen(PORT, () => {
    console.log(`Server listening on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
