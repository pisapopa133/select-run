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
const activeRuns = new Map();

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

function getInitDataFromReq(req) {
  return (
    req.get('X-Telegram-Init-Data') ||
    req.body?.initData ||
    req.query?.initData ||
    ''
  );
}

function getOrCreateUser(tgUser, nicknameOverride = '') {
  const tgId = String(tgUser.id);
  const username = (tgUser.username || '').toLowerCase();
  const firstName = tgUser.first_name || 'Player';
  const cleanNick = String(nicknameOverride || '').trim().slice(0, 12);
  const isAdmin = username === ADMIN_USERNAME ? 1 : 0;

  let user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  if (!user) {
    const initialNick = cleanNick || firstName;
    runSql(
      'INSERT INTO users (tg_id, username, first_name, nickname, best_score, is_admin) VALUES (?, ?, ?, ?, 0, ?)',
      [tgId, username, firstName, initialNick, isAdmin]
    );
    user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  } else {
    const nextNick = cleanNick || user.nickname || firstName;
    runSql(
      'UPDATE users SET username = ?, first_name = ?, nickname = ?, is_admin = ? WHERE tg_id = ?',
      [username, firstName, nextNick, isAdmin, tgId]
    );
    user = queryOne('SELECT * FROM users WHERE tg_id = ?', [tgId]);
  }
  return user;
}

function requireAuth(req, res, next) {
  const initData = getInitDataFromReq(req);
  const userData = verifyInitData(initData);
  if (!userData) {
    return res.status(401).json({ error: 'Invalid Telegram initData' });
  }
  req.tgUser = userData;
  req.user = getOrCreateUser(userData);
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || !req.user.is_admin || (req.tgUser.username || '').toLowerCase() !== ADMIN_USERNAME) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
}

app.get('/api/me', requireAuth, (req, res) => {
  const u = req.user;
  res.json({
    uid: u.id,
    username: u.username,
    nickname: u.nickname || u.first_name || 'Player',
    best: u.best_score | 0,
    isAdmin: Boolean(u.is_admin),
  });
});

app.post('/api/auth', (req, res) => {
  const userData = verifyInitData(getInitDataFromReq(req));
  if (!userData) {
    return res.status(401).json({ error: 'Invalid Telegram initData' });
  }
  const user = getOrCreateUser(userData, req.body?.nickname);
  res.json({
    uid: user.id,
    username: user.username,
    nickname: user.nickname || user.first_name,
    best: user.best_score | 0,
    isAdmin: Boolean(user.is_admin),
    is_admin: Boolean(user.is_admin),
  });
});

app.post('/api/run/start', requireAuth, (req, res) => {
  const nick = String(req.body?.nickname || '').trim().slice(0, 12);
  if (nick) {
    runSql('UPDATE users SET nickname = ? WHERE id = ?', [nick, req.user.id]);
  }
  const runToken = crypto.randomBytes(16).toString('hex');
  activeRuns.set(runToken, {
    uid: req.user.id,
    startedAt: Date.now(),
  });
  res.json({ runToken });
});

app.post('/api/run/finish', requireAuth, (req, res) => {
  const { runToken, score, nickname } = req.body || {};
  const runInfo = runToken ? activeRuns.get(runToken) : null;
  if (!runInfo || runInfo.uid !== req.user.id) {
    return res.status(400).json({ error: 'Invalid runToken' });
  }
  activeRuns.delete(runToken);

  const numericScore = Number(score);
  if (!Number.isFinite(numericScore) || numericScore < 0) {
    return res.status(400).json({ error: 'Invalid score' });
  }
  const finalScore = Math.floor(numericScore);
  const prevBest = req.user.best_score | 0;
  const isNewRecord = finalScore > prevBest ? 1 : 0;
  const newBest = Math.max(prevBest, finalScore);

  const cleanNick = String(nickname || '').trim().slice(0, 12);
  if (cleanNick) {
    runSql('UPDATE users SET best_score = ?, nickname = ? WHERE id = ?', [newBest, cleanNick, req.user.id]);
  } else {
    runSql('UPDATE users SET best_score = ? WHERE id = ?', [newBest, req.user.id]);
  }

  res.json({
    uid: req.user.id,
    best: newBest,
    isNewRecord: Boolean(isNewRecord),
  });
});

app.post('/api/score', requireAuth, (req, res) => {
  const score = Number(req.body?.score);
  if (!Number.isFinite(score) || score < 0) {
    return res.status(400).json({ error: 'Invalid score' });
  }
  const newBest = Math.max(req.user.best_score | 0, Math.floor(score));
  runSql('UPDATE users SET best_score = ? WHERE id = ?', [newBest, req.user.id]);
  res.json({ uid: req.user.id, best_score: newBest });
});

app.get('/api/leaderboard', (req, res) => {
  const rows = queryAll(
    'SELECT id AS uid, nickname, first_name, username, best_score, is_admin FROM users WHERE is_admin = 0 ORDER BY best_score DESC, id ASC LIMIT 50'
  );
  const top = rows.map((r) => ({
    uid: r.uid,
    nickname: r.nickname || r.first_name || r.username || 'PLAYER',
    username: r.username,
    best_score: r.best_score | 0,
    is_admin: Boolean(r.is_admin),
  }));
  res.json({ top, leaderboard: top });
});

app.get('/api/admin/players', requireAuth, requireAdmin, (req, res) => {
  const players = queryAll(
    'SELECT id AS uid, tg_id, username, first_name, nickname, best_score, is_admin FROM users ORDER BY id ASC'
  );
  res.json({ players });
});

app.post('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const users = queryAll(
    'SELECT id AS uid, tg_id, username, first_name, nickname, best_score, is_admin FROM users ORDER BY id ASC'
  );
  res.json({ users });
});

app.post('/api/admin/reset/:uid', requireAuth, requireAdmin, (req, res) => {
  const uid = Number(req.params.uid);
  if (!Number.isInteger(uid) || uid <= 0) {
    return res.status(400).json({ error: 'Invalid uid' });
  }
  runSql('UPDATE users SET best_score = 0 WHERE id = ?', [uid]);
  res.json({ ok: true, uid });
});

app.post('/api/admin/clear', requireAuth, requireAdmin, (req, res) => {
  runSql('UPDATE users SET best_score = 0');
  res.json({ ok: true });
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
      nickname TEXT DEFAULT '',
      best_score INTEGER DEFAULT 0,
      is_admin INTEGER DEFAULT 0
    );
  `);

  const cols = queryAll('PRAGMA table_info(users)');
  if (!cols.some((c) => c.name === 'nickname')) {
    db.run("ALTER TABLE users ADD COLUMN nickname TEXT DEFAULT ''");
  }
  saveDb();

  app.listen(PORT, () => {
    console.log(`Server listening on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
