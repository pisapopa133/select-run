const express = require('express');
const crypto = require('crypto');
const path = require('path');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN || '';
const ADMIN_USERNAME = 'pisapopa133';

const app = express();
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const db = new Database(path.join(__dirname, 'game.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS players (
    uid INTEGER PRIMARY KEY AUTOINCREMENT,
    tg_id TEXT UNIQUE,
    username TEXT UNIQUE COLLATE NOCASE,
    nickname TEXT NOT NULL DEFAULT 'PLAYER',
    best_score INTEGER NOT NULL DEFAULT 0,
    games_played INTEGER NOT NULL DEFAULT 0,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS run_sessions (
    token TEXT PRIMARY KEY,
    uid INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(uid) REFERENCES players(uid)
  );
`);

const nowSec = () => Math.floor(Date.now() / 1000);

// Seed reserved UIDs: UID 1 = @pisapopa133 (admin), UID 2 = @stas1cks1337
const seedPlayer = db.prepare(`
  INSERT OR IGNORE INTO players (uid, tg_id, username, nickname, best_score, games_played, is_admin, created_at, updated_at)
  VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?)
`);
const t0 = nowSec();
seedPlayer.run(1, 'reserved_1', 'pisapopa133', 'ADMIN', 1, t0, t0);
seedPlayer.run(2, 'reserved_2', 'stas1cks1337', 'STAS1CKS', 0, t0, t0);

// Cryptographic verification of Telegram WebApp initData (HMAC-SHA256)
function verifyTelegramInitData(initData) {
  if (!initData || !BOT_TOKEN) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');

  const authDate = Number(params.get('auth_date') || 0);
  if (!authDate || Math.abs(nowSec() - authDate) > 86400) return null;

  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const computedHash = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');

  const a = Buffer.from(computedHash, 'hex');
  const b = Buffer.from(hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const user = JSON.parse(params.get('user') || '{}');
    if (!user || !user.id) return null;
    return {
      tgId: String(user.id),
      username: (user.username || '').toLowerCase(),
      firstName: String(user.first_name || 'PLAYER').slice(0, 12).toUpperCase()
    };
  } catch {
    return null;
  }
}

function getOrCreatePlayer(tgUser) {
  let row = db.prepare('SELECT * FROM players WHERE tg_id = ?').get(tgUser.tgId);
  if (!row && tgUser.username) {
    row = db.prepare('SELECT * FROM players WHERE username = ?').get(tgUser.username);
    if (row) {
      db.prepare('UPDATE players SET tg_id = ?, updated_at = ? WHERE uid = ?')
        .run(tgUser.tgId, nowSec(), row.uid);
      row.tg_id = tgUser.tgId;
    }
  }
  if (!row) {
    const isAdm = tgUser.username === ADMIN_USERNAME ? 1 : 0;
    const ts = nowSec();
    const info = db.prepare(`
      INSERT INTO players (tg_id, username, nickname, best_score, games_played, is_admin, created_at, updated_at)
      VALUES (?, ?, ?, 0, 0, ?, ?, ?)
    `).run(tgUser.tgId, tgUser.username || `id${tgUser.tgId}`, tgUser.firstName || 'PLAYER', isAdm, ts, ts);
    row = db.prepare('SELECT * FROM players WHERE uid = ?').get(info.lastInsertRowid);
  }
  const isAdm = row.username && row.username.toLowerCase() === ADMIN_USERNAME ? 1 : 0;
  if (row.is_admin !== isAdm) {
    db.prepare('UPDATE players SET is_admin = ? WHERE uid = ?').run(isAdm, row.uid);
    row.is_admin = isAdm;
  }
  return row;
}

function authMiddleware(req, res, next) {
  const initData = req.header('X-Telegram-Init-Data') || '';
  const tgUser = verifyTelegramInitData(initData);
  if (!tgUser) {
    return res.status(401).json({ error: 'TELEGRAM_AUTH_REQUIRED' });
  }
  req.player = getOrCreatePlayer(tgUser);
  next();
}

function adminMiddleware(req, res, next) {
  if (!req.player || !req.player.is_admin || req.player.username.toLowerCase() !== ADMIN_USERNAME) {
    return res.status(403).json({ error: 'FORBIDDEN' });
  }
  next();
}

app.get('/api/me', authMiddleware, (req, res) => {
  const p = req.player;
  res.json({
    uid: p.uid,
    username: p.username,
    nickname: p.nickname,
    best: p.best_score,
    isAdmin: p.is_admin === 1
  });
});

app.get('/api/leaderboard', authMiddleware, (req, res) => {
  const isAdm = req.player.is_admin === 1;
  // Regular players NEVER see admin in the public Top 10; admin sees themselves + Top 10
  const rows = isAdm
    ? db.prepare('SELECT uid, username, nickname, best_score, is_admin FROM players WHERE best_score > 0 ORDER BY best_score DESC, uid ASC LIMIT 10').all()
    : db.prepare('SELECT uid, username, nickname, best_score, 0 AS is_admin FROM players WHERE best_score > 0 AND is_admin = 0 ORDER BY best_score DESC, uid ASC LIMIT 10').all();
  res.json({ top: rows });
});

app.post('/api/run/start', authMiddleware, (req, res) => {
  const nick = String(req.body.nickname || '').trim().toUpperCase().slice(0, 12);
  if (nick) {
    db.prepare('UPDATE players SET nickname = ?, updated_at = ? WHERE uid = ?')
      .run(nick, nowSec(), req.player.uid);
  }
  const token = crypto.randomBytes(24).toString('hex');
  db.prepare('INSERT INTO run_sessions (token, uid, started_at, used) VALUES (?, ?, ?, 0)')
    .run(token, req.player.uid, Date.now());
  res.json({ runToken: token });
});

app.post('/api/run/finish', authMiddleware, (req, res) => {
  const { runToken, score, dist, bonus, nickname } = req.body || {};
  const s = Math.floor(Number(score) || 0);
  const d = Math.floor(Number(dist) || 0);
  const b = Math.floor(Number(bonus) || 0);
  if (!runToken || s <= 0 || s > 999999) {
    return res.status(400).json({ error: 'INVALID_SCORE' });
  }

  const sess = db.prepare('SELECT * FROM run_sessions WHERE token = ? AND uid = ? AND used = 0')
    .get(String(runToken), req.player.uid);
  if (!sess) {
    return res.status(400).json({ error: 'INVALID_SESSION' });
  }
  db.prepare('UPDATE run_sessions SET used = 1 WHERE token = ?').run(sess.token);

  // Server-side anti-cheat: verify elapsed time & score consistency
  const elapsedSec = Math.max(0.5, (Date.now() - sess.started_at) / 1000);
  const maxPossibleDist = elapsedSec * 460 + 250;
  const maxPossibleScore = Math.floor(maxPossibleDist / 10) + Math.floor(elapsedSec * 95) + 400;
  if (d > maxPossibleDist || s > maxPossibleScore || Math.abs(s - (Math.floor(d / 10) + b)) > 15) {
    return res.status(400).json({ error: 'SCORE_REJECTED' });
  }

  const nick = String(nickname || req.player.nickname || 'PLAYER').trim().toUpperCase().slice(0, 12);
  const isNewRecord = s > req.player.best_score;
  const newBest = Math.max(req.player.best_score, s);

  db.prepare(`
    UPDATE players
    SET nickname = ?, best_score = ?, games_played = games_played + 1, updated_at = ?
    WHERE uid = ?
  `).run(nick, newBest, nowSec(), req.player.uid);

  res.json({ ok: true, best: newBest, isNewRecord });
});

// Admin-only endpoints (cryptographically locked to @pisapopa133)
app.get('/api/admin/players', authMiddleware, adminMiddleware, (req, res) => {
  const players = db.prepare(`
    SELECT uid, username, nickname, best_score, games_played, is_admin, created_at, updated_at
    FROM players ORDER BY uid ASC
  `).all();
  res.json({ players });
});

app.post('/api/admin/clear', authMiddleware, adminMiddleware, (req, res) => {
  db.prepare('UPDATE players SET best_score = 0, updated_at = ?').run(nowSec());
  res.json({ ok: true });
});

app.post('/api/admin/reset/:uid', authMiddleware, adminMiddleware, (req, res) => {
  const uid = Math.floor(Number(req.params.uid) || 0);
  if (uid <= 0) return res.status(400).json({ error: 'INVALID_UID' });
  db.prepare('UPDATE players SET best_score = 0, updated_at = ? WHERE uid = ?').run(nowSec(), uid);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Select Run server listening on :${PORT}`);
});
