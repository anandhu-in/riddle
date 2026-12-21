require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-super-secret-key-in-production';
if (!process.env.JWT_SECRET) {
  console.warn('WARNING: JWT_SECRET not set. Set it in Render environment variables.');
}

// ===== FLAGS (ONLY ON SERVER) =====
const FLAGS = {
  "riddl3{W4tch_Th3_B4ck}": 100,
  "riddl3{wayne_dev_portal_pwned}": 150,
  "riddle{r3v3rs3_fl4sh_p4r4d0x}": 200,
  "riddl3{Th3_D1dly_Br4t}": 250,
  "riddl3{batcave_xk4m7p2q9r3w8z}": 300
};

// Database
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// Middleware
app.use(cors());
app.use(express.json());
// NOTE: express.static(__dirname) removed - it exposed server.js and other files.

// ===== Init DB =====
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      team VARCHAR(100) UNIQUE NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      score INTEGER DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS solved (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      points INTEGER NOT NULL,
      UNIQUE(user_id, points)
    );
  `);
  console.log('Database ready');
}

// ===== Auth Middleware =====
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    const token = header.split(' ')[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// ===== Admin Middleware =====
function adminOnly(req, res, next) {
  const key = process.env.ADMIN_KEY;
  if (!key || req.headers['x-admin-key'] !== key) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
}

// ===== Routes =====

// Register
app.post('/api/register', async (req, res) => {
  try {
    const { team, email, password } = req.body;
    if (!team || !email || !password) {
      return res.status(400).json({ error: 'All fields required' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      'INSERT INTO users (team, email, password_hash) VALUES ($1, $2, $3)',
      [team.trim(), email.trim().toLowerCase(), hash]
    );
    res.json({ message: 'Team registered successfully' });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ error: 'Team name or email already exists' });
    }
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { team, password } = req.body;
    if (!team || !password) {
      return res.status(400).json({ error: 'Team and password required' });
    }
    const result = await pool.query('SELECT * FROM users WHERE team = $1', [team.trim()]);
    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid team or password' });
    }

    const token = jwt.sign({ id: user.id, team: user.team }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, team: user.team, score: user.score });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get current user + solved flags
app.get('/api/me', auth, async (req, res) => {
  try {
    const userRes = await pool.query('SELECT team, score FROM users WHERE id = $1', [req.user.id]);
    if (!userRes.rows.length) {
      return res.status(401).json({ error: 'User no longer exists' });
    }
    const solvedRes = await pool.query('SELECT points FROM solved WHERE user_id = $1', [req.user.id]);

    res.json({
      team: userRes.rows[0].team,
      score: userRes.rows[0].score,
      solved: solvedRes.rows.map(r => r.points)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Submit flag
app.post('/api/submit', auth, async (req, res) => {
  try {
    const { flag } = req.body;
    if (!flag) return res.status(400).json({ error: 'Flag required' });

    const points = FLAGS[flag.trim()];
    if (!points) {
      return res.status(400).json({ error: 'Incorrect flag' });
    }

    const check = await pool.query(
      'SELECT id FROM solved WHERE user_id = $1 AND points = $2',
      [req.user.id, points]
    );
    if (check.rows.length > 0) {
      return res.status(400).json({ error: 'Flag already submitted' });
    }

    await pool.query('INSERT INTO solved (user_id, points) VALUES ($1, $2)', [req.user.id, points]);
    await pool.query('UPDATE users SET score = score + $1 WHERE id = $2', [points, req.user.id]);

    const newScore = await pool.query('SELECT score FROM users WHERE id = $1', [req.user.id]);

    res.json({
      message: `Correct! +${points} points`,
      points,
      score: newScore.rows[0].score
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Scoreboard
app.get('/api/scoreboard', async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT u.team, u.score, COUNT(s.id)::int AS flags
      FROM users u
      LEFT JOIN solved s ON u.id = s.user_id
      GROUP BY u.id, u.team, u.score, u.created_at
  ORDER BY u.score DESC, MAX(s.id) ASC NULLS LAST, u.created_at ASC
    `);
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ===== ADMIN (protected by ADMIN_KEY env var) =====

// List all users
app.get('/api/admin/users', adminOnly, async (req, res) => {
  try {
    const r = await pool.query('SELECT id, team, email, score, created_at FROM users ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Delete a user by team name or id:  DELETE /api/admin/delete-user?team=NAME  or  ?id=5
app.delete('/api/admin/delete-user', adminOnly, async (req, res) => {
  try {
    const { team, id } = req.query;
    let r;
    if (id) {
      r = await pool.query('DELETE FROM users WHERE id = $1 RETURNING id, team', [id]);
    } else if (team) {
      r = await pool.query('DELETE FROM users WHERE team = $1 RETURNING id, team', [team]);
    } else {
      return res.status(400).json({ error: 'Provide team or id' });
    }
    res.json({ deleted: r.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Fallback to frontend
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Start
initDB().then(() => {
  app.listen(PORT, () => console.log(`Riddle CTF running on port ${PORT}`));
});
