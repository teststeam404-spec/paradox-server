require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] }
});

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key-change-in-production';
const PORT = process.env.PORT || 3000;

// ─────────────────────────────────────────────
// IN-MEMORY DATABASE (works without any DB setup)
// For production, replace with Firebase/MongoDB
// ─────────────────────────────────────────────
const db = {
  users: {},      // id -> user object
  messages: [],   // last 100 messages
  bannedIPs: new Set()
};

// Default admin account
const adminId = uuidv4();
db.users[adminId] = {
  id: adminId,
  username: 'admin',
  passwordHash: bcrypt.hashSync('admin123', 10),
  role: 'admin',       // admin | mod | beta | user
  prefix: '👑',
  coins: 9999,
  beta: true,
  banned: false,
  banReason: null,
  createdAt: Date.now()
};

// ─────────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────────
const ROLES = ['user', 'beta', 'mod', 'admin'];
const ROLE_COLORS = {
  admin: '#ff4757',
  mod:   '#ffa502',
  beta:  '#7bed9f',
  user:  '#70a1ff'
};
const ROLE_PREFIXES = {
  admin: '👑',
  mod:   '🛡️',
  beta:  '✨',
  user:  ''
};

function findUserByUsername(username) {
  return Object.values(db.users).find(u => u.username.toLowerCase() === username.toLowerCase());
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    prefix: u.prefix || ROLE_PREFIXES[u.role],
    coins: u.coins,
    beta: u.beta,
    banned: u.banned,
    banReason: u.banReason,
    roleColor: ROLE_COLORS[u.role]
  };
}

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    if (!db.users[req.user.id]) return res.status(401).json({ error: 'User not found' });
    if (db.users[req.user.id].banned) return res.status(403).json({ error: 'You are banned' });
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  const u = db.users[req.user.id];
  if (!['admin', 'mod'].includes(u.role)) return res.status(403).json({ error: 'No permission' });
  next();
}

function superAdminOnly(req, res, next) {
  const u = db.users[req.user.id];
  if (u.role !== 'admin') return res.status(403).json({ error: 'Admins only' });
  next();
}

// ─────────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────────
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (username.length < 3 || username.length > 20) return res.status(400).json({ error: 'Username must be 3-20 chars' });
  if (password.length < 6) return res.status(400).json({ error: 'Password min 6 chars' });
  if (findUserByUsername(username)) return res.status(400).json({ error: 'Username taken' });

  const id = uuidv4();
  db.users[id] = {
    id,
    username,
    passwordHash: bcrypt.hashSync(password, 10),
    role: 'user',
    prefix: '',
    coins: 0,
    beta: false,
    banned: false,
    banReason: null,
    createdAt: Date.now()
  };

  const token = jwt.sign({ id }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: publicUser(db.users[id]) });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const u = findUserByUsername(username);
  if (!u) return res.status(400).json({ error: 'Invalid credentials' });
  if (!bcrypt.compareSync(password, u.passwordHash)) return res.status(400).json({ error: 'Invalid credentials' });
  if (u.banned) return res.status(403).json({ error: `You are banned. Reason: ${u.banReason || 'No reason'}` });

  const token = jwt.sign({ id: u.id }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: publicUser(u) });
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json(publicUser(db.users[req.user.id]));
});

// ─────────────────────────────────────────────
// USER LIST (for admin panel)
// ─────────────────────────────────────────────
app.get('/api/users', authMiddleware, adminOnly, (req, res) => {
  const users = Object.values(db.users).map(publicUser);
  res.json(users);
});

// ─────────────────────────────────────────────
// ADMIN ACTIONS
// ─────────────────────────────────────────────

// Ban / unban
app.post('/api/admin/ban', authMiddleware, adminOnly, (req, res) => {
  const { userId, reason } = req.body;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.role === 'admin') return res.status(403).json({ error: 'Cannot ban admin' });

  target.banned = true;
  target.banReason = reason || 'No reason provided';

  // Kick from chat
  io.emit('user_banned', { userId, username: target.username, reason: target.banReason });
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true, user: publicUser(target) });
});

app.post('/api/admin/unban', authMiddleware, adminOnly, (req, res) => {
  const { userId } = req.body;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });

  target.banned = false;
  target.banReason = null;

  io.emit('users_update', Object.values(db.users).map(publicUser));
  res.json({ success: true, user: publicUser(target) });
});

// Give / take coins
app.post('/api/admin/coins', authMiddleware, adminOnly, (req, res) => {
  const { userId, amount } = req.body;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });

  target.coins = Math.max(0, (target.coins || 0) + Number(amount));
  io.to(userId).emit('coins_update', { coins: target.coins });
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true, coins: target.coins });
});

// Set role
app.post('/api/admin/role', authMiddleware, superAdminOnly, (req, res) => {
  const { userId, role } = req.body;
  if (!ROLES.includes(role)) return res.status(400).json({ error: 'Invalid role' });
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.id === req.user.id) return res.status(400).json({ error: 'Cannot change own role' });

  target.role = role;
  if (!target.prefix || Object.values(ROLE_PREFIXES).includes(target.prefix)) {
    target.prefix = ROLE_PREFIXES[role];
  }

  io.to(userId).emit('role_update', { role, prefix: target.prefix, roleColor: ROLE_COLORS[role] });
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true, user: publicUser(target) });
});

// Set prefix
app.post('/api/admin/prefix', authMiddleware, adminOnly, (req, res) => {
  const { userId, prefix } = req.body;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });

  target.prefix = prefix || '';
  io.to(userId).emit('prefix_update', { prefix: target.prefix });
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true, prefix: target.prefix });
});

// Grant / revoke beta
app.post('/api/admin/beta', authMiddleware, adminOnly, (req, res) => {
  const { userId, grant } = req.body;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });

  target.beta = !!grant;
  if (grant && target.role === 'user') {
    target.role = 'beta';
    target.prefix = target.prefix || ROLE_PREFIXES['beta'];
  } else if (!grant && target.role === 'beta') {
    target.role = 'user';
    target.prefix = '';
  }

  io.to(userId).emit('beta_update', { beta: target.beta });
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true, user: publicUser(target) });
});

// Delete account
app.delete('/api/admin/user/:userId', authMiddleware, superAdminOnly, (req, res) => {
  const { userId } = req.params;
  const target = db.users[userId];
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.role === 'admin') return res.status(403).json({ error: 'Cannot delete admin' });

  delete db.users[userId];
  io.to(userId).emit('account_deleted');
  io.emit('users_update', Object.values(db.users).map(publicUser));

  res.json({ success: true });
});

// Get recent messages
app.get('/api/messages', authMiddleware, (req, res) => {
  res.json(db.messages.slice(-100));
});

// ─────────────────────────────────────────────
// SOCKET.IO CHAT
// ─────────────────────────────────────────────
const onlineUsers = {}; // socketId -> userId

io.use((socket, next) => {
  const token = socket.handshake.auth.token;
  if (!token) return next(new Error('No token'));
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (!db.users[payload.id]) return next(new Error('User not found'));
    if (db.users[payload.id].banned) return next(new Error('Banned'));
    socket.userId = payload.id;
    next();
  } catch {
    next(new Error('Invalid token'));
  }
});

io.on('connection', (socket) => {
  const user = db.users[socket.userId];
  onlineUsers[socket.id] = socket.userId;

  // Join personal room for targeted events
  socket.join(socket.userId);

  // Tell everyone user is online
  io.emit('user_online', publicUser(user));
  socket.emit('history', db.messages.slice(-50));
  socket.emit('users_update', Object.values(db.users).map(publicUser));

  // Chat message
  socket.on('send_message', (text) => {
    const u = db.users[socket.userId];
    if (!u || u.banned) return;
    if (typeof text !== 'string' || text.trim().length === 0) return;
    if (text.length > 500) return;

    const msg = {
      id: uuidv4(),
      userId: u.id,
      username: u.username,
      prefix: u.prefix || ROLE_PREFIXES[u.role],
      role: u.role,
      roleColor: ROLE_COLORS[u.role],
      text: text.trim(),
      timestamp: Date.now()
    };

    db.messages.push(msg);
    if (db.messages.length > 100) db.messages.shift();

    io.emit('new_message', msg);
  });

  // Delete message (mod+)
  socket.on('delete_message', (msgId) => {
    const u = db.users[socket.userId];
    if (!['admin', 'mod'].includes(u?.role)) return;

    const idx = db.messages.findIndex(m => m.id === msgId);
    if (idx !== -1) {
      db.messages.splice(idx, 1);
      io.emit('message_deleted', msgId);
    }
  });

  socket.on('disconnect', () => {
    delete onlineUsers[socket.id];
    io.emit('user_offline', socket.userId);
  });
});

// ─────────────────────────────────────────────
// START
// ─────────────────────────────────────────────
server.listen(PORT, () => {
  console.log(`✅ Server running on port ${PORT}`);
  console.log(`👑 Admin login: admin / admin123`);
  console.log(`🔑 Change JWT_SECRET in .env before production!`);
});
