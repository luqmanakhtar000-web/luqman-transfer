const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: true, credentials: true },
  maxHttpBufferSize: 1e7
});

const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, 'data');
const FILES_DIR = path.join(DATA_DIR, 'files');
const USERS_PATH = path.join(DATA_DIR, 'users.json');
const MESSAGES_PATH = path.join(DATA_DIR, 'messages.json');
const STATUSES_PATH = path.join(DATA_DIR, 'statuses.json');
const CALLS_PATH = path.join(DATA_DIR, 'calls.json');
const SECRET_PATH = path.join(DATA_DIR, '.secret');

fs.mkdirSync(FILES_DIR, { recursive: true });
if (!fs.existsSync(USERS_PATH)) fs.writeFileSync(USERS_PATH, JSON.stringify({}, null, 2));
if (!fs.existsSync(MESSAGES_PATH)) fs.writeFileSync(MESSAGES_PATH, JSON.stringify([], null, 2));
if (!fs.existsSync(STATUSES_PATH)) fs.writeFileSync(STATUSES_PATH, JSON.stringify([], null, 2));
if (!fs.existsSync(CALLS_PATH)) fs.writeFileSync(CALLS_PATH, JSON.stringify([], null, 2));

let SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET) {
  if (fs.existsSync(SECRET_PATH)) {
    SESSION_SECRET = fs.readFileSync(SECRET_PATH, 'utf8').trim();
  } else {
    SESSION_SECRET = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(SECRET_PATH, SESSION_SECRET);
  }
}

function readJson(filePath, fallback) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

function normalizeUsername(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^@+/, '');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, key] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(derived, 'hex'));
}

function createToken(username) {
  const payload = Buffer.from(JSON.stringify({ u: username, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.u || null;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const cookies = {};
  String(cookieHeader || '').split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[k] = v;
    }
  });
  return cookies;
}

function getAuthUserFromHeaders(headers, queryToken) {
  const auth = headers.authorization || '';
  let token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : queryToken || null;
  if (!token) {
    const cookies = parseCookies(headers.cookie);
    token = cookies.lt_token || null;
  }
  const username = verifyToken(token);
  if (!username) return null;
  const users = readJson(USERS_PATH, {});
  return users[username] || null;
}

function requireAuth(req, res, next) {
  const user = getAuthUserFromHeaders(req.headers);
  if (!user) return res.status(401).json({ error: 'Please login first.' });
  req.user = user;
  next();
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', `lt_token=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'lt_token=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}

function publicUser(u) {
  if (!u) return null;
  return {
    username: u.username,
    displayName: u.displayName || u.username,
    about: u.about || 'Hey there! I am using LT Chat.',
    avatarUrl: u.avatarUrl || '',
    online: onlineSockets.has(u.username),
    lastSeen: u.lastSeen || u.createdAt
  };
}

const onlineSockets = new Map();

function emitToUser(username, event, data) {
  const sockets = onlineSockets.get(username);
  if (!sockets) return;
  sockets.forEach((sid) => io.to(sid).emit(event, data));
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, FILES_DIR),
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    cb(null, `${Date.now()}_${crypto.randomBytes(6).toString('hex')}_${safeName}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 * 1024 }
});

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.use('/uploads', (req, res, next) => {
  const user = getAuthUserFromHeaders(req.headers);
  if (!user) return res.status(401).send('Login required');
  next();
}, express.static(FILES_DIR, {
  acceptRanges: true,
  maxAge: '7d'
}));

app.get('/api/health', (req, res) => {
  res.json({ ok: true, app: 'LT Chat' });
});

app.post('/api/register', (req, res) => {
  const username = normalizeUsername(req.body.username);
  const displayName = String(req.body.displayName || username).trim();
  const password = String(req.body.password || '');

  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    return res.status(400).json({ error: 'Username 3-24 letters/numbers ka rakhein (bina space).' });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: 'Password kam az kam 4 characters ka rakhein.' });
  }

  const users = readJson(USERS_PATH, {});
  if (users[username]) {
    return res.status(409).json({ error: 'Yeh username pehle se bana hua hai. Login karein ya naya chunein.' });
  }

  users[username] = {
    username,
    displayName,
    about: 'Hey there! I am using LT Chat.',
    avatarUrl: '',
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString(),
    lastSeen: new Date().toISOString()
  };
  writeJson(USERS_PATH, users);

  const token = createToken(username);
  setSessionCookie(res, token);
  io.emit('contacts:refresh');
  res.json({ user: publicUser(users[username]), token });
});

app.post('/api/login', (req, res) => {
  const username = normalizeUsername(req.body.username);
  const password = String(req.body.password || '');
  const users = readJson(USERS_PATH, {});
  const user = users[username];

  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Username ya Password ghalat hai.' });
  }

  const token = createToken(username);
  setSessionCookie(res, token);
  res.json({ user: publicUser(user), token });
});

app.post('/api/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

app.post('/api/profile', requireAuth, (req, res) => {
  const users = readJson(USERS_PATH, {});
  const me = users[req.user.username];
  if (!me) return res.status(404).json({ error: 'User not found' });

  if (typeof req.body.displayName === 'string' && req.body.displayName.trim()) {
    me.displayName = req.body.displayName.trim().slice(0, 40);
  }
  if (typeof req.body.about === 'string') {
    me.about = req.body.about.trim().slice(0, 120) || 'Hey there! I am using LT Chat.';
  }
  writeJson(USERS_PATH, users);
  io.emit('contacts:refresh');
  res.json({ user: publicUser(me) });
});

app.post('/api/profile/avatar', requireAuth, upload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No image selected' });
  const users = readJson(USERS_PATH, {});
  const me = users[req.user.username];
  me.avatarUrl = `/uploads/${req.file.filename}`;
  writeJson(USERS_PATH, users);
  io.emit('contacts:refresh');
  res.json({ user: publicUser(me) });
});

app.get('/api/contacts', requireAuth, (req, res) => {
  const users = readJson(USERS_PATH, {});
  const messages = readJson(MESSAGES_PATH, []);
  const me = req.user.username;

  const contacts = Object.values(users)
    .filter((u) => u.username !== me)
    .map((u) => {
      const convo = messages.filter(
        (m) => (m.from === me && m.to === u.username) || (m.from === u.username && m.to === me)
      );
      const lastMsg = convo.length > 0 ? convo[convo.length - 1] : null;
      const unreadCount = convo.filter((m) => m.from === u.username && m.to === me && m.status !== 'read').length;
      return {
        ...publicUser(u),
        lastMessage: lastMsg,
        unreadCount
      };
    })
    .sort((a, b) => {
      const ta = a.lastMessage ? new Date(a.lastMessage.createdAt).getTime() : 0;
      const tb = b.lastMessage ? new Date(b.lastMessage.createdAt).getTime() : 0;
      if (tb !== ta) return tb - ta;
      return a.displayName.localeCompare(b.displayName);
    });

  res.json({ contacts });
});

app.get('/api/messages/:peer', requireAuth, (req, res) => {
  const me = req.user.username;
  const peer = normalizeUsername(req.params.peer);
  const messages = readJson(MESSAGES_PATH, []);
  let changed = false;

  const convo = messages.filter((m) => {
    const match = (m.from === me && m.to === peer) || (m.from === peer && m.to === me);
    if (match && m.from === peer && m.to === me && m.status !== 'read') {
      m.status = 'read';
      changed = true;
    }
    return match;
  });

  if (changed) {
    writeJson(MESSAGES_PATH, messages);
    emitToUser(peer, 'chat:read_ack', { by: me });
  }

  res.json({ messages: convo });
});

app.post('/api/upload', requireAuth, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err || !req.file) {
      return res.status(400).json({ error: err ? err.message : 'No file uploaded' });
    }
    const f = req.file;
    let mediaType = 'file';
    if (f.mimetype.startsWith('image/')) mediaType = 'photo';
    else if (f.mimetype.startsWith('video/')) mediaType = 'video';
    else if (f.mimetype.startsWith('audio/')) mediaType = 'audio';

    res.json({
      fileUrl: `/uploads/${f.filename}`,
      fileName: f.originalname,
      fileSize: f.size,
      mimeType: f.mimetype,
      mediaType
    });
  });
});

app.get('/api/statuses', requireAuth, (req, res) => {
  const users = readJson(USERS_PATH, {});
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  const all = readJson(STATUSES_PATH, []).filter((s) => new Date(s.createdAt).getTime() > cutoff);
  writeJson(STATUSES_PATH, all);

  const grouped = {};
  all.forEach((s) => {
    if (!grouped[s.username]) {
      grouped[s.username] = {
        user: publicUser(users[s.username] || { username: s.username, displayName: s.username }),
        items: []
      };
    }
    grouped[s.username].items.push(s);
  });

  res.json({ statuses: Object.values(grouped) });
});

app.post('/api/statuses', requireAuth, (req, res) => {
  upload.single('media')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    const statuses = readJson(STATUSES_PATH, []);
    let type = 'text';
    let fileUrl = '';
    if (req.file) {
      type = req.file.mimetype.startsWith('video/') ? 'video' : 'photo';
      fileUrl = `/uploads/${req.file.filename}`;
    }
    const text = String(req.body.text || '').trim();
    if (!fileUrl && !text) return res.status(400).json({ error: 'Empty status' });

    const item = {
      id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      username: req.user.username,
      type,
      text,
      bgColor: req.body.bgColor || '#008069',
      fileUrl,
      createdAt: new Date().toISOString(),
      views: []
    };
    statuses.push(item);
    writeJson(STATUSES_PATH, statuses);
    io.emit('status:new', { username: req.user.username });
    res.json({ status: item });
  });
});

app.get('/api/calls', requireAuth, (req, res) => {
  const me = req.user.username;
  const users = readJson(USERS_PATH, {});
  const calls = readJson(CALLS_PATH, [])
    .filter((c) => c.from === me || c.to === me)
    .slice(-40)
    .reverse()
    .map((c) => {
      const peerName = c.from === me ? c.to : c.from;
      return {
        ...c,
        direction: c.from === me ? 'outgoing' : 'incoming',
        peer: publicUser(users[peerName] || { username: peerName, displayName: peerName })
      };
    });
  res.json({ calls });
});

io.use((socket, next) => {
  const user = getAuthUserFromHeaders(socket.request.headers, socket.handshake.auth && socket.handshake.auth.token);
  if (!user) return next(new Error('Unauthorized'));
  socket.username = user.username;
  next();
});

io.on('connection', (socket) => {
  const me = socket.username;
  if (!onlineSockets.has(me)) onlineSockets.set(me, new Set());
  onlineSockets.get(me).add(socket.id);

  const messages = readJson(MESSAGES_PATH, []);
  const notifiedSenders = new Set();
  let updated = false;
  messages.forEach((m) => {
    if (m.to === me && m.status === 'sent') {
      m.status = 'delivered';
      updated = true;
      notifiedSenders.add(m.from);
    }
  });
  if (updated) {
    writeJson(MESSAGES_PATH, messages);
    notifiedSenders.forEach((sender) => emitToUser(sender, 'chat:delivered_ack', { by: me }));
  }

  io.emit('user:presence', { username: me, online: true });

  socket.on('chat:send', (payload, ack) => {
    const to = normalizeUsername(payload && payload.to);
    if (!to) return;
    const msg = {
      id: `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
      from: me,
      to,
      type: payload.type || 'text',
      text: String(payload.text || ''),
      fileUrl: payload.fileUrl || '',
      fileName: payload.fileName || '',
      fileSize: payload.fileSize || 0,
      status: onlineSockets.has(to) ? 'delivered' : 'sent',
      createdAt: new Date().toISOString()
    };
    const all = readJson(MESSAGES_PATH, []);
    all.push(msg);
    writeJson(MESSAGES_PATH, all);

    emitToUser(to, 'chat:new', msg);
    emitToUser(me, 'chat:new', msg);
    if (typeof ack === 'function') ack({ ok: true, msg });
  });

  socket.on('chat:typing', ({ to }) => {
    const target = normalizeUsername(to);
    if (target) emitToUser(target, 'chat:typing', { from: me });
  });

  socket.on('chat:stop_typing', ({ to }) => {
    const target = normalizeUsername(to);
    if (target) emitToUser(target, 'chat:stop_typing', { from: me });
  });

  socket.on('chat:mark_read', ({ peer }) => {
    const sender = normalizeUsername(peer);
    if (!sender) return;
    const all = readJson(MESSAGES_PATH, []);
    let changed = false;
    all.forEach((m) => {
      if (m.from === sender && m.to === me && m.status !== 'read') {
        m.status = 'read';
        changed = true;
      }
    });
    if (changed) {
      writeJson(MESSAGES_PATH, all);
      emitToUser(sender, 'chat:read_ack', { by: me });
    }
  });

  socket.on('call:offer', ({ to, offer, callType }) => {
    const target = normalizeUsername(to);
    if (!target) return;
    const users = readJson(USERS_PATH, {});
    const calls = readJson(CALLS_PATH, []);
    calls.push({
      id: `${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      from: me,
      to: target,
      callType: callType === 'video' ? 'video' : 'voice',
      createdAt: new Date().toISOString()
    });
    writeJson(CALLS_PATH, calls);

    emitToUser(target, 'call:incoming', {
      from: publicUser(users[me] || { username: me }),
      offer,
      callType: callType === 'video' ? 'video' : 'voice'
    });
  });

  socket.on('call:answer', ({ to, answer }) => {
    emitToUser(normalizeUsername(to), 'call:answered', { from: me, answer });
  });

  socket.on('call:ice', ({ to, candidate }) => {
    emitToUser(normalizeUsername(to), 'call:ice', { from: me, candidate });
  });

  socket.on('call:reject', ({ to }) => {
    emitToUser(normalizeUsername(to), 'call:rejected', { from: me });
  });

  socket.on('call:end', ({ to }) => {
    emitToUser(normalizeUsername(to), 'call:ended', { from: me });
  });

  socket.on('disconnect', () => {
    const set = onlineSockets.get(me);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) {
        onlineSockets.delete(me);
        const users = readJson(USERS_PATH, {});
        if (users[me]) {
          users[me].lastSeen = new Date().toISOString();
          writeJson(USERS_PATH, users);
        }
        io.emit('user:presence', { username: me, online: false, lastSeen: new Date().toISOString() });
      }
    }
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`LT Chat server running at http://localhost:${PORT}`);
});

server.requestTimeout = 0;
server.headersTimeout = 0;