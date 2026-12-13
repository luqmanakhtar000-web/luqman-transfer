const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, 'data');
const FILES_DIR = path.join(DATA_DIR, 'files');
const DB_PATH = path.join(DATA_DIR, 'drops.json');

fs.mkdirSync(FILES_DIR, { recursive: true });
if (!fs.existsSync(DB_PATH)) fs.writeFileSync(DB_PATH, JSON.stringify({}, null, 2));

function readDb() {
  try { return JSON.parse(fs.readFileSync(DB_PATH, 'utf8')); } catch { return {}; }
}
function writeDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, FILES_DIR),
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    cb(null, `${Date.now()}_${Math.random().toString(36).slice(2, 6)}_${safeName}`);
  }
});

const upload = multer({ storage, limits: { fileSize: 2 * 1024 * 1024 * 1024 } });

app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(FILES_DIR, { acceptRanges: true, maxAge: '7d' }));

function generateCode(db) {
  let code;
  do { code = `LT-${Math.floor(1000 + Math.random() * 9000)}`; } while (db[code]);
  return code;
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true, brand: 'Luqman Transfer', multiFile: true });
});

app.get('/api/drops', (req, res) => {
  const db = readDb();
  res.json({ items: Object.values(db).slice(-30).reverse() });
});

app.get('/api/drops/:code', (req, res) => {
  const code = String(req.params.code || '').toUpperCase().trim();
  const item = readDb()[code];
  if (!item) return res.status(404).json({ error: 'Code not found' });
  res.json({ item });
});

app.post('/api/drops', (req, res) => {
  upload.array('files', 100)(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    const db = readDb();
    const code = generateCode(db);
    const uploaded = req.files || [];

    if (uploaded.length > 0) {
      const files = uploaded.map((f) => ({
        type: f.mimetype.startsWith('image/') ? 'photo' : (f.mimetype.startsWith('video/') ? 'video' : 'file'),
        fileName: f.originalname,
        fileSize: f.size,
        mimeType: f.mimetype,
        contentUrl: `/uploads/${f.filename}`
      }));
      const title = (req.body.title || (files.length === 1 ? files[0].fileName : `${files.length} Files Bundle`)).trim();
      const item = { code, type: files.length === 1 ? files[0].type : 'bundle', title, files, createdAt: new Date().toISOString() };
      db[code] = item;
      writeDb(db);
      return res.json({ code, item });
    }

    const type = req.body.type || 'message';
    const title = (req.body.title || `${type.toUpperCase()} Transfer`).trim();
    const content = req.body.content || '';
    if (!content.trim()) return res.status(400).json({ error: 'Empty content' });
    const item = { code, type, lang: req.body.lang || 'text', title, content, createdAt: new Date().toISOString() };
    db[code] = item;
    writeDb(db);
    res.json({ code, item });
  });
});

const server = app.listen(PORT, '0.0.0.0', () => console.log(`Luqman Transfer running on http://localhost:${PORT}`));
server.requestTimeout = 0;
server.headersTimeout = 0;