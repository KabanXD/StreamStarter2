// server.js
const express = require('express');
const mysql = require('mysql2/promise');
const fs = require('fs').promises;
const path = require('path');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

require('dotenv').config();

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_jwt_secret';
const UPLOAD_DIR = path.join(__dirname, 'public', 'images');
const DB_HOST = process.env.DB_HOST || 'localhost';
const DB_PORT = process.env.DB_PORT || 3306;
const DB_USER = process.env.DB_USER || 'root';
const DB_PASS = process.env.DB_PASS || '';
const DB_NAME = process.env.DB_NAME || 'streamstarter';

async function ensureDirs() {
  await fs.mkdir(UPLOAD_DIR, { recursive: true });
}

const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/', express.static(path.join(__dirname)));
app.use('/images', express.static(UPLOAD_DIR));

// MySQL pool
const pool = mysql.createPool({
  host: DB_HOST, port: DB_PORT, user: DB_USER, password: DB_PASS, database: DB_NAME, waitForConnections: true, connectionLimit: 10
});

// Auth middleware
function authenticateJWT(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  const token = auth.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// ========== Auth endpoints ==========
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'username & password required' });
  const [rows] = await pool.query('SELECT * FROM admins WHERE username = ?', [username]);
  const admin = rows[0];
  if (!admin) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, admin.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ id: admin.id, username: admin.username }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token });
});

// ========== Public product endpoints ==========
app.get('/api/products', async (req, res) => {
  // optional query params: ?cat=keyboards&brand=ProGamer&search=...
  const { cat, brand, search, sort, limit = 200 } = req.query;
  const params = [];
  let sql = `SELECT p.* FROM products p WHERE 1=1`;
  if (cat) { sql += ` AND p.category = ?`; params.push(cat); }
  if (brand) { sql += ` AND p.brand = ?`; params.push(brand); }
  if (search) { sql += ` AND (p.name LIKE ? OR p.description LIKE ? OR p.brand LIKE ?) `; params.push(`%${search}%`, `%${search}%`, `%${search}%`); }
  if (sort === 'price-asc') sql += ' ORDER BY p.price ASC';
  else if (sort === 'price-desc') sql += ' ORDER BY p.price DESC';
  else sql += ' ORDER BY p.popularity DESC';
  sql += ' LIMIT ?'; params.push(Number(limit));
  const [rows] = await pool.query(sql, params);

  // attach images
  const ids = rows.map(r => r.id);
  let images = [];
  if (ids.length) {
    const [imgRows] = await pool.query('SELECT * FROM product_images WHERE product_id IN (?) ORDER BY position ASC', [ids]);
    images = imgRows;
  }
  const mapImages = {};
  images.forEach(img => { mapImages[img.product_id] = mapImages[img.product_id] || []; mapImages[img.product_id].push(img.filename); });

  const result = rows.map(p => ({
    id: p.id, name: p.name, price: p.price, category: p.category, brand: p.brand, tag: p.tag, popularity: p.popularity,
    available: !!p.available, description: p.description, images: mapImages[p.id] || [], thumb: (mapImages[p.id] && mapImages[p.id][0]) || null
  }));
  res.json(result);
});

app.get('/api/products/:id', async (req, res) => {
  const id = Number(req.params.id);
  const [[p]] = await pool.query('SELECT * FROM products WHERE id = ?', [id]);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const [imgs] = await pool.query('SELECT filename FROM product_images WHERE product_id = ? ORDER BY position ASC', [id]);
  const images = imgs.map(r => r.filename);
  res.json({
    id: p.id, name: p.name, price: p.price, category: p.category, brand: p.brand, tag: p.tag, popularity: p.popularity,
    available: !!p.available, description: p.description, images, thumb: images[0] || null
  });
});

// ========== Admin (protected) product CRUD ==========
app.post('/api/products', authenticateJWT, async (req, res) => {
  const body = req.body || {};
  const { name, price = 0, category, brand, tag, popularity = 50, available = 1, description, images } = body;
  const [result] = await pool.query(
    'INSERT INTO products (name, price, category, brand, tag, popularity, available, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [name, price, category, brand, tag, popularity, available ? 1 : 0, description]
  );
  const id = result.insertId;
  if (Array.isArray(images) && images.length) {
    const rows = images.map((f, idx) => [id, f, idx]);
    await pool.query('INSERT INTO product_images (product_id, filename, position) VALUES ?', [rows]);
  }
  const [[created]] = await pool.query('SELECT * FROM products WHERE id = ?', [id]);
  res.status(201).json(created);
});

app.put('/api/products/:id', authenticateJWT, async (req, res) => {
  const id = Number(req.params.id);
  const body = req.body || {};
  const { name, price = 0, category, brand, tag, popularity = 50, available = 1, description, images } = body;
  await pool.query('UPDATE products SET name=?, price=?, category=?, brand=?, tag=?, popularity=?, available=?, description=? WHERE id=?',
    [name, price, category, brand, tag, popularity, available ? 1 : 0, description, id]);
  // replace images: simple strategy — delete existing and insert new with positions
  if (Array.isArray(images)) {
    await pool.query('DELETE FROM product_images WHERE product_id = ?', [id]);
    if (images.length) {
      const rows = images.map((f, idx) => [id, f, idx]);
      await pool.query('INSERT INTO product_images (product_id, filename, position) VALUES ?', [rows]);
    }
  }
  const [[upd]] = await pool.query('SELECT * FROM products WHERE id = ?', [id]);
  res.json(upd);
});

app.delete('/api/products/:id', authenticateJWT, async (req, res) => {
  const id = Number(req.params.id);
  await pool.query('DELETE FROM products WHERE id = ?', [id]);
  res.status(204).send();
});

// ========== Image upload ==========
const storage = multer.diskStorage({
  destination: function (req, file, cb) { cb(null, UPLOAD_DIR); },
  filename: function (req, file, cb) {
    const safe = Date.now() + '-' + file.originalname.replace(/\s+/g, '-').replace(/[^a-zA-Z0-9-_.]/g, '');
    cb(null, safe);
  }
});
const upload = multer({ storage });
app.post('/api/upload', authenticateJWT, upload.single('image'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  res.json({ filename: req.file.filename });
});

// ========== Admin creation helper route (dev only, optional) ==========
app.post('/api/auth/create-admin', async (req, res) => {
  // For security: remove or protect in production.
  const { username, password, secret } = req.body || {};
  if (secret !== (process.env.CREATE_ADMIN_SECRET || 'create_secret')) return res.status(403).json({ error: 'Forbidden' });
  const hash = await bcrypt.hash(password, 10);
  await pool.query('INSERT INTO admins (username, password_hash) VALUES (?, ?)', [username, hash]);
  res.json({ ok: true });
});

// Start server
(async function start() {
  await ensureDirs();
  app.listen(PORT, () => {
    console.log(`Server listening on http://localhost:${PORT}`);
  });
})();
