require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const { Pool } = require('pg');
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const app = express();
const PORT = process.env.PORT || 3000;
const BUCKET_NAME = process.env.NEON_BUCKET_NAME || 'payform-upload';
const AUTH_SECRET = process.env.AUTH_SECRET || 'payform-dev-secret-change-in-env';

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function createAuthToken(payload) {
  const body = Buffer.from(
    JSON.stringify({ ...payload, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyAuthToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function getAuthPayload(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return null;
  return verifyAuthToken(header.slice(7).trim());
}

async function getSellerIdFromReq(req) {
  const auth = getAuthPayload(req);
  if (auth && auth.sellerId) return auth.sellerId;
  return getDemoSellerId();
}

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Neon Postgres pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

// Neon Object Storage (S3-compatible)
const s3 = new S3Client({
  region: process.env.AWS_REGION || 'us-east-1',
  endpoint: process.env.AWS_ENDPOINT_URL_S3,
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID || '',
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || '',
  },
  forcePathStyle: true,
});

// Multer in-memory storage untuk upload bukti transfer / QRIS (max 4MB agar aman di Vercel serverless)
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 4 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Hanya file gambar (PNG/JPG/WEBP) yang diperbolehkan.'));
    }
  },
});

// --- Helpers ---
function hasS3Config() {
  return Boolean(
    process.env.AWS_ENDPOINT_URL_S3 &&
      process.env.AWS_ACCESS_KEY_ID &&
      process.env.AWS_SECRET_ACCESS_KEY
  );
}

async function uploadToBucket(file, folder = 'proofs') {
  const safeName = (file.originalname || 'file.png').replace(/[^a-zA-Z0-9._-]/g, '_');
  const key = `${folder}/${Date.now()}-${safeName}`;

  await s3.send(
    new PutObjectCommand({
      Bucket: BUCKET_NAME,
      Key: key,
      Body: file.buffer,
      ContentType: file.mimetype || 'image/png',
    })
  );

  return key;
}

async function getSignedFileUrl(keyOrUrl, expiresInSeconds = 3600) {
  if (!keyOrUrl) return '';
  if (
    keyOrUrl.startsWith('http://') ||
    keyOrUrl.startsWith('https://') ||
    keyOrUrl.startsWith('data:')
  ) {
    return keyOrUrl;
  }
  if (!hasS3Config()) return '';
  const command = new GetObjectCommand({
    Bucket: BUCKET_NAME,
    Key: keyOrUrl,
  });
  return getSignedUrl(s3, command, { expiresIn: expiresInSeconds });
}

function statusToLabel(status) {
  switch (status) {
    case 'paid':
      return 'Paid';
    case 'waiting_verification':
      return 'Waiting Verification';
    case 'rejected':
      return 'Rejected';
    case 'pending_payment':
    default:
      return 'Pending Payment';
  }
}

function labelToStatus(label) {
  const s = String(label || '').toLowerCase().trim();
  if (s === 'paid') return 'paid';
  if (s === 'waiting verification' || s === 'waiting_verification') return 'waiting_verification';
  if (s === 'rejected') return 'rejected';
  return 'pending_payment';
}

function pricingTypeToLabel(type) {
  return type === 'custom' ? 'Custom Amount' : 'Fixed Price';
}

function labelToPricingType(label) {
  const s = String(label || '').toLowerCase().trim();
  return s.includes('custom') ? 'custom' : 'fixed';
}

function makeOrderCode() {
  const num = Math.floor(1000 + Math.random() * 9000);
  const tail = String(Date.now()).slice(-3);
  return `PF-${num}${tail}`;
}

function formatMethodName(row) {
  if (row.type === 'qris') return 'QRIS Statis';
  return row.bank_name ? `Transfer Bank (${row.bank_name})` : 'Transfer Bank';
}

function formatMethodDetails(row) {
  if (row.type === 'qris') {
    return row.instructions || 'Scan QRIS melalui aplikasi pembayaran atau m-Banking.';
  }
  const line1 = [row.bank_name, row.account_number].filter(Boolean).join(' • ');
  const line2 = row.account_holder ? `a.n. ${row.account_holder}` : '';
  return [line1, line2, row.instructions].filter(Boolean).join('\n');
}

// Ambil atau otomatis buat akun seller dummy untuk tahap prototipe tanpa login
let cachedDemoSellerId = null;

async function getDemoSellerId() {
  if (process.env.DEMO_SELLER_PROFILE_ID) {
    return process.env.DEMO_SELLER_PROFILE_ID;
  }
  if (cachedDemoSellerId) return cachedDemoSellerId;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Cari seller profile yang sudah ada
    const existing = await client.query(
      'SELECT id FROM seller_profiles ORDER BY created_at ASC LIMIT 1'
    );
    if (existing.rows.length > 0) {
      cachedDemoSellerId = existing.rows[0].id;
      await client.query('COMMIT');
      return cachedDemoSellerId;
    }

    // Buat user dummy jika belum ada
    let userRes = await client.query('SELECT id FROM users WHERE email = $1 LIMIT 1', [
      'raka@payform.local',
    ]);
    let userId;
    if (userRes.rows.length > 0) {
      userId = userRes.rows[0].id;
    } else {
      userRes = await client.query(
        `INSERT INTO users (email, password_hash, role, status)
         VALUES ($1, $2, 'seller', 'active')
         RETURNING id`,
        ['raka@payform.local', 'DEMO_NO_LOGIN']
      );
      userId = userRes.rows[0].id;
    }

    // Buat seller profile dummy
    const profileRes = await client.query(
      `INSERT INTO seller_profiles (user_id, username, store_name, contact_email, whatsapp)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id`,
      [userId, 'raka', 'Raka Studio Digital', 'raka@payform.local', '081234567890']
    );
    cachedDemoSellerId = profileRes.rows[0].id;

    // Seed default payment methods jika belum ada
    const pmCount = await client.query(
      'SELECT COUNT(*)::int AS cnt FROM payment_methods WHERE seller_id = $1',
      [cachedDemoSellerId]
    );
    if (pmCount.rows[0].cnt === 0) {
      await client.query(
        `INSERT INTO payment_methods (seller_id, type, instructions, is_active)
         VALUES ($1, 'qris', $2, true)`,
        [cachedDemoSellerId, 'Scan QRIS melalui aplikasi pembayaran atau m-Banking.']
      );
      await client.query(
        `INSERT INTO payment_methods (seller_id, type, bank_name, account_number, account_holder, is_active)
         VALUES ($1, 'transfer', 'BCA', '1234567890', 'Raka Studio Digital', true)`,
        [cachedDemoSellerId]
      );
    }

    // Seed 1 default payment form jika belum ada
    const pfCount = await client.query(
      'SELECT COUNT(*)::int AS cnt FROM payment_forms WHERE seller_id = $1',
      [cachedDemoSellerId]
    );
    if (pfCount.rows[0].cnt === 0) {
      await client.query(
        `INSERT INTO payment_forms (seller_id, name, slug, pricing_type, fixed_amount, is_active)
         VALUES
           ($1, 'Premium UI Kit', 'ui-kit', 'fixed', 75000, true),
           ($1, 'Ebook Programming', 'ebook-prog', 'fixed', 45000, true),
           ($1, 'Logo Design', 'logo-design', 'custom', 150000, true)`,
        [cachedDemoSellerId]
      );
    }

    await client.query('COMMIT');
    return cachedDemoSellerId;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

// ==========================================
// HEALTH CHECK
// ==========================================
app.get('/api/health', async (_req, res) => {
  try {
    const result = await pool.query('SELECT NOW() AS now');
    res.json({
      ok: true,
      dbTime: result.rows[0].now,
      bucket: BUCKET_NAME,
      s3Configured: hasS3Config(),
    });
  } catch (err) {
    console.error('DB health check failed:', err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ==========================================
// AUTH (REGISTER / LOGIN / ME)
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  const client = await pool.connect();
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const storeName = String(req.body.storeName || '').trim();
    const rawUsername = String(req.body.username || storeName || email.split('@')[0] || '');
    const username = rawUsername
      .toLowerCase()
      .replace(/[^a-z0-9_]+/g, '')
      .slice(0, 30);

    if (!email || !email.includes('@')) {
      return res.status(400).json({ error: 'Email tidak valid.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password minimal 6 karakter.' });
    }
    if (!storeName) {
      return res.status(400).json({ error: 'Nama toko wajib diisi.' });
    }
    if (!username) {
      return res.status(400).json({ error: 'Username wajib diisi.' });
    }

    await client.query('BEGIN');

    const dupEmail = await client.query('SELECT id FROM users WHERE email = $1 LIMIT 1', [email]);
    if (dupEmail.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email sudah terdaftar.' });
    }

    const dupUser = await client.query(
      'SELECT id FROM seller_profiles WHERE username = $1 LIMIT 1',
      [username]
    );
    const finalUsername = dupUser.rows.length > 0 ? `${username}${Math.floor(100 + Math.random() * 900)}` : username;

    const userRes = await client.query(
      `INSERT INTO users (email, password_hash, role, status)
       VALUES ($1, $2, 'seller', 'active')
       RETURNING id, email, role, status`,
      [email, hashPassword(password)]
    );
    const user = userRes.rows[0];

    const sellerRes = await client.query(
      `INSERT INTO seller_profiles (user_id, username, store_name, contact_email)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, store_name, contact_email, whatsapp`,
      [user.id, finalUsername, storeName, email]
    );
    const seller = sellerRes.rows[0];

    await client.query(
      `INSERT INTO subscriptions (seller_id, plan, status)
       VALUES ($1, 'free', 'active')`,
      [seller.id]
    );

    await client.query(
      `INSERT INTO payment_methods (seller_id, type, instructions, is_active)
       VALUES ($1, 'qris', $2, true)`,
      [seller.id, 'Scan QRIS melalui aplikasi pembayaran atau m-Banking.']
    );

    await client.query('COMMIT');

    const token = createAuthToken({ userId: user.id, sellerId: seller.id, email: user.email });
    res.status(201).json({ token, user, seller, plan: 'free' });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/auth/register error:', err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!email || !password) {
      return res.status(400).json({ error: 'Email dan password wajib diisi.' });
    }

    const userRes = await pool.query(
      'SELECT id, email, password_hash, role, status FROM users WHERE email = $1 LIMIT 1',
      [email]
    );
    if (userRes.rows.length === 0) {
      return res.status(401).json({ error: 'Email atau password salah.' });
    }
    const userRow = userRes.rows[0];
    if (!verifyPassword(password, userRow.password_hash)) {
      return res.status(401).json({ error: 'Email atau password salah.' });
    }

    const sellerRes = await pool.query(
      'SELECT id, username, store_name, contact_email, whatsapp FROM seller_profiles WHERE user_id = $1 LIMIT 1',
      [userRow.id]
    );
    if (sellerRes.rows.length === 0) {
      return res.status(404).json({ error: 'Profil seller tidak ditemukan.' });
    }
    const seller = sellerRes.rows[0];

    const subRes = await pool.query(
      `SELECT plan FROM subscriptions WHERE seller_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 1`,
      [seller.id]
    );
    const plan = subRes.rows[0]?.plan || 'free';

    const token = createAuthToken({ userId: userRow.id, sellerId: seller.id, email: userRow.email });
    res.json({
      token,
      user: { id: userRow.id, email: userRow.email, role: userRow.role, status: userRow.status },
      seller,
      plan,
    });
  } catch (err) {
    console.error('POST /api/auth/login error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', async (req, res) => {
  try {
    const auth = getAuthPayload(req);
    if (!auth) return res.status(401).json({ error: 'Belum login.' });

    const [userRes, sellerRes, subRes] = await Promise.all([
      pool.query('SELECT id, email, role, status FROM users WHERE id = $1 LIMIT 1', [auth.userId]),
      pool.query('SELECT id, username, store_name, contact_email, whatsapp FROM seller_profiles WHERE id = $1 LIMIT 1', [auth.sellerId]),
      pool.query(`SELECT plan FROM subscriptions WHERE seller_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 1`, [auth.sellerId]),
    ]);
    if (userRes.rows.length === 0 || sellerRes.rows.length === 0) {
      return res.status(401).json({ error: 'Sesi tidak valid.' });
    }
    res.json({
      user: userRes.rows[0],
      seller: sellerRes.rows[0],
      plan: subRes.rows[0]?.plan || 'free',
    });
  } catch (err) {
    console.error('GET /api/auth/me error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// BOOTSTRAP (Ambil semua data untuk dashboard/checkout)
// ==========================================
app.get('/api/bootstrap', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);

    const [sellerRes, subRes, formsRes, methodsRes, txRes] = await Promise.all([
      pool.query('SELECT id, username, store_name, contact_email, whatsapp FROM seller_profiles WHERE id = $1', [sellerId]),
      pool.query(`SELECT plan FROM subscriptions WHERE seller_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 1`, [sellerId]),
      pool.query(
        `SELECT * FROM payment_forms WHERE seller_id = $1 ORDER BY created_at DESC`,
        [sellerId]
      ),
      pool.query(
        `SELECT * FROM payment_methods WHERE seller_id = $1 ORDER BY created_at ASC`,
        [sellerId]
      ),
      pool.query(
        `SELECT
           t.*,
           c.name AS customer_name,
           c.email AS customer_email,
           c.whatsapp AS customer_whatsapp,
           f.name AS product_name,
           pm.type AS method_type,
           pm.bank_name AS method_bank_name,
           tp.file_url AS proof_key,
           tp.file_name AS proof_file_name
         FROM transactions t
         JOIN customers c ON c.id = t.customer_id
         JOIN payment_forms f ON f.id = t.form_id
         LEFT JOIN payment_methods pm ON pm.id = t.payment_method_id
         LEFT JOIN LATERAL (
           SELECT file_url, file_name
           FROM transaction_proofs
           WHERE transaction_id = t.id
           ORDER BY uploaded_at DESC
           LIMIT 1
         ) tp ON true
         WHERE t.seller_id = $1
         ORDER BY t.created_at DESC`,
        [sellerId]
      ),
    ]);

    const forms = formsRes.rows.map((r) => ({
      id: r.id,
      name: r.name,
      slug: r.slug,
      type: pricingTypeToLabel(r.pricing_type),
      price: Number(r.fixed_amount ?? r.default_amount ?? 0),
      active: r.is_active,
    }));

    const paymentMethods = await Promise.all(
      methodsRes.rows.map(async (r) => ({
        id: r.id,
        name: formatMethodName(r),
        type: r.type === 'qris' ? 'qris' : 'transfer',
        bankName: r.bank_name || '',
        accountNumber: r.account_number || '',
        accountHolder: r.account_holder || '',
        details: formatMethodDetails(r),
        active: r.is_active,
        qrImage: r.qris_image_url ? await getSignedFileUrl(r.qris_image_url) : '',
      }))
    );

    const transactions = await Promise.all(
      txRes.rows.map(async (r) => ({
        id: r.order_code,
        dbId: r.id,
        customer: r.customer_name,
        email: r.customer_email || '',
        whatsapp: r.customer_whatsapp || '',
        product: r.product_name,
        formId: r.form_id,
        amount: Number(r.amount),
        method: r.method_type === 'qris' ? 'QRIS Statis' : (r.method_bank_name ? `Transfer Bank (${r.method_bank_name})` : 'Transfer Bank'),
        status: statusToLabel(r.status),
        rejectionReason: r.rejection_reason || '',
        proofUrl: r.proof_key ? await getSignedFileUrl(r.proof_key) : '',
        createdAt: r.created_at,
      }))
    );

    res.json({
      seller: sellerRes.rows[0] || null,
      plan: subRes.rows[0]?.plan || 'free',
      forms,
      paymentMethods,
      transactions,
    });
  } catch (err) {
    console.error('GET /api/bootstrap error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// PUBLIC CHECKOUT BY /p/:username/:slug (Tanpa Login)
// ==========================================
app.get('/api/public/forms/:username/:slug', async (req, res) => {
  try {
    const username = String(req.params.username || '').trim().toLowerCase();
    const slug = String(req.params.slug || '').trim().toLowerCase();

    const sellerRes = await pool.query(
      'SELECT id, username, store_name, contact_email, whatsapp FROM seller_profiles WHERE LOWER(username) = $1 LIMIT 1',
      [username]
    );
    if (sellerRes.rows.length === 0) {
      return res.status(404).json({ error: 'Toko seller tidak ditemukan.' });
    }
    const seller = sellerRes.rows[0];

    const formRes = await pool.query(
      'SELECT * FROM payment_forms WHERE seller_id = $1 AND LOWER(slug) = $2 AND is_active = true LIMIT 1',
      [seller.id, slug]
    );
    if (formRes.rows.length === 0) {
      return res.status(404).json({ error: 'Payment form tidak ditemukan atau sedang nonaktif.' });
    }
    const f = formRes.rows[0];

    const methodsRes = await pool.query(
      'SELECT * FROM payment_methods WHERE seller_id = $1 AND is_active = true ORDER BY created_at ASC',
      [seller.id]
    );
    const paymentMethods = await Promise.all(
      methodsRes.rows.map(async (r) => ({
        id: r.id,
        name: formatMethodName(r),
        type: r.type === 'qris' ? 'qris' : 'transfer',
        bankName: r.bank_name || '',
        accountNumber: r.account_number || '',
        accountHolder: r.account_holder || '',
        details: formatMethodDetails(r),
        active: r.is_active,
        qrImage: r.qris_image_url ? await getSignedFileUrl(r.qris_image_url) : '',
      }))
    );

    res.json({
      seller,
      form: {
        id: f.id,
        name: f.name,
        slug: f.slug,
        type: pricingTypeToLabel(f.pricing_type),
        price: Number(f.fixed_amount ?? f.default_amount ?? 0),
        active: f.is_active,
      },
      paymentMethods,
    });
  } catch (err) {
    console.error('GET /api/public/forms/:username/:slug error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// SELLER PROFILE SETTINGS
// ==========================================
app.patch('/api/seller/profile', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const storeName = String(req.body.storeName || '').trim();
    const rawUsername = String(req.body.username || '').trim().toLowerCase().replace(/[^a-z0-9_]+/g, '');
    const contactEmail = String(req.body.contactEmail || '').trim();

    if (!storeName || !rawUsername) {
      return res.status(400).json({ error: 'Nama toko dan username wajib diisi.' });
    }

    const dup = await pool.query(
      'SELECT id FROM seller_profiles WHERE LOWER(username) = $1 AND id <> $2 LIMIT 1',
      [rawUsername, sellerId]
    );
    if (dup.rows.length > 0) {
      return res.status(409).json({ error: 'Username sudah dipakai toko lain.' });
    }

    const { rows } = await pool.query(
      `UPDATE seller_profiles
       SET store_name = $1, username = $2, contact_email = $3, updated_at = NOW()
       WHERE id = $4
       RETURNING id, username, store_name, contact_email, whatsapp`,
      [storeName, rawUsername, contactEmail || null, sellerId]
    );
    res.json({ seller: rows[0] });
  } catch (err) {
    console.error('PATCH /api/seller/profile error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// PAYMENT FORMS
// ==========================================
app.get('/api/forms', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { rows } = await pool.query(
      'SELECT * FROM payment_forms WHERE seller_id = $1 ORDER BY created_at DESC',
      [sellerId]
    );
    res.json(
      rows.map((r) => ({
        id: r.id,
        name: r.name,
        slug: r.slug,
        type: pricingTypeToLabel(r.pricing_type),
        price: Number(r.fixed_amount ?? r.default_amount ?? 0),
        active: r.is_active,
      }))
    );
  } catch (err) {
    console.error('GET /api/forms error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/forms', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { name, type, price, slug, description } = req.body;
    if (!name) return res.status(400).json({ error: 'Nama produk wajib diisi.' });

    // Cek kuota paket Free (maksimal 10 produk)
    const [subRes, countRes] = await Promise.all([
      pool.query(`SELECT plan FROM subscriptions WHERE seller_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 1`, [sellerId]),
      pool.query('SELECT COUNT(*)::int AS cnt FROM payment_forms WHERE seller_id = $1', [sellerId]),
    ]);
    const plan = subRes.rows[0]?.plan || 'free';
    if (plan === 'free' && countRes.rows[0].cnt >= 10) {
      return res.status(403).json({
        error: 'Paket Free maksimal 10 Payment Form. Upgrade ke Pro untuk produk tanpa batas.',
      });
    }

    const pricingType = labelToPricingType(type);
    const amount = Number(price) || 0;
    const finalSlug = (slug || name)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');

    const { rows } = await pool.query(
      `INSERT INTO payment_forms
         (seller_id, name, slug, description, pricing_type, fixed_amount, default_amount, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, $7, true)
       RETURNING *`,
      [
        sellerId,
        name.trim(),
        finalSlug || `form-${Date.now()}`,
        description || null,
        pricingType,
        pricingType === 'fixed' ? amount : null,
        pricingType === 'custom' ? amount : null,
      ]
    );
    const r = rows[0];
    res.status(201).json({
      id: r.id,
      name: r.name,
      slug: r.slug,
      type: pricingTypeToLabel(r.pricing_type),
      price: Number(r.fixed_amount ?? r.default_amount ?? 0),
      active: r.is_active,
    });
  } catch (err) {
    console.error('POST /api/forms error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/forms/:id', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { active } = req.body;
    const { rows } = await pool.query(
      `UPDATE payment_forms
       SET is_active = $1, updated_at = NOW()
       WHERE id = $2 AND seller_id = $3
       RETURNING *`,
      [Boolean(active), req.params.id, sellerId]
    );
    if (rows.length === 0) return res.status(404).json({ error: 'Form tidak ditemukan.' });
    const r = rows[0];
    res.json({
      id: r.id,
      name: r.name,
      slug: r.slug,
      type: pricingTypeToLabel(r.pricing_type),
      price: Number(r.fixed_amount ?? r.default_amount ?? 0),
      active: r.is_active,
    });
  } catch (err) {
    console.error('PATCH /api/forms/:id error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// PAYMENT METHODS (+ optional upload QRIS ke bucket)
// ==========================================
app.get('/api/payment-methods', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { rows } = await pool.query(
      'SELECT * FROM payment_methods WHERE seller_id = $1 ORDER BY created_at ASC',
      [sellerId]
    );
    const data = await Promise.all(
      rows.map(async (r) => ({
        id: r.id,
        name: formatMethodName(r),
        type: r.type === 'qris' ? 'qris' : 'transfer',
        bankName: r.bank_name || '',
        accountNumber: r.account_number || '',
        accountHolder: r.account_holder || '',
        details: formatMethodDetails(r),
        active: r.is_active,
        qrImage: r.qris_image_url ? await getSignedFileUrl(r.qris_image_url) : '',
      }))
    );
    res.json(data);
  } catch (err) {
    console.error('GET /api/payment-methods error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/payment-methods', upload.single('qrImage'), async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { type, bankName, accountNumber, accountHolder, instructions } = req.body;
    const methodType = type === 'qris' ? 'qris' : 'transfer';

    let qrKey = null;
    if (req.file) {
      if (!hasS3Config()) {
        return res.status(500).json({ error: 'Konfigurasi bucket Neon (AWS_*) belum diisi di .env.' });
      }
      qrKey = await uploadToBucket(req.file, 'qris');
    }

    const { rows } = await pool.query(
      `INSERT INTO payment_methods
         (seller_id, type, qris_image_url, bank_name, account_number, account_holder, instructions, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, $7, true)
       RETURNING *`,
      [
        sellerId,
        methodType,
        qrKey,
        bankName || null,
        accountNumber || null,
        accountHolder || null,
        instructions || null,
      ]
    );
    const r = rows[0];
    res.status(201).json({
      id: r.id,
      name: formatMethodName(r),
      type: r.type === 'qris' ? 'qris' : 'transfer',
      bankName: r.bank_name || '',
      accountNumber: r.account_number || '',
      accountHolder: r.account_holder || '',
      details: formatMethodDetails(r),
      active: r.is_active,
      qrImage: r.qris_image_url ? await getSignedFileUrl(r.qris_image_url) : '',
    });
  } catch (err) {
    console.error('POST /api/payment-methods error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/payment-methods/:id', upload.single('qrImage'), async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { active, instructions, bankName, accountNumber, accountHolder } = req.body;

    const existingRes = await pool.query(
      'SELECT * FROM payment_methods WHERE id = $1 AND seller_id = $2 LIMIT 1',
      [req.params.id, sellerId]
    );
    if (existingRes.rows.length === 0) {
      return res.status(404).json({ error: 'Metode pembayaran tidak ditemukan.' });
    }
    const existing = existingRes.rows[0];

    let nextQrKey = existing.qris_image_url;
    if (req.file) {
      if (!hasS3Config()) {
        return res.status(500).json({ error: 'Konfigurasi bucket Neon (AWS_*) belum diisi di .env.' });
      }
      nextQrKey = await uploadToBucket(req.file, 'qris');
    }

    const nextActive =
      active === undefined ? existing.is_active : (active === true || active === 'true');
    const nextInstructions =
      instructions === undefined ? existing.instructions : instructions;
    const nextBankName = bankName === undefined ? existing.bank_name : bankName;
    const nextAccountNumber =
      accountNumber === undefined ? existing.account_number : accountNumber;
    const nextAccountHolder =
      accountHolder === undefined ? existing.account_holder : accountHolder;

    const { rows } = await pool.query(
      `UPDATE payment_methods
       SET is_active = $1,
           instructions = $2,
           bank_name = $3,
           account_number = $4,
           account_holder = $5,
           qris_image_url = $6,
           updated_at = NOW()
       WHERE id = $7 AND seller_id = $8
       RETURNING *`,
      [
        nextActive,
        nextInstructions,
        nextBankName,
        nextAccountNumber,
        nextAccountHolder,
        nextQrKey,
        req.params.id,
        sellerId,
      ]
    );
    const r = rows[0];
    res.json({
      id: r.id,
      name: formatMethodName(r),
      type: r.type === 'qris' ? 'qris' : 'transfer',
      bankName: r.bank_name || '',
      accountNumber: r.account_number || '',
      accountHolder: r.account_holder || '',
      details: formatMethodDetails(r),
      active: r.is_active,
      qrImage: r.qris_image_url ? await getSignedFileUrl(r.qris_image_url) : '',
    });
  } catch (err) {
    console.error('PATCH /api/payment-methods/:id error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/payment-methods/:id', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { rowCount } = await pool.query(
      'DELETE FROM payment_methods WHERE id = $1 AND seller_id = $2',
      [req.params.id, sellerId]
    );
    if (rowCount === 0) {
      return res.status(404).json({ error: 'Metode pembayaran tidak ditemukan.' });
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE /api/payment-methods/:id error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// TRANSACTIONS & UPLOAD BUKTI KE BUCKET NEON
// ==========================================
app.get('/api/transactions', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const { rows } = await pool.query(
      `SELECT
         t.*,
         c.name AS customer_name,
         c.email AS customer_email,
         c.whatsapp AS customer_whatsapp,
         f.name AS product_name,
         pm.type AS method_type,
         pm.bank_name AS method_bank_name,
         tp.file_url AS proof_key
       FROM transactions t
       JOIN customers c ON c.id = t.customer_id
       JOIN payment_forms f ON f.id = t.form_id
       LEFT JOIN payment_methods pm ON pm.id = t.payment_method_id
       LEFT JOIN LATERAL (
         SELECT file_url
         FROM transaction_proofs
         WHERE transaction_id = t.id
         ORDER BY uploaded_at DESC
         LIMIT 1
       ) tp ON true
       WHERE t.seller_id = $1
       ORDER BY t.created_at DESC`,
      [sellerId]
    );

    const data = await Promise.all(
      rows.map(async (r) => ({
        id: r.order_code,
        dbId: r.id,
        customer: r.customer_name,
        email: r.customer_email || '',
        whatsapp: r.customer_whatsapp || '',
        product: r.product_name,
        amount: Number(r.amount),
        method:
          r.method_type === 'qris'
            ? 'QRIS Statis'
            : r.method_bank_name
              ? `Transfer Bank (${r.method_bank_name})`
              : 'Transfer Bank',
        status: statusToLabel(r.status),
        rejectionReason: r.rejection_reason || '',
        proofUrl: r.proof_key ? await getSignedFileUrl(r.proof_key) : '',
        createdAt: r.created_at,
      }))
    );
    res.json(data);
  } catch (err) {
    console.error('GET /api/transactions error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Buat order baru (status awal: pending_payment)
app.post('/api/transactions', async (req, res) => {
  const client = await pool.connect();
  try {
    const { formId, paymentMethodId, customerName, customerEmail, customerWhatsapp, amount, customFieldsData } = req.body;

    if (!customerName) return res.status(400).json({ error: 'Nama pelanggan wajib diisi.' });

    await client.query('BEGIN');

    // Cari payment_form (kalau formId ada, pakai seller_id dari form tsb agar checkout publik tanpa login tetap akurat)
    let formRow;
    if (formId) {
      const fRes = await client.query(
        'SELECT * FROM payment_forms WHERE id = $1 LIMIT 1',
        [formId]
      );
      formRow = fRes.rows[0];
    }
    const sellerId = formRow ? formRow.seller_id : await getSellerIdFromReq(req);
    if (!formRow) {
      const fRes = await client.query(
        'SELECT * FROM payment_forms WHERE seller_id = $1 AND is_active = true ORDER BY created_at ASC LIMIT 1',
        [sellerId]
      );
      formRow = fRes.rows[0];
    }
    if (!formRow) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Belum ada payment form aktif.' });
    }

    // Insert customer
    const custRes = await client.query(
      `INSERT INTO customers (seller_id, name, email, whatsapp)
       VALUES ($1, $2, $3, $4)
       RETURNING id`,
      [sellerId, customerName.trim(), customerEmail || null, customerWhatsapp || null]
    );
    const customerId = custRes.rows[0].id;

    // Tentukan nominal
    const finalAmount =
      formRow.pricing_type === 'fixed' && formRow.fixed_amount != null
        ? Number(formRow.fixed_amount)
        : Number(amount || formRow.default_amount || 0);

    const orderCode = makeOrderCode();

    const txRes = await client.query(
      `INSERT INTO transactions
         (order_code, seller_id, form_id, customer_id, payment_method_id, amount, status, custom_fields_data)
       VALUES ($1, $2, $3, $4, $5, $6, 'pending_payment', $7)
       RETURNING *`,
      [
        orderCode,
        sellerId,
        formRow.id,
        customerId,
        paymentMethodId || null,
        finalAmount,
        customFieldsData ? JSON.stringify(customFieldsData) : null,
      ]
    );

    await client.query('COMMIT');

    const tx = txRes.rows[0];
    res.status(201).json({
      id: tx.order_code,
      dbId: tx.id,
      customer: customerName.trim(),
      product: formRow.name,
      amount: Number(tx.amount),
      status: statusToLabel(tx.status),
    });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('POST /api/transactions error:', err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// Upload bukti transfer ke Neon Object Storage (bucket: payform-upload)
app.post('/api/transactions/:orderCodeOrId/proof', upload.single('proof'), async (req, res) => {
  const client = await pool.connect();
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'File bukti pembayaran wajib diunggah.' });
    }
    if (!hasS3Config()) {
      return res.status(500).json({
        error: 'Konfigurasi bucket Neon (AWS_ENDPOINT_URL_S3, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) belum diisi di .env.',
      });
    }

    const idParam = req.params.orderCodeOrId;

    // Cari transaksi berdasarkan order_code atau UUID id (tanpa perlu login untuk checkout publik)
    const txFind = await client.query(
      `SELECT id, order_code FROM transactions
       WHERE order_code = $1 OR id::text = $1
       LIMIT 1`,
      [idParam]
    );
    if (txFind.rows.length === 0) {
      return res.status(404).json({ error: 'Transaksi tidak ditemukan.' });
    }
    const tx = txFind.rows[0];

    // 1. Upload file ke bucket Neon `payform-upload`
    const fileKey = await uploadToBucket(req.file, 'proofs');

    // 2. Simpan metadata ke transaction_proofs + ubah status ke waiting_verification
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO transaction_proofs
         (transaction_id, file_url, file_name, mime_type, file_size_bytes)
       VALUES ($1, $2, $3, $4, $5)`,
      [tx.id, fileKey, req.file.originalname, req.file.mimetype, req.file.size]
    );
    await client.query(
      `UPDATE transactions
       SET status = 'waiting_verification', updated_at = NOW()
       WHERE id = $1`,
      [tx.id]
    );
    await client.query('COMMIT');

    const proofUrl = await getSignedFileUrl(fileKey);
    res.status(201).json({
      ok: true,
      orderCode: tx.order_code,
      status: 'Waiting Verification',
      fileKey,
      proofUrl,
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/transactions/:id/proof error:', err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// Update status transaksi (verifikasi seller: Paid / Rejected)
app.patch('/api/transactions/:orderCodeOrId/status', async (req, res) => {
  try {
    const sellerId = await getSellerIdFromReq(req);
    const idParam = req.params.orderCodeOrId;
    const { status, rejectionReason } = req.body;
    const dbStatus = labelToStatus(status);

    const { rows } = await pool.query(
      `UPDATE transactions
       SET status = $1,
           rejection_reason = $2,
           updated_at = NOW()
       WHERE seller_id = $3 AND (order_code = $4 OR id::text = $4)
       RETURNING id, order_code, status, rejection_reason`,
      [dbStatus, rejectionReason || null, sellerId, idParam]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Transaksi tidak ditemukan.' });
    }

    res.json({
      ok: true,
      orderCode: rows[0].order_code,
      status: statusToLabel(rows[0].status),
      rejectionReason: rows[0].rejection_reason || '',
    });
  } catch (err) {
    console.error('PATCH /api/transactions/:id/status error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Serve frontend index.html untuk root dan pretty public checkout URL /p/:username/:slug
const frontendIndex = path.join(__dirname, '..', 'index.html');
app.get('/', (_req, res) => {
  res.sendFile(frontendIndex);
});
app.get('/p/:username/:slug', (_req, res) => {
  res.sendFile(frontendIndex);
});

// Error handler untuk multer (ukuran file terlalu besar / tipe salah)
app.use((err, _req, res, _next) => {
  if (err) {
    return res.status(400).json({ error: err.message });
  }
  return res.status(500).json({ error: 'Terjadi kesalahan server.' });
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`PayForm backend running at http://localhost:${PORT}`);
  });
}

module.exports = app;
