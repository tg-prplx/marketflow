const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
require('dotenv').config({ quiet: true });

const db = new Database('marketplace.db');
db.pragma('journal_mode = WAL');

function ensureColumn(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!columns.some((c) => c.name === column)) {
    db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`).run();
  }
}

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT,
  oauth_provider TEXT,
  oauth_id TEXT,
  role TEXT NOT NULL DEFAULT 'user',
  blocked INTEGER NOT NULL DEFAULT 0,
  avatar_url TEXT,
  phone TEXT,
  phone_verified INTEGER NOT NULL DEFAULT 0,
  location TEXT,
  bio TEXT,
  show_phone INTEGER NOT NULL DEFAULT 0,
  show_location INTEGER NOT NULL DEFAULT 1,
  allow_messages INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS offers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  price REAL NOT NULL,
  country TEXT NOT NULL DEFAULT 'Россия',
  city TEXT NOT NULL,
  category TEXT NOT NULL,
  subcategory TEXT NOT NULL DEFAULT '',
  search_stems TEXT,
  offer_hash TEXT,
  image_url TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS offer_images (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id INTEGER NOT NULL,
  image_url TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (offer_id) REFERENCES offers(id)
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id INTEGER NOT NULL,
  sender_id INTEGER NOT NULL,
  receiver_id INTEGER NOT NULL,
  body TEXT NOT NULL,
  message_type TEXT NOT NULL DEFAULT 'text',
  image_url TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (offer_id) REFERENCES offers(id),
  FOREIGN KEY (sender_id) REFERENCES users(id),
  FOREIGN KEY (receiver_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reporter_id INTEGER NOT NULL,
  target_type TEXT NOT NULL,
  target_id INTEGER NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  measure TEXT,
  admin_note TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  resolved_at TEXT,
  resolved_by INTEGER,
  FOREIGN KEY (reporter_id) REFERENCES users(id),
  FOREIGN KEY (resolved_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  action TEXT NOT NULL,
  meta TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS search_clicks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  offer_id INTEGER NOT NULL,
  query_text TEXT,
  query_tokens TEXT,
  category TEXT,
  subcategory TEXT,
  city TEXT,
  clicked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (offer_id) REFERENCES offers(id)
);

CREATE INDEX IF NOT EXISTS idx_search_clicks_user_time ON search_clicks(user_id, clicked_at DESC);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reviewer_id INTEGER NOT NULL,
  reviewed_user_id INTEGER NOT NULL,
  offer_id INTEGER NOT NULL,
  rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
  comment TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(reviewer_id, offer_id),
  FOREIGN KEY (reviewer_id) REFERENCES users(id),
  FOREIGN KEY (reviewed_user_id) REFERENCES users(id),
  FOREIGN KEY (offer_id) REFERENCES offers(id)
);

CREATE INDEX IF NOT EXISTS idx_reviews_reviewed_user ON reviews(reviewed_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS seller_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reviewer_id INTEGER NOT NULL,
  reviewed_user_id INTEGER NOT NULL,
  rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
  comment TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(reviewer_id, reviewed_user_id),
  FOREIGN KEY (reviewer_id) REFERENCES users(id),
  FOREIGN KEY (reviewed_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS offer_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reviewer_id INTEGER NOT NULL,
  offer_id INTEGER NOT NULL,
  rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
  comment TEXT NOT NULL,
  delivery_fast INTEGER,
  as_described INTEGER,
  communication_ok INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(reviewer_id, offer_id),
  FOREIGN KEY (reviewer_id) REFERENCES users(id),
  FOREIGN KEY (offer_id) REFERENCES offers(id)
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id INTEGER NOT NULL,
  buyer_id INTEGER NOT NULL,
  seller_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  buyer_confirmed INTEGER NOT NULL DEFAULT 0,
  seller_confirmed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(offer_id, buyer_id),
  FOREIGN KEY (offer_id) REFERENCES offers(id),
  FOREIGN KEY (buyer_id) REFERENCES users(id),
  FOREIGN KEY (seller_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_seller_reviews_target ON seller_reviews(reviewed_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offer_reviews_target ON offer_reviews(offer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_buyer_created ON orders(buyer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_seller_created ON orders(seller_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offers_status_created ON offers(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offers_filtering ON offers(status, category, subcategory, price, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offers_user_created ON offers(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_offer_created ON messages(offer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_sender_receiver_created ON messages(sender_id, receiver_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offer_images_offer_sort ON offer_images(offer_id, sort_order);

CREATE VIRTUAL TABLE IF NOT EXISTS offers_fts USING fts5(
  title,
  description,
  content='offers',
  content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS offers_ai AFTER INSERT ON offers BEGIN
  INSERT INTO offers_fts(rowid, title, description)
  VALUES (new.id, new.title, new.description);
END;

CREATE TRIGGER IF NOT EXISTS offers_au AFTER UPDATE ON offers BEGIN
  INSERT INTO offers_fts(offers_fts, rowid, title, description)
  VALUES('delete', old.id, old.title, old.description);
  INSERT INTO offers_fts(rowid, title, description)
  VALUES (new.id, new.title, new.description);
END;

CREATE TRIGGER IF NOT EXISTS offers_ad AFTER DELETE ON offers BEGIN
  INSERT INTO offers_fts(offers_fts, rowid, title, description)
  VALUES('delete', old.id, old.title, old.description);
END;
`);

ensureColumn('users', 'avatar_url', 'TEXT');
ensureColumn('users', 'oauth_provider', 'TEXT');
ensureColumn('users', 'oauth_id', 'TEXT');
ensureColumn('users', 'phone', 'TEXT');
ensureColumn('users', 'phone_verified', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('users', 'location', 'TEXT');
ensureColumn('users', 'bio', 'TEXT');
ensureColumn('users', 'show_phone', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('users', 'show_location', 'INTEGER NOT NULL DEFAULT 1');
ensureColumn('users', 'allow_messages', 'INTEGER NOT NULL DEFAULT 1');
ensureColumn('offers', 'subcategory', "TEXT NOT NULL DEFAULT ''");
ensureColumn('offers', 'search_stems', 'TEXT');
ensureColumn('offers', 'offer_hash', 'TEXT');
ensureColumn('offers', 'country', "TEXT NOT NULL DEFAULT 'Россия'");
ensureColumn('reports', 'measure', 'TEXT');
ensureColumn('reports', 'admin_note', 'TEXT');
ensureColumn('messages', 'message_type', "TEXT NOT NULL DEFAULT 'text'");
ensureColumn('messages', 'image_url', 'TEXT');
ensureColumn('offer_reviews', 'delivery_fast', 'INTEGER');
ensureColumn('offer_reviews', 'as_described', 'INTEGER');
ensureColumn('offer_reviews', 'communication_ok', 'INTEGER');
ensureColumn('orders', 'buyer_confirmed', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('orders', 'seller_confirmed', 'INTEGER NOT NULL DEFAULT 0');
db.exec('CREATE INDEX IF NOT EXISTS idx_offers_hash ON offers(offer_hash);');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oauth_unique ON users(oauth_provider, oauth_id);');

// Backward-compatible migration: keep legacy reviews visible after split.
db.exec(`
INSERT OR IGNORE INTO seller_reviews (reviewer_id, reviewed_user_id, rating, comment, created_at, updated_at)
SELECT reviewer_id, reviewed_user_id, rating, comment, created_at, updated_at
FROM reviews;
`);
db.exec(`
INSERT OR IGNORE INTO offer_reviews (reviewer_id, offer_id, rating, comment, created_at, updated_at)
SELECT reviewer_id, offer_id, rating, comment, created_at, updated_at
FROM reviews;
`);

const adminExists = db.prepare('SELECT id FROM users WHERE username = ?').get('admin');
if (!adminExists) {
  const isProduction = process.env.NODE_ENV === 'production';
  const defaultAdminPassword = process.env.ADMIN_DEFAULT_PASSWORD || (!isProduction ? 'admin123' : '');
  if (defaultAdminPassword) {
    const hash = bcrypt.hashSync(defaultAdminPassword, 12);
    db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)')
      .run('admin', hash, 'admin');
  } else {
    console.warn('[security] Admin user was not auto-created: set ADMIN_DEFAULT_PASSWORD for first bootstrap in production.');
  }
}

function logAction(userId, action, meta = '') {
  db.prepare('INSERT INTO logs (user_id, action, meta) VALUES (?, ?, ?)').run(userId || null, action, meta);
}

module.exports = { db, logAction };
