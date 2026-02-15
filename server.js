const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
require('dotenv').config({ quiet: true });
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');
const methodOverride = require('method-override');
const ejsLayouts = require('express-ejs-layouts');
const multer = require('multer');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const { Server } = require('socket.io');
const { newStemmer } = require('snowball-stemmers');

const { db, logAction } = require('./db');
const { requireAuth, requireAdmin } = require('./middleware/auth');
const { CATEGORY_MAP, getCategoryOptions, isValidCategory } = require('./config/categories');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  allowRequest: (req, callback) => {
    const origin = req.headers.origin;
    if (!origin) return callback(null, true);
    try {
      const originHost = new URL(origin).host;
      const reqHost = req.headers.host;
      return callback(null, Boolean(reqHost) && originHost === reqHost);
    } catch (_) {
      return callback('origin_not_allowed', false);
    }
  },
});
const russianStemmer = newStemmer('russian');
const englishStemmer = newStemmer('english');
const SEARCH_PROFILE_TTL_MS = 5 * 60 * 1000;
const CITY_INDEX_TTL_MS = 5 * 60 * 1000;
const SEARCH_CANDIDATE_FTS_LIMIT = 220;
const SEARCH_CANDIDATE_FALLBACK_LIMIT = 120;
const DUPLICATE_SCAN_INTERVAL_MS = 15 * 60 * 1000;
const ALLOWED_IMAGE_MIME = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
const ALLOWED_IMAGE_EXT = new Set(['.jpg', '.jpeg', '.png', '.webp', '.gif']);
const USERNAME_RE = /^[a-zA-Z0-9_]{3,32}$/;
const PASSWORD_MIN_LENGTH = 8;
const LOGIN_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 8;
const userSearchProfileCache = new Map();
let cityIndexCache = { value: [], expiresAt: 0 };
const loginAttemptCache = new Map();

const uploadsDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadsDir),
  filename: (_, file, cb) => {
    const rawExt = path.extname(file.originalname || '').toLowerCase();
    const ext = ALLOWED_IMAGE_EXT.has(rawExt) ? rawExt : '.jpg';
    cb(null, `${Date.now()}-${Math.round(Math.random() * 1e9)}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    const mime = (file.mimetype || '').toLowerCase();
    if (ALLOWED_IMAGE_MIME.has(mime) && ALLOWED_IMAGE_EXT.has(ext)) return cb(null, true);
    cb(new Error('Разрешены только изображения'));
  },
});

const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const isProduction = process.env.NODE_ENV === 'production';
if (isProduction && !process.env.SESSION_SECRET) {
  throw new Error('SESSION_SECRET is required in production');
}

const sessionMiddleware = session({
  store: new SQLiteStore({ db: 'sessions.db', dir: './' }),
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 * 60 * 24 * 7,
    httpOnly: true,
    sameSite: 'strict',
    secure: isProduction,
  },
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('layout', 'layout');
app.disable('x-powered-by');

app.set('trust proxy', isProduction ? 1 : false);
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
  next();
});
app.use(helmet({
  referrerPolicy: { policy: 'same-origin' },
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'",
        (req, res) => `'nonce-${res.locals.cspNonce}'`,
        'https://cdn.jsdelivr.net',
      ],
      styleSrc: [
        "'self'",
        "'unsafe-inline'",
        'https://fonts.googleapis.com',
        'https://cdn.jsdelivr.net',
      ],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'https://cdn.jsdelivr.net', 'data:'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", 'ws:', 'wss:'],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: isProduction ? [] : null,
    },
  },
}));
app.use(ejsLayouts);
app.use(express.static(path.join(__dirname, 'public')));
app.use(bodyParser.urlencoded({ extended: true, limit: '200kb' }));
app.use(bodyParser.json({ limit: '200kb' }));
app.use(methodOverride((req) => {
  if (req.method !== 'POST') return undefined;
  const methodFromBody = req.body?._method;
  if (methodFromBody) {
    delete req.body._method;
    return methodFromBody;
  }
  return req.query?._method;
}));
app.use(sessionMiddleware);
app.use(passport.initialize());
app.use(passport.session());

const unsafeHttpMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
function isSameOriginUrl(candidateUrl, expectedOrigin) {
  if (!candidateUrl || !expectedOrigin) return false;
  try {
    const parsed = new URL(candidateUrl);
    return parsed.origin === expectedOrigin;
  } catch (_) {
    return false;
  }
}

app.use((req, res, next) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;

  if (!unsafeHttpMethods.has(req.method)) return next();

  const token = normalizeText(req.get('x-csrf-token') || req.body?._csrf);
  if (token && token === req.session.csrfToken) return next();

  const contentType = normalizeText(req.get('content-type')).toLowerCase();
  if (contentType.startsWith('multipart/form-data')) {
    const origin = normalizeText(req.get('origin'));
    const referer = normalizeText(req.get('referer'));
    const hostOrigin = `${req.protocol}://${req.get('host')}`;
    const sameOrigin = isSameOriginUrl(origin, hostOrigin) || isSameOriginUrl(referer, hostOrigin);
    if (sameOrigin) return next();
  }

  logAction(req.session.user?.id || null, 'csrf_rejected', `${req.method} ${req.originalUrl}`);
  if (req.originalUrl.startsWith('/chats/')) {
    return res.status(403).json({ ok: false, message: 'CSRF validation failed' });
  }
  return res.status(403).render('error', { message: 'Сессия недействительна. Обновите страницу и повторите действие.' });
});

const appLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
});
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
});
const offerWriteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 50,
  standardHeaders: true,
  legacyHeaders: false,
});
const reportLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
});
const chatWriteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
});
const orderWriteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 80,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(appLimiter);

app.locals.categoryOptions = getCategoryOptions();
app.locals.categoryMap = CATEGORY_MAP;
app.locals.categoryMapJson = JSON.stringify(CATEGORY_MAP);
app.locals.currentUser = null;
app.locals.googleOauthEnabled = Boolean(
  process.env.GOOGLE_CLIENT_ID
  && process.env.GOOGLE_CLIENT_SECRET
  && process.env.GOOGLE_CALLBACK_URL
);

function mapUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    blocked: !!user.blocked,
    avatar_url: user.avatar_url || null,
    phone: user.phone || '',
    location: user.location || '',
    show_phone: !!user.show_phone,
    show_location: !!user.show_location,
    allow_messages: !!user.allow_messages,
  };
}

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser((id, done) => {
  try {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    done(null, user ? mapUser(user) : null);
  } catch (error) {
    done(error);
  }
});

if (app.locals.googleOauthEnabled) {
  passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL,
  }, (accessToken, refreshToken, profile, done) => {
    try {
      const provider = 'google';
      const oauthId = String(profile.id);
      let user = db.prepare('SELECT * FROM users WHERE oauth_provider = ? AND oauth_id = ?').get(provider, oauthId);
      if (!user) {
        const baseUsername = sanitizeUsernameCandidate(profile.displayName || profile.username || `google_${oauthId}`) || `google_${oauthId}`;
        let username = baseUsername;
        let i = 1;
        while (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
          username = `${baseUsername.slice(0, 24)}_${i}`;
          i += 1;
        }
        const avatar = profile.photos?.[0]?.value || null;
        const randomHash = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 12);
        const inserted = db.prepare(`
          INSERT INTO users (username, password_hash, oauth_provider, oauth_id, avatar_url)
          VALUES (?, ?, ?, ?, ?)
        `).run(username, randomHash, provider, oauthId, avatar);
        user = db.prepare('SELECT * FROM users WHERE id = ?').get(inserted.lastInsertRowid);
      }
      done(null, mapUser(user));
    } catch (error) {
      done(error);
    }
  }));
}

function toOfferImage(file, fallbackUrl) {
  if (file) return `/uploads/${file.filename}`;
  const url = (fallbackUrl || '').trim();
  return url || null;
}

function normalizeText(v) {
  return (v || '').trim();
}

function parsePositiveInt(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function parseYesNo(value) {
  if (value === 'yes') return 1;
  if (value === 'no') return 0;
  return null;
}

function sanitizeUsernameCandidate(value) {
  const cleaned = normalizeText(value)
    .replace(/\s+/g, '_')
    .replace(/[^a-zA-Z0-9_]/g, '')
    .slice(0, 32);
  return cleaned || '';
}

function isValidUsername(value) {
  return USERNAME_RE.test(value);
}

function isValidPassword(value) {
  if (!value || value.length < PASSWORD_MIN_LENGTH) return false;
  const hasLetter = /[a-z]/i.test(value);
  const hasNumber = /[0-9]/.test(value);
  return hasLetter && hasNumber;
}

function loginAttemptKey(req, username) {
  return `${req.ip || 'unknown'}:${normalizeForSearch(username || '')}`;
}

function getLoginAttemptState(req, username) {
  const key = loginAttemptKey(req, username);
  const entry = loginAttemptCache.get(key);
  if (!entry) return { key, attempts: 0, firstAt: Date.now() };
  if ((Date.now() - entry.firstAt) > LOGIN_ATTEMPT_WINDOW_MS) {
    loginAttemptCache.delete(key);
    return { key, attempts: 0, firstAt: Date.now() };
  }
  return { key, attempts: entry.attempts, firstAt: entry.firstAt };
}

function registerLoginFailure(req, username) {
  const state = getLoginAttemptState(req, username);
  loginAttemptCache.set(state.key, { attempts: state.attempts + 1, firstAt: state.firstAt });
}

function clearLoginFailures(req, username) {
  loginAttemptCache.delete(loginAttemptKey(req, username));
}

function isLoginBlocked(req, username) {
  const state = getLoginAttemptState(req, username);
  return state.attempts >= LOGIN_MAX_ATTEMPTS;
}

function establishUserSession(req, res, user, { action, meta, redirectTo = '/' }) {
  req.session.regenerate((regenErr) => {
    if (regenErr) {
      return res.status(500).render('error', { message: 'Ошибка сессии, попробуйте снова.' });
    }
    req.session.user = mapUser(user);
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    if (action) logAction(user.id, action, meta || '');
    return res.redirect(redirectTo);
  });
}

function detectImageType(buffer) {
  if (!buffer || buffer.length < 12) return '';
  // JPEG
  if (buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF) return 'jpeg';
  // PNG
  if (
    buffer[0] === 0x89
    && buffer[1] === 0x50
    && buffer[2] === 0x4E
    && buffer[3] === 0x47
    && buffer[4] === 0x0D
    && buffer[5] === 0x0A
    && buffer[6] === 0x1A
    && buffer[7] === 0x0A
  ) return 'png';
  // GIF87a/GIF89a
  const head6 = buffer.subarray(0, 6).toString('ascii');
  if (head6 === 'GIF87a' || head6 === 'GIF89a') return 'gif';
  // WEBP: RIFF....WEBP
  if (buffer.subarray(0, 4).toString('ascii') === 'RIFF' && buffer.subarray(8, 12).toString('ascii') === 'WEBP') return 'webp';
  return '';
}

function removeUploadedFile(file) {
  if (!file?.path) return;
  try {
    fs.unlinkSync(file.path);
  } catch (_) {
    // noop
  }
}

function validateUploadedFileMagic(file) {
  if (!file?.path) return true;
  try {
    const fd = fs.openSync(file.path, 'r');
    const buf = Buffer.alloc(16);
    const readBytes = fs.readSync(fd, buf, 0, 16, 0);
    fs.closeSync(fd);
    const type = detectImageType(buf.subarray(0, readBytes));
    if (!type) {
      removeUploadedFile(file);
      return false;
    }
    return true;
  } catch (_) {
    removeUploadedFile(file);
    return false;
  }
}

function validateUploadedFilesMagic(files = []) {
  for (const file of files) {
    if (!validateUploadedFileMagic(file)) return false;
  }
  return true;
}

function classifyOfferReviewSentiment(review) {
  const answers = [review.delivery_fast, review.as_described, review.communication_ok];
  const yesCount = answers.filter((v) => v === 1).length;
  const answeredCount = answers.filter((v) => v === 0 || v === 1).length;
  let sentimentClass = 'review-neutral';
  if (answeredCount > 0) {
    const ratio = yesCount / answeredCount;
    if (ratio >= 0.67) sentimentClass = 'review-positive';
    else if (ratio <= 0.33) sentimentClass = 'review-negative';
  }
  return { yesCount, answeredCount, sentimentClass };
}

function classifyRatioStatus(yesCount, totalCount) {
  if (!totalCount) return 'unknown';
  const ratio = yesCount / totalCount;
  if (ratio >= 0.67) return 'positive';
  if (ratio <= 0.33) return 'negative';
  return 'neutral';
}

function getOfferSignalsMap(offerIds = []) {
  const ids = Array.from(new Set(offerIds.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)));
  const empty = new Map();
  if (!ids.length) return empty;

  const placeholders = ids.map(() => '?').join(', ');
  const rows = db.prepare(`
    SELECT
      offer_id,
      COUNT(*) AS review_count,
      AVG(rating) AS avg_rating,
      SUM(CASE WHEN delivery_fast = 1 THEN 1 ELSE 0 END) AS delivery_fast_yes,
      SUM(CASE WHEN delivery_fast IN (0, 1) THEN 1 ELSE 0 END) AS delivery_fast_total,
      SUM(CASE WHEN as_described = 1 THEN 1 ELSE 0 END) AS as_described_yes,
      SUM(CASE WHEN as_described IN (0, 1) THEN 1 ELSE 0 END) AS as_described_total,
      SUM(CASE WHEN communication_ok = 1 THEN 1 ELSE 0 END) AS communication_ok_yes,
      SUM(CASE WHEN communication_ok IN (0, 1) THEN 1 ELSE 0 END) AS communication_ok_total
    FROM offer_reviews
    WHERE offer_id IN (${placeholders})
    GROUP BY offer_id
  `).all(...ids);

  const result = new Map();
  rows.forEach((row) => {
    const delivery = {
      yes: Number(row.delivery_fast_yes || 0),
      total: Number(row.delivery_fast_total || 0),
    };
    const described = {
      yes: Number(row.as_described_yes || 0),
      total: Number(row.as_described_total || 0),
    };
    const communication = {
      yes: Number(row.communication_ok_yes || 0),
      total: Number(row.communication_ok_total || 0),
    };
    const reviewCount = Number(row.review_count || 0);
    const avgRating = Number(row.avg_rating || 0);
    const overallYes = delivery.yes + described.yes + communication.yes;
    const overallTotal = delivery.total + described.total + communication.total;
    let overallStatus = classifyRatioStatus(overallYes, overallTotal);
    let hasSignals = overallTotal > 0;
    if (!hasSignals && reviewCount > 0) {
      hasSignals = true;
      if (avgRating >= 4) overallStatus = 'positive';
      else if (avgRating <= 2.5) overallStatus = 'negative';
      else overallStatus = 'neutral';
    }
    result.set(Number(row.offer_id), {
      hasSignals,
      overallStatus,
      deliveryStatus: classifyRatioStatus(delivery.yes, delivery.total),
      describedStatus: classifyRatioStatus(described.yes, described.total),
      communicationStatus: classifyRatioStatus(communication.yes, communication.total),
      overallYes,
      overallTotal,
    });
  });
  return result;
}

function attachOfferSignals(offers = []) {
  const signalMap = getOfferSignalsMap(offers.map((offer) => offer.id));
  return offers.map((offer) => ({
    ...offer,
    reviewSignals: signalMap.get(offer.id) || { hasSignals: false, overallStatus: 'unknown' },
  }));
}

function refreshOrderStatus(orderId) {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!order) return null;
  const nextStatus = (order.buyer_confirmed && order.seller_confirmed) ? 'completed' : 'pending';
  if (order.status !== nextStatus) {
    db.prepare(`
      UPDATE orders
      SET status = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(nextStatus, orderId);
  } else {
    db.prepare('UPDATE orders SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(orderId);
  }
  return db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
}

function normalizeExternalImageUrl(v) {
  const raw = normalizeText(v);
  if (!raw) return '';
  try {
    const parsed = new URL(raw);
    if (!['http:', 'https:'].includes(parsed.protocol)) return '';
    return parsed.toString();
  } catch (_) {
    return '';
  }
}

function normalizeForSearch(v) {
  return normalizeText(v)
    .toLocaleLowerCase('ru-RU')
    .replace(/\s+/g, ' ');
}

function tokenizeWords(text) {
  return normalizeForSearch(text)
    .replace(/[^\p{L}\p{N}\s]+/gu, ' ')
    .split(/\s+/)
    .filter((token) => token.length >= 2)
    .slice(0, 32);
}

function stemToken(token) {
  const cleaned = normalizeForSearch(token).replace(/[^\p{L}\p{N}]+/gu, '');
  if (!cleaned || cleaned.length < 2) return '';
  if (/[а-яё]/iu.test(cleaned)) return russianStemmer.stem(cleaned);
  if (/[a-z]/iu.test(cleaned)) return englishStemmer.stem(cleaned);
  return cleaned;
}

function stemWords(tokens) {
  const stems = new Set();
  for (const token of tokens) {
    const stem = stemToken(token);
    if (stem) stems.add(stem);
  }
  return Array.from(stems);
}

function buildOfferSearchStems(offer) {
  const categoryLabel = CATEGORY_MAP[offer.category]?.label || '';
  return stemWords(tokenizeWords(`${offer.title} ${offer.description} ${offer.country || ''} ${offer.city} ${offer.category} ${categoryLabel} ${offer.subcategory || ''}`))
    .join(',');
}

function buildOfferHash(offer) {
  const raw = [
    normalizeForSearch(offer.title),
    normalizeForSearch(offer.description).slice(0, 800),
    normalizeForSearch(offer.country || ''),
    normalizeForSearch(offer.city),
    normalizeForSearch(offer.category),
    normalizeForSearch(offer.subcategory || ''),
    Math.round(Number(offer.price) || 0),
  ].join('|');
  return crypto.createHash('sha1').update(raw).digest('hex');
}

function extractUploadedImages(files = []) {
  return files.map((file) => `/uploads/${file.filename}`);
}

function setOfferImages(offerId, imageUrls) {
  const clean = imageUrls.map((v) => normalizeText(v)).filter(Boolean);
  const tx = db.transaction((urls) => {
    db.prepare('DELETE FROM offer_images WHERE offer_id = ?').run(offerId);
    const insert = db.prepare('INSERT INTO offer_images (offer_id, image_url, sort_order) VALUES (?, ?, ?)');
    urls.forEach((url, index) => insert.run(offerId, url, index));
    db.prepare('UPDATE offers SET image_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(urls[0] || null, offerId);
  });
  tx(clean);
}

function getOfferImages(offerId) {
  return db.prepare('SELECT image_url FROM offer_images WHERE offer_id = ? ORDER BY sort_order ASC, id ASC').all(offerId)
    .map((row) => row.image_url);
}

function findDuplicateOffer(offerHash, ownerUserId, ignoreOfferId = null) {
  if (!offerHash) return null;
  if (ignoreOfferId) {
    return db.prepare(`
      SELECT id, user_id
      FROM offers
      WHERE offer_hash = ? AND status = 'active' AND id != ?
      ORDER BY created_at ASC
      LIMIT 1
    `).get(offerHash, ignoreOfferId);
  }
  return db.prepare(`
    SELECT id, user_id
    FROM offers
    WHERE offer_hash = ? AND status = 'active'
    ORDER BY created_at ASC
    LIMIT 1
  `).get(offerHash);
}

const SEARCH_SYNONYMS = {
  iphone: ['айфон', 'apple'],
  айфон: ['iphone', 'эпл', 'apple'],
  телефон: ['смартфон', 'мобильный'],
  смартфон: ['телефон', 'mobile'],
  ноутбук: ['ноут', 'laptop'],
  ноут: ['ноутбук', 'laptop'],
  авто: ['машина', 'автомобиль'],
  машина: ['авто', 'автомобиль'],
  квартира: ['апартаменты', 'жилье'],
  работа: ['вакансия', 'должность'],
  вакансия: ['работа', 'позиция'],
  велосипед: ['велик', 'байк'],
  велик: ['велосипед', 'байк'],
  ps5: ['playstation', 'плейстейшен'],
  playstation: ['ps5', 'плейстейшен'],
};

const CATEGORY_INTENTS = [
  { category: 'electronics', subcategory: 'Смартфоны', terms: ['iphone', 'айфон', 'смартфон', 'телефон', 'android', 'samsung', 'xiaomi'] },
  { category: 'electronics', subcategory: 'Ноутбуки', terms: ['ноутбук', 'ноут', 'laptop', 'macbook'] },
  { category: 'electronics', subcategory: 'Аудио', terms: ['наушники', 'колонка', 'airpods', 'audio'] },
  { category: 'hobbies', subcategory: 'Игры', terms: ['playstation', 'ps5', 'ps4', 'xbox', 'nintendo', 'приставка', 'плойка', 'сонька'] },
  { category: 'transport', subcategory: 'Легковые авто', terms: ['авто', 'машина', 'автомобиль', 'sedan', 'хэтчбек'] },
  { category: 'transport', subcategory: 'Велосипеды', terms: ['велосипед', 'велик', 'bike', 'mtb'] },
  { category: 'transport', subcategory: 'Запчасти', terms: ['запчасти', 'шины', 'резина', 'диски', 'акб'] },
  { category: 'property', subcategory: 'Квартиры', terms: ['квартира', 'студия', 'апартаменты'] },
  { category: 'property', subcategory: 'Дома', terms: ['дом', 'коттедж', 'таунхаус'] },
  { category: 'property', subcategory: 'Аренда', terms: ['аренда', 'сдам', 'снять', 'rent'] },
  { category: 'jobs', subcategory: 'IT', terms: ['разработчик', 'developer', 'frontend', 'backend', 'qa', 'it'] },
  { category: 'jobs', subcategory: 'Продажи', terms: ['продажи', 'sales', 'менеджер'] },
  { category: 'services', subcategory: 'Обучение', terms: ['репетитор', 'обучение', 'курсы', 'ментор'] },
  { category: 'services', subcategory: 'Ремонт', terms: ['ремонт', 'мастер', 'сервис'] },
  { category: 'home', subcategory: 'Мебель', terms: ['диван', 'шкаф', 'стол', 'кровать', 'мебель'] },
  { category: 'fashion', subcategory: 'Одежда', terms: ['одежда', 'куртка', 'пальто', 'джинсы'] },
  { category: 'fashion', subcategory: 'Обувь', terms: ['обувь', 'кроссовки', 'ботинки'] },
];

function tokenizeSearch(text) {
  return tokenizeWords(text).slice(0, 8);
}

function detectCategoryIntent(rawText) {
  const text = normalizeForSearch(rawText);
  if (!text) return { category: '', subcategory: '' };
  const tokenSet = new Set(tokenizeWords(text));

  let best = null;
  for (const intent of CATEGORY_INTENTS) {
    let score = 0;
    for (const term of intent.terms) {
      const normalizedTerm = normalizeForSearch(term);
      if (!normalizedTerm) continue;
      if (normalizedTerm.includes(' ')) {
        if (text.includes(normalizedTerm)) score += 2.4;
      } else {
        if (tokenSet.has(normalizedTerm) || text.includes(normalizedTerm)) score += 1.3;
      }
      const termStem = stemToken(normalizedTerm);
      if (termStem) {
        for (const token of tokenSet) {
          if (stemToken(token) === termStem) {
            score += 0.6;
            break;
          }
        }
      }
    }
    if (score > 0 && (!best || score > best.score)) {
      best = { ...intent, score };
    }
  }

  if (!best) return { category: '', subcategory: '' };
  return { category: best.category, subcategory: best.subcategory };
}

function expandSearchTokenGroups(tokens) {
  return tokens.map((token) => {
    const group = new Set([token]);
    (SEARCH_SYNONYMS[token] || []).forEach((v) => group.add(v));
    return Array.from(group);
  });
}

function buildFtsSearchQuery(tokenGroups) {
  const escapeToken = (token) => token.replace(/"/g, '""');
  if (!tokenGroups.length) return '';
  return tokenGroups
    .map((group) => `(${group.map((token) => `"${escapeToken(token)}"*`).join(' OR ')})`)
    .join(' AND ');
}

function bigrams(value) {
  const text = normalizeForSearch(value);
  const result = [];
  for (let i = 0; i < text.length - 1; i += 1) {
    result.push(text.slice(i, i + 2));
  }
  return result;
}

function diceCoefficient(a, b) {
  const aBigrams = bigrams(a);
  const bBigrams = bigrams(b);
  if (!aBigrams.length || !bBigrams.length) return 0;
  const counts = new Map();
  for (const gram of aBigrams) counts.set(gram, (counts.get(gram) || 0) + 1);
  let overlap = 0;
  for (const gram of bBigrams) {
    const count = counts.get(gram) || 0;
    if (count > 0) {
      overlap += 1;
      counts.set(gram, count - 1);
    }
  }
  return (2 * overlap) / (aBigrams.length + bBigrams.length);
}

function semanticScoreOffer(offer, normalizedQuery, tokenGroups) {
  const title = normalizeForSearch(offer.title);
  const description = normalizeForSearch(offer.description);
  const city = normalizeForSearch(offer.city);
  const categoryLabel = normalizeForSearch(CATEGORY_MAP[offer.category]?.label || '');
  const categoryBlob = normalizeForSearch(`${offer.category} ${categoryLabel} ${offer.subcategory || ''}`);
  const titleWords = title.split(/\s+/).filter((w) => w.length >= 3);
  const primaryTokens = tokenGroups.map((g) => g[0]);
  const offerStems = new Set(
    (offer.search_stems || '')
      .split(',')
      .map((token) => token.trim())
      .filter(Boolean)
  );

  let score = 0;
  if (normalizedQuery && title.includes(normalizedQuery)) score += 75;
  if (normalizedQuery && description.includes(normalizedQuery)) score += 28;
  if (primaryTokens.length && primaryTokens.every((token) => title.includes(token))) score += 36;

  for (const group of tokenGroups) {
    const [primary, ...synonyms] = group;
    if (title.includes(primary)) score += 15;
    if (description.includes(primary)) score += 8;
    if (categoryBlob.includes(primary)) score += 12;
    if (city.includes(primary)) score += 9;

    if (synonyms.some((syn) => title.includes(syn) || description.includes(syn) || categoryBlob.includes(syn))) {
      score += 7;
    }
    const primaryStem = stemToken(primary);
    if (primaryStem && offerStems.has(primaryStem)) score += 14;
    if (synonyms.some((syn) => {
      const stem = stemToken(syn);
      return stem && offerStems.has(stem);
    })) score += 8;

    let bestSimilarity = 0;
    for (const word of titleWords) {
      const similarity = diceCoefficient(primary, word);
      if (similarity > bestSimilarity) bestSimilarity = similarity;
    }
    if (bestSimilarity >= 0.80) score += 8;
    else if (bestSimilarity >= 0.70) score += 4;
  }

  return score;
}

function getUserSearchProfile(userId) {
  const cached = userSearchProfileCache.get(userId);
  if (cached && cached.expiresAt > Date.now()) return cached.value;

  const rows = db.prepare(`
    SELECT category, subcategory, query_tokens
    FROM search_clicks
    WHERE user_id = ?
    ORDER BY clicked_at DESC
    LIMIT 240
  `).all(userId);

  const categoryWeights = new Map();
  const subcategoryWeights = new Map();
  const tokenWeights = new Map();

  rows.forEach((row, index) => {
    const weight = Math.max(0.25, 1 - index * 0.004);
    if (row.category) categoryWeights.set(row.category, (categoryWeights.get(row.category) || 0) + weight);
    if (row.subcategory) subcategoryWeights.set(row.subcategory, (subcategoryWeights.get(row.subcategory) || 0) + weight);
    if (row.query_tokens) {
      row.query_tokens
        .split(',')
        .map((token) => token.trim())
        .filter(Boolean)
        .forEach((token) => tokenWeights.set(token, (tokenWeights.get(token) || 0) + weight));
    }
  });

  const value = { categoryWeights, subcategoryWeights, tokenWeights };
  userSearchProfileCache.set(userId, { value, expiresAt: Date.now() + SEARCH_PROFILE_TTL_MS });
  return value;
}

function personalizationBoostOffer(offer, profile) {
  if (!profile) return 0;
  const categoryBoost = (profile.categoryWeights.get(offer.category) || 0) * 2.8;
  const subcategoryBoost = (profile.subcategoryWeights.get(offer.subcategory) || 0) * 3.8;
  const offerStems = stemWords(tokenizeWords(`${offer.title} ${offer.description} ${offer.subcategory} ${offer.city}`));
  let tokenBoost = 0;
  for (const stem of offerStems) {
    tokenBoost += (profile.tokenWeights.get(stem) || 0) * 0.65;
  }
  return Math.min(42, categoryBoost + subcategoryBoost + tokenBoost);
}

function buildSearchTrackingQuery(filters) {
  const params = new URLSearchParams();
  const entries = ['q', 'category', 'subcategory', 'country', 'city', 'minPrice', 'maxPrice', 'sort'];
  entries.forEach((key) => {
    const value = normalizeText(filters[key] || '');
    if (value) params.set(key, value);
  });
  params.set('offer_from', 'search');
  return params.toString();
}

function buildSearchUrl(filters, overrides = {}) {
  const params = new URLSearchParams();
  const merged = { ...filters, ...overrides };
  const entries = ['q', 'category', 'subcategory', 'country', 'city', 'minPrice', 'maxPrice', 'sort'];
  entries.forEach((key) => {
    const value = normalizeText(merged[key] || '');
    if (value) params.set(key, value);
  });
  return `/search${params.toString() ? `?${params.toString()}` : ''}`;
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function parseHumanPrice(input) {
  let text = normalizeForSearch(input);
  if (!text) return null;

  let multiplier = 1;
  if (/(млн|million|m)$/.test(text)) multiplier = 1000000;
  else if (/(к|k|тыс|тысяч)$/.test(text)) multiplier = 1000;

  text = text.replace(/(млн|million|m|к|k|тыс|тысяч)$/g, '').trim();
  text = text.replace(/\s+/g, '').replace(',', '.').replace(/[^0-9.]/g, '');
  if (!text) return null;

  const value = Number.parseFloat(text);
  if (!Number.isFinite(value) || value <= 0) return null;
  return Math.round(value * multiplier);
}

function detectPriceScale(input) {
  const text = normalizeForSearch(input);
  if (/(млн|million|m)$/.test(text)) return 1000000;
  if (/(к|k|тыс|тысяч)$/.test(text)) return 1000;
  return 1;
}

function getAvailableCitiesIndex() {
  if (cityIndexCache.expiresAt > Date.now()) return cityIndexCache.value;
  const rows = db.prepare(`
    SELECT DISTINCT city
    FROM offers
    WHERE status = 'active' AND city IS NOT NULL AND city != ''
  `).all();

  const value = rows
    .map((row) => normalizeText(row.city))
    .filter(Boolean)
    .map((city) => ({ city, normalized: normalizeForSearch(city) }))
    .sort((a, b) => b.normalized.length - a.normalized.length);

  cityIndexCache = { value, expiresAt: Date.now() + CITY_INDEX_TTL_MS };
  return value;
}

function parsePopularSearchIntents(rawQuery) {
  const cityIndex = getAvailableCitiesIndex();
  let text = normalizeForSearch(rawQuery);
  if (!text) return { semanticQuery: '', city: '', minPrice: '', maxPrice: '', category: '', subcategory: '' };

  let city = '';
  for (const item of cityIndex) {
    const re = new RegExp(`(^|\\s|[,.])${escapeRegex(item.normalized)}(?=\\s|$|[,.])`, 'i');
    if (re.test(text)) {
      city = item.city;
      text = text.replace(re, ' ').trim();
      break;
    }
  }

  let minPrice = '';
  let maxPrice = '';

  const rangeMatch = text.match(/([0-9][0-9\s.,]*(?:к|k|тыс|тысяч|млн|m)?)\s*(?:-|—|до)\s*([0-9][0-9\s.,]*(?:к|k|тыс|тысяч|млн|m)?)/i);
  if (rangeMatch) {
    let a = parseHumanPrice(rangeMatch[1]);
    let b = parseHumanPrice(rangeMatch[2]);
    const scaleA = detectPriceScale(rangeMatch[1]);
    const scaleB = detectPriceScale(rangeMatch[2]);
    if (a && b) {
      if (scaleA === 1 && scaleB > 1 && a < 1000) a *= scaleB;
      if (scaleB === 1 && scaleA > 1 && b < 1000) b *= scaleA;
      minPrice = String(Math.min(a, b));
      maxPrice = String(Math.max(a, b));
      text = text.replace(rangeMatch[0], ' ');
    }
  }

  const upToMatch = text.match(/(?:до|дешевле|не дороже)\s*([0-9][0-9\s.,]*(?:к|k|тыс|тысяч|млн|m)?)/i);
  if (upToMatch) {
    const value = parseHumanPrice(upToMatch[1]);
    if (value) maxPrice = String(value);
    text = text.replace(upToMatch[0], ' ');
  }

  const fromMatch = text.match(/(?:от|дороже|не дешевле)\s*([0-9][0-9\s.,]*(?:к|k|тыс|тысяч|млн|m)?)/i);
  if (fromMatch) {
    const value = parseHumanPrice(fromMatch[1]);
    if (value) minPrice = String(value);
    text = text.replace(fromMatch[0], ' ');
  }

  text = text
    .replace(/\b(в|по|из|район|область|город)\b/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const categoryIntent = detectCategoryIntent(text);

  return {
    semanticQuery: text,
    city,
    minPrice,
    maxPrice,
    category: categoryIntent.category,
    subcategory: categoryIntent.subcategory,
  };
}

function backfillOfferSearchStems() {
  const offers = db.prepare(`
    SELECT id, title, description, price, city, category, subcategory, search_stems, offer_hash
    FROM offers
    WHERE search_stems IS NULL OR search_stems = '' OR offer_hash IS NULL OR offer_hash = ''
  `).all();
  if (!offers.length) return;

  const updateStmt = db.prepare('UPDATE offers SET search_stems = ?, offer_hash = ? WHERE id = ?');
  const tx = db.transaction((rows) => {
    for (const offer of rows) {
      updateStmt.run(
        offer.search_stems || buildOfferSearchStems(offer),
        offer.offer_hash || buildOfferHash(offer),
        offer.id
      );
    }
  });
  tx(offers);
}

function runDuplicateOfferScan() {
  const duplicates = db.prepare(`
    SELECT o1.id AS duplicate_id, o1.user_id AS duplicate_user_id, o2.id AS original_id
    FROM offers o1
    JOIN offers o2
      ON o1.offer_hash = o2.offer_hash
     AND o1.id > o2.id
    WHERE o1.status = 'active'
      AND o2.status = 'active'
      AND o1.offer_hash IS NOT NULL
      AND o1.offer_hash != ''
  `).all();

  if (!duplicates.length) return;

  const archiveStmt = db.prepare("UPDATE offers SET status = 'archived', updated_at = CURRENT_TIMESTAMP WHERE id = ?");
  const tx = db.transaction((rows) => {
    rows.forEach((row) => archiveStmt.run(row.duplicate_id));
  });
  tx(duplicates);

  duplicates.forEach((row) => {
    logAction(
      null,
      'duplicate_scan_archive',
      `offer_id=${row.duplicate_id};original_offer_id=${row.original_id};user_id=${row.duplicate_user_id}`
    );
  });
}

function compareBySort(a, b, sort) {
  if (sort === 'price_asc') return Number(a.price) - Number(b.price);
  if (sort === 'price_desc') return Number(b.price) - Number(a.price);
  if (sort === 'oldest') return String(a.created_at).localeCompare(String(b.created_at));
  return String(b.created_at).localeCompare(String(a.created_at));
}

function getOfferById(id) {
  return db.prepare(`
    SELECT offers.*, users.username, users.avatar_url AS seller_avatar,
      users.phone AS seller_phone, users.location AS seller_location,
      users.show_phone AS seller_show_phone, users.show_location AS seller_show_location,
      users.allow_messages AS seller_allow_messages
    FROM offers
    JOIN users ON users.id = offers.user_id
    WHERE offers.id = ?
  `).get(id);
}

function canUseOfferChat(currentUser, peerId, offer) {
  if (!currentUser || !offer) return false;
  if (currentUser.role === 'admin') return true;
  const me = Number(currentUser.id);
  const peer = Number(peerId);
  const seller = Number(offer.user_id);
  return me !== peer && (me === seller || peer === seller);
}

function extractUsernameIntent(text) {
  const source = normalizeText(text);
  if (!source) return { username: '', cleanedText: '', strict: false };

  const mentionMatch = source.match(/(^|\s)@([a-zA-Z0-9_]{2,32})(?=\s|$)/);
  if (mentionMatch) {
    const username = mentionMatch[2];
    const cleanedText = source.replace(mentionMatch[0], ' ').replace(/\s+/g, ' ').trim();
    return { username, cleanedText, strict: true };
  }
  return { username: '', cleanedText: source, strict: false };
}

app.use((req, res, next) => {
  if (req.user) {
    req.session.user = req.user;
  }
  if (req.session.user) {
    const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
    if (!fresh) {
      req.session.destroy(() => {});
      res.locals.currentUser = null;
      return next();
    }
    req.session.user = mapUser(fresh);
  }
  res.locals.currentUser = req.session.user || null;
  next();
});

backfillOfferSearchStems();
runDuplicateOfferScan();
setInterval(runDuplicateOfferScan, DUPLICATE_SCAN_INTERVAL_MS);

app.get('/', (req, res) => {
  const latestOffersRaw = db.prepare(`
    SELECT offers.*, users.username, users.avatar_url AS seller_avatar
    FROM offers
    JOIN users ON users.id = offers.user_id
    WHERE offers.status = 'active'
    ORDER BY offers.created_at DESC
    LIMIT 24
  `).all();
  const latestOffers = attachOfferSignals(latestOffersRaw);

  res.render('home', {
    latestOffers,
    filters: {},
    aboutBlock: true,
    advancedSearchEnabled: Boolean(req.session.user),
    trackingQuery: '',
    resultsCount: latestOffers.length,
    relaxLinks: [],
  });
});

app.get('/about', (_, res) => {
  res.render('about');
});

app.get('/register', (req, res) => res.render('auth', { mode: 'register', error: null }));
app.get('/login', (req, res) => res.render('auth', { mode: 'login', error: null }));
app.get('/auth/google', (req, res, next) => {
  if (!app.locals.googleOauthEnabled) return res.redirect('/login');
  return passport.authenticate('google', { scope: ['profile', 'email'] })(req, res, next);
});
app.get('/auth/google/callback', (req, res, next) => {
  if (!app.locals.googleOauthEnabled) return res.redirect('/login');
  return passport.authenticate('google', { failureRedirect: '/login' })(req, res, () => {
    return establishUserSession(req, res, req.user, {
      action: 'login_oauth_google',
      meta: `username=${req.user?.username || ''}`,
      redirectTo: '/',
    });
  });
});

app.post('/register', authLimiter, async (req, res) => {
  const username = normalizeText(req.body.username);
  const password = req.body.password || '';
  const phone = normalizeText(req.body.phone).slice(0, 20);
  const location = normalizeText(req.body.location).slice(0, 120);

  if (!isValidUsername(username)) {
    return res.render('auth', { mode: 'register', error: 'Логин: 3-32 символа, только латиница, цифры и _.' });
  }
  if (!isValidPassword(password)) {
    return res.render('auth', { mode: 'register', error: 'Пароль минимум 8 символов, должен содержать буквы и цифры.' });
  }
  const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (exists) {
    return res.render('auth', { mode: 'register', error: 'Пользователь уже существует.' });
  }
  if (phone && !/^\+?[0-9\-()\s]{7,20}$/.test(phone)) {
    return res.render('auth', { mode: 'register', error: 'Некорректный номер телефона.' });
  }

  const hash = await bcrypt.hash(password, 12);
  const result = db.prepare(`
    INSERT INTO users (username, password_hash, phone, location)
    VALUES (?, ?, ?, ?)
  `).run(username, hash, phone || null, location || null);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid);
  return establishUserSession(req, res, user, {
    action: 'register',
    meta: `username=${user.username}`,
    redirectTo: '/',
  });
});

app.post('/login', authLimiter, async (req, res) => {
  const username = normalizeText(req.body.username);
  const password = req.body.password || '';
  if (!username || !password) {
    return res.render('auth', { mode: 'login', error: 'Введите логин и пароль.' });
  }
  if (isLoginBlocked(req, username)) {
    return res.render('auth', { mode: 'login', error: 'Слишком много попыток входа. Повторите позже.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) {
    registerLoginFailure(req, username);
    return res.render('auth', { mode: 'login', error: 'Неверный логин или пароль.' });
  }
  if (user.blocked) {
    registerLoginFailure(req, username);
    return res.render('auth', { mode: 'login', error: 'Аккаунт заблокирован.' });
  }

  if (user.oauth_provider && user.oauth_id) {
    registerLoginFailure(req, username);
    return res.render('auth', { mode: 'login', error: 'Для этого аккаунта доступен вход только через OAuth.' });
  }

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    registerLoginFailure(req, username);
    return res.render('auth', { mode: 'login', error: 'Неверный логин или пароль.' });
  }

  clearLoginFailures(req, username);
  return establishUserSession(req, res, user, {
    action: 'login',
    meta: `username=${user.username}`,
    redirectTo: '/',
  });
});

app.post('/logout', requireAuth, (req, res) => {
  logAction(req.session.user.id, 'logout');
  req.logout(() => {
    req.session.destroy(() => {
      res.clearCookie('connect.sid');
      res.redirect('/');
    });
  });
});

app.get('/account', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
  res.render('account', { user, error: null, success: null });
});

app.get('/users/:username', (req, res) => {
  const username = normalizeText(req.params.username);
  const profileUser = db.prepare(`
    SELECT id, username, avatar_url, bio, phone, location, show_phone, show_location, created_at
    FROM users
    WHERE lower(username) = lower(?)
  `).get(username);
  if (!profileUser) return res.status(404).render('error', { message: 'Профиль пользователя не найден.' });

  const canSeeNonActive = Boolean(req.session.user)
    && (req.session.user.id === profileUser.id || req.session.user.role === 'admin');
  const offers = canSeeNonActive
    ? db.prepare(`
      SELECT *
      FROM offers
      WHERE user_id = ? AND status IN ('active', 'archived', 'deleted')
      ORDER BY created_at DESC
      LIMIT 60
    `).all(profileUser.id)
    : db.prepare(`
      SELECT *
      FROM offers
      WHERE user_id = ? AND status = 'active'
      ORDER BY created_at DESC
      LIMIT 60
    `).all(profileUser.id);
  const offersWithSignals = attachOfferSignals(offers);

  const sellerReviewStats = db.prepare(`
    SELECT COUNT(*) AS count, ROUND(AVG(rating), 2) AS avg_rating
    FROM seller_reviews
    WHERE reviewed_user_id = ?
  `).get(profileUser.id);
  const recentSellerReviews = db.prepare(`
    SELECT r.rating, r.comment, r.created_at, u.username AS reviewer_name
    FROM seller_reviews r
    JOIN users u ON u.id = r.reviewer_id
    WHERE r.reviewed_user_id = ?
    ORDER BY r.created_at DESC
    LIMIT 12
  `).all(profileUser.id);
  const offerReviewStatsForSeller = db.prepare(`
    SELECT COUNT(*) AS count, ROUND(AVG(r.rating), 2) AS avg_rating
    FROM offer_reviews r
    JOIN offers o ON o.id = r.offer_id
    WHERE o.user_id = ?
  `).get(profileUser.id);
  const recentOfferReviewsForSeller = db.prepare(`
    SELECT
      r.rating,
      r.comment,
      r.created_at,
      u.username AS reviewer_name,
      o.id AS offer_id,
      o.title AS offer_title
    FROM offer_reviews r
    JOIN users u ON u.id = r.reviewer_id
    JOIN offers o ON o.id = r.offer_id
    WHERE o.user_id = ?
    ORDER BY r.created_at DESC
    LIMIT 20
  `).all(profileUser.id);
  const canLeaveSellerReview = Boolean(req.session.user)
    && req.session.user.id !== profileUser.id
    && Boolean(db.prepare(`
      SELECT id
      FROM orders
      WHERE buyer_id = ? AND seller_id = ? AND status = 'completed'
      LIMIT 1
    `).get(req.session.user.id, profileUser.id));

  res.render('user-profile', {
    profileUser,
    offers: offersWithSignals,
    sellerReviewStats: sellerReviewStats || { count: 0, avg_rating: null },
    recentSellerReviews,
    offerReviewStatsForSeller: offerReviewStatsForSeller || { count: 0, avg_rating: null },
    recentOfferReviewsForSeller,
    canLeaveSellerReview,
    canSeeNonActive,
  });
});

app.put('/account', requireAuth, offerWriteLimiter, upload.single('avatar_file'), (req, res) => {
  if (req.file && !validateUploadedFileMagic(req.file)) {
    return res.status(400).render('error', { message: 'Файл не является корректным изображением.' });
  }
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
  const phone = normalizeText(req.body.phone);
  const location = normalizeText(req.body.location);
  const bio = normalizeText(req.body.bio).slice(0, 500);
  const showPhone = req.body.show_phone === 'on' ? 1 : 0;
  const showLocation = req.body.show_location === 'on' ? 1 : 0;
  const allowMessages = req.body.allow_messages === 'on' ? 1 : 0;

  if (phone && !/^\+?[0-9\-()\s]{7,20}$/.test(phone)) {
    return res.render('account', { user, error: 'Некорректный номер телефона.', success: null });
  }

  const avatar = req.file ? `/uploads/${req.file.filename}` : user.avatar_url;
  db.prepare(`
    UPDATE users
    SET phone = ?, location = ?, bio = ?, avatar_url = ?,
        show_phone = ?, show_location = ?, allow_messages = ?
    WHERE id = ?
  `).run(
    phone || null,
    location || null,
    bio || null,
    avatar,
    showPhone,
    showLocation,
    allowMessages,
    req.session.user.id
  );

  const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
  req.session.user = mapUser(fresh);
  logAction(req.session.user.id, 'account_update');
  res.render('account', { user: fresh, error: null, success: 'Настройки профиля сохранены.' });
});

app.get('/offers/new', requireAuth, (req, res) => {
  res.render('offer-form', { offer: null, images: [], error: null, formTitle: 'Создать оффер' });
});

app.post('/offers', requireAuth, offerWriteLimiter, upload.array('image_files', 10), (req, res) => {
  if (!validateUploadedFilesMagic(req.files || [])) {
    return res.status(400).render('error', { message: 'Один из файлов не является корректным изображением.' });
  }
  const title = normalizeText(req.body.title);
  const description = normalizeText(req.body.description);
  const country = normalizeText(req.body.country) || 'Россия';
  const city = normalizeText(req.body.city);
  const category = normalizeText(req.body.category);
  const subcategory = normalizeText(req.body.subcategory);
  const price = Number(req.body.price);

  if (!title || !description || !city || !category || !subcategory || Number.isNaN(price)) {
    return res.render('offer-form', { offer: req.body, images: [], error: 'Заполните все обязательные поля.', formTitle: 'Создать оффер' });
  }
  if (title.length > 120 || description.length > 4000 || city.length > 80 || country.length > 80 || subcategory.length > 80) {
    return res.render('offer-form', { offer: req.body, images: [], error: 'Превышена допустимая длина полей.', formTitle: 'Создать оффер' });
  }
  if (!Number.isFinite(price) || price < 0 || price > 1e11) {
    return res.render('offer-form', { offer: req.body, images: [], error: 'Некорректная цена.', formTitle: 'Создать оффер' });
  }
  if (!isValidCategory(category, subcategory)) {
    return res.render('offer-form', { offer: req.body, images: [], error: 'Выберите корректную категорию и подкатегорию.', formTitle: 'Создать оффер' });
  }

  const uploadedImages = extractUploadedImages(req.files || []);
  const fallbackImage = normalizeExternalImageUrl(req.body.image_url);
  const allImages = [...uploadedImages, ...(fallbackImage ? [fallbackImage] : [])];
  const imageUrl = allImages[0] || null;
  const searchStems = buildOfferSearchStems({ title, description, country, city, category, subcategory });
  const offerHash = buildOfferHash({ title, description, country, city, category, subcategory, price });
  const duplicate = findDuplicateOffer(offerHash, req.session.user.id);
  if (duplicate) {
    const duplicateMessage = duplicate.user_id === req.session.user.id
      ? 'Похожий оффер уже существует в вашем аккаунте.'
      : 'Похожий оффер уже существует у другого пользователя.';
    return res.render('offer-form', { offer: req.body, images: [], error: duplicateMessage, formTitle: 'Создать оффер' });
  }

  const result = db.prepare(`
    INSERT INTO offers (user_id, title, description, price, country, city, category, subcategory, search_stems, offer_hash, image_url)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(req.session.user.id, title, description, price, country, city, category, subcategory, searchStems, offerHash, imageUrl);
  setOfferImages(result.lastInsertRowid, allImages);

  cityIndexCache.expiresAt = 0;
  logAction(req.session.user.id, 'offer_create', `offer_id=${result.lastInsertRowid}`);
  res.redirect(`/offers/${result.lastInsertRowid}`);
});

app.get('/offers/:id', (req, res) => {
  const offer = getOfferById(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  const canSeeInactive = Boolean(req.session.user)
    && (req.session.user.id === offer.user_id || req.session.user.role === 'admin');
  if (offer.status !== 'active' && !canSeeInactive) {
    return res.status(404).render('error', { message: 'Оффер не найден.' });
  }
  const images = getOfferImages(offer.id);
  const sellerReviewStats = db.prepare(`
    SELECT COUNT(*) AS count, ROUND(AVG(rating), 2) AS avg_rating
    FROM seller_reviews
    WHERE reviewed_user_id = ?
  `).get(offer.user_id);
  const offerReviewStats = db.prepare(`
    SELECT COUNT(*) AS count, ROUND(AVG(rating), 2) AS avg_rating
    FROM offer_reviews
    WHERE offer_id = ?
  `).get(offer.id);
  const offerReviewsRows = db.prepare(`
    SELECT r.*, u.username AS reviewer_name, u.avatar_url AS reviewer_avatar
    FROM offer_reviews r
    JOIN users u ON u.id = r.reviewer_id
    WHERE r.offer_id = ?
    ORDER BY r.created_at DESC
    LIMIT 20
  `).all(offer.id);
  const offerReviews = offerReviewsRows.map((r) => {
    const sentiment = classifyOfferReviewSentiment(r);
    return { ...r, ...sentiment };
  });
  const userOrder = req.session.user
    ? db.prepare('SELECT * FROM orders WHERE offer_id = ? AND buyer_id = ? LIMIT 1').get(offer.id, req.session.user.id)
    : null;
  const sellerOrders = (req.session.user && req.session.user.id === offer.user_id)
    ? db.prepare(`
      SELECT o.*, u.username AS buyer_username
      FROM orders o
      JOIN users u ON u.id = o.buyer_id
      WHERE o.offer_id = ?
      ORDER BY o.created_at DESC
      LIMIT 30
    `).all(offer.id)
    : [];
  const canReviewOffer = Boolean(userOrder && userOrder.status === 'completed');

  if (req.query.offer_from === 'search' && req.session.user) {
    const q = normalizeText(req.query.q || '');
    const tokens = stemWords(tokenizeSearch(q)).join(',');
    db.prepare(`
      INSERT INTO search_clicks (user_id, offer_id, query_text, query_tokens, category, subcategory, city)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      req.session.user.id,
      offer.id,
      q || null,
      tokens || null,
      normalizeText(req.query.category || '') || null,
      normalizeText(req.query.subcategory || '') || null,
      normalizeText(req.query.city || '') || null
    );
    userSearchProfileCache.delete(req.session.user.id);
    logAction(req.session.user.id, 'search_click', `offer_id=${offer.id};q=${q}`);
  }

  const myId = req.session.user?.id;
  const canEdit = myId && (myId === offer.user_id || req.session.user.role === 'admin');
  res.render('offer-detail', {
    offer,
    images,
    canEdit,
    offerReviews,
    offerReviewStats: offerReviewStats || { count: 0, avg_rating: null },
    sellerReviewStats: sellerReviewStats || { count: 0, avg_rating: null },
    userOrder: userOrder || null,
    sellerOrders,
    canReviewOffer,
  });
});

app.post('/offers/:id/order-start', requireAuth, orderWriteLimiter, (req, res) => {
  const offerId = parsePositiveInt(req.params.id);
  if (!offerId) return res.status(404).render('error', { message: 'Оффер не найден.' });
  const offer = db.prepare('SELECT id, user_id, status FROM offers WHERE id = ?').get(offerId);
  if (!offer || offer.status !== 'active') return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.user_id === req.session.user.id) return res.status(400).render('error', { message: 'Нельзя заказать собственный оффер.' });

  db.prepare(`
    INSERT INTO orders (offer_id, buyer_id, seller_id, status, buyer_confirmed, seller_confirmed)
    VALUES (?, ?, ?, 'pending', 0, 0)
    ON CONFLICT(offer_id, buyer_id) DO UPDATE SET
      status = 'pending',
      buyer_confirmed = 0,
      seller_confirmed = 0,
      updated_at = CURRENT_TIMESTAMP
  `).run(offer.id, req.session.user.id, offer.user_id);
  logAction(req.session.user.id, 'order_start', `offer_id=${offer.id};seller_id=${offer.user_id}`);
  res.redirect(`/offers/${offer.id}`);
});

app.post('/orders/:id/confirm-receipt', requireAuth, orderWriteLimiter, (req, res) => {
  const orderId = parsePositiveInt(req.params.id);
  if (!orderId) return res.status(404).render('error', { message: 'Заказ не найден.' });
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!order || order.buyer_id !== req.session.user.id) {
    return res.status(403).render('error', { message: 'Недостаточно прав для подтверждения получения.' });
  }
  db.prepare(`
    UPDATE orders
    SET buyer_confirmed = 1, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(orderId);
  const fresh = refreshOrderStatus(orderId);
  logAction(req.session.user.id, 'order_buyer_confirm', `order_id=${orderId};offer_id=${order.offer_id};status=${fresh?.status || 'pending'}`);
  res.redirect(`/offers/${order.offer_id}`);
});

app.post('/orders/:id/confirm-delivery', requireAuth, orderWriteLimiter, (req, res) => {
  const orderId = parsePositiveInt(req.params.id);
  if (!orderId) return res.status(404).render('error', { message: 'Заказ не найден.' });
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!order || order.seller_id !== req.session.user.id) {
    return res.status(403).render('error', { message: 'Недостаточно прав для подтверждения отгрузки.' });
  }
  db.prepare(`
    UPDATE orders
    SET seller_confirmed = 1, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(orderId);
  const fresh = refreshOrderStatus(orderId);
  logAction(req.session.user.id, 'order_seller_confirm', `order_id=${orderId};offer_id=${order.offer_id};status=${fresh?.status || 'pending'}`);
  res.redirect(`/offers/${order.offer_id}`);
});

app.post('/offers/:id/reviews', requireAuth, reportLimiter, (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.user_id === req.session.user.id) {
    return res.status(400).render('error', { message: 'Нельзя оставить отзыв на собственный оффер.' });
  }
  const completedOrder = db.prepare(`
    SELECT id FROM orders
    WHERE offer_id = ? AND buyer_id = ? AND status = 'completed'
    LIMIT 1
  `).get(offer.id, req.session.user.id);
  if (!completedOrder) {
    return res.status(403).render('error', { message: 'Оценка доступна только после завершенного заказа.' });
  }

  const rating = Number(req.body.rating);
  const comment = normalizeText(req.body.comment);
  const deliveryFast = parseYesNo(req.body.delivery_fast);
  const asDescribed = parseYesNo(req.body.as_described);
  const communicationOk = parseYesNo(req.body.communication_ok);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return res.status(400).render('error', { message: 'Оценка должна быть от 1 до 5.' });
  }
  if (comment.length < 5) {
    return res.status(400).render('error', { message: 'Комментарий должен быть не короче 5 символов.' });
  }
  if (comment.length > 2000) {
    return res.status(400).render('error', { message: 'Комментарий слишком длинный.' });
  }

  db.prepare(`
    INSERT INTO offer_reviews (reviewer_id, offer_id, rating, comment, delivery_fast, as_described, communication_ok)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(reviewer_id, offer_id) DO UPDATE SET
      rating = excluded.rating,
      comment = excluded.comment,
      delivery_fast = excluded.delivery_fast,
      as_described = excluded.as_described,
      communication_ok = excluded.communication_ok,
      updated_at = CURRENT_TIMESTAMP
  `).run(req.session.user.id, offer.id, rating, comment, deliveryFast, asDescribed, communicationOk);

  logAction(req.session.user.id, 'offer_review_upsert', `offer_id=${offer.id};rating=${rating}`);
  res.redirect(`/offers/${offer.id}`);
});

app.post('/users/:username/reviews', requireAuth, reportLimiter, (req, res) => {
  const username = normalizeText(req.params.username);
  const targetUser = db.prepare('SELECT id, username FROM users WHERE lower(username) = lower(?)').get(username);
  if (!targetUser) return res.status(404).render('error', { message: 'Профиль пользователя не найден.' });
  if (targetUser.id === req.session.user.id) {
    return res.status(400).render('error', { message: 'Нельзя оставить отзыв самому себе.' });
  }
  const completedDealWithSeller = db.prepare(`
    SELECT o.id
    FROM orders o
    WHERE o.buyer_id = ? AND o.seller_id = ? AND o.status = 'completed'
    LIMIT 1
  `).get(req.session.user.id, targetUser.id);
  if (!completedDealWithSeller) {
    return res.status(403).render('error', { message: 'Отзыв о продавце доступен только после завершенного заказа.' });
  }

  const rating = Number(req.body.rating);
  const comment = normalizeText(req.body.comment);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return res.status(400).render('error', { message: 'Оценка должна быть от 1 до 5.' });
  }
  if (comment.length < 5) {
    return res.status(400).render('error', { message: 'Комментарий должен быть не короче 5 символов.' });
  }
  if (comment.length > 2000) {
    return res.status(400).render('error', { message: 'Комментарий слишком длинный.' });
  }

  db.prepare(`
    INSERT INTO seller_reviews (reviewer_id, reviewed_user_id, rating, comment)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(reviewer_id, reviewed_user_id) DO UPDATE SET
      rating = excluded.rating,
      comment = excluded.comment,
      updated_at = CURRENT_TIMESTAMP
  `).run(req.session.user.id, targetUser.id, rating, comment);

  logAction(req.session.user.id, 'seller_review_upsert', `reviewed_user_id=${targetUser.id};rating=${rating}`);
  res.redirect(`/users/${encodeURIComponent(targetUser.username)}`);
});

app.get('/offers/:id/edit', requireAuth, (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.user_id !== req.session.user.id && req.session.user.role !== 'admin') {
    return res.status(403).render('error', { message: 'Недостаточно прав.' });
  }
  res.render('offer-form', { offer, images: getOfferImages(offer.id), error: null, formTitle: 'Редактировать оффер' });
});

app.put('/offers/:id', requireAuth, offerWriteLimiter, upload.array('image_files', 10), (req, res) => {
  if (!validateUploadedFilesMagic(req.files || [])) {
    return res.status(400).render('error', { message: 'Один из файлов не является корректным изображением.' });
  }
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.user_id !== req.session.user.id && req.session.user.role !== 'admin') {
    return res.status(403).render('error', { message: 'Недостаточно прав.' });
  }

  const title = normalizeText(req.body.title);
  const description = normalizeText(req.body.description);
  const country = normalizeText(req.body.country) || 'Россия';
  const city = normalizeText(req.body.city);
  const category = normalizeText(req.body.category);
  const subcategory = normalizeText(req.body.subcategory);
  const status = normalizeText(req.body.status) || 'active';
  const price = Number(req.body.price);
  if (!title || !description || !city || !category || !subcategory || Number.isNaN(price)) {
    return res.render('offer-form', { offer: { ...req.body, id: offer.id }, images: getOfferImages(offer.id), error: 'Заполните все обязательные поля.', formTitle: 'Редактировать оффер' });
  }
  if (title.length > 120 || description.length > 4000 || city.length > 80 || country.length > 80 || subcategory.length > 80) {
    return res.render('offer-form', { offer: { ...req.body, id: offer.id }, images: getOfferImages(offer.id), error: 'Превышена допустимая длина полей.', formTitle: 'Редактировать оффер' });
  }
  if (!Number.isFinite(price) || price < 0 || price > 1e11) {
    return res.render('offer-form', { offer: { ...req.body, id: offer.id }, images: getOfferImages(offer.id), error: 'Некорректная цена.', formTitle: 'Редактировать оффер' });
  }

  if (!isValidCategory(category, subcategory)) {
    return res.render('offer-form', { offer: { ...req.body, id: offer.id }, images: getOfferImages(offer.id), error: 'Выберите корректную категорию и подкатегорию.', formTitle: 'Редактировать оффер' });
  }

  const uploadedImages = extractUploadedImages(req.files || []);
  const fallbackImage = normalizeExternalImageUrl(req.body.image_url);
  const hasNewImages = uploadedImages.length > 0 || Boolean(fallbackImage);
  const existingImages = getOfferImages(offer.id);
  if (!existingImages.length && offer.image_url) existingImages.push(offer.image_url);
  const allImages = hasNewImages
    ? [...uploadedImages, ...(fallbackImage ? [fallbackImage] : [])]
    : existingImages;
  const imageUrl = allImages[0] || null;
  const searchStems = buildOfferSearchStems({ title, description, country, city, category, subcategory });
  const offerHash = buildOfferHash({ title, description, country, city, category, subcategory, price });
  const duplicate = findDuplicateOffer(offerHash, req.session.user.id, offer.id);
  if (duplicate) {
    const duplicateMessage = duplicate.user_id === req.session.user.id
      ? 'Похожий оффер уже существует в вашем аккаунте.'
      : 'Похожий оффер уже существует у другого пользователя.';
    return res.render('offer-form', { offer: { ...req.body, id: offer.id }, images: getOfferImages(offer.id), error: duplicateMessage, formTitle: 'Редактировать оффер' });
  }

  db.prepare(`
    UPDATE offers
    SET title = ?, description = ?, price = ?, country = ?, city = ?, category = ?, subcategory = ?,
        search_stems = ?, offer_hash = ?, image_url = ?, status = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(title, description, price, country, city, category, subcategory, searchStems, offerHash, imageUrl, status, req.params.id);
  if (hasNewImages) setOfferImages(offer.id, allImages);

  cityIndexCache.expiresAt = 0;
  logAction(req.session.user.id, 'offer_update', `offer_id=${req.params.id}`);
  res.redirect(`/offers/${req.params.id}`);
});

app.delete('/offers/:id', requireAuth, (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.user_id !== req.session.user.id && req.session.user.role !== 'admin') {
    return res.status(403).render('error', { message: 'Недостаточно прав.' });
  }

  db.prepare("UPDATE offers SET status = 'deleted', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(req.params.id);
  cityIndexCache.expiresAt = 0;
  logAction(req.session.user.id, 'offer_delete', `offer_id=${req.params.id}`);
  res.redirect('/my/offers');
});

app.get('/my/offers', requireAuth, (req, res) => {
  const offersRaw = db.prepare('SELECT * FROM offers WHERE user_id = ? ORDER BY created_at DESC').all(req.session.user.id);
  const offers = attachOfferSignals(offersRaw);
  res.render('my-offers', { offers });
});

app.get('/search', (req, res) => {
  const {
    q = '',
    category = '',
    subcategory = '',
    country = '',
    city = '',
    minPrice = '',
    maxPrice = '',
    sort = 'newest',
  } = req.query;

  const advancedSearchEnabled = Boolean(req.session.user);
  const userIntent = extractUsernameIntent(q);
  if (!userIntent.username) {
    const singleToken = normalizeText(q).match(/^([a-zA-Z0-9_]{2,32})$/);
    if (singleToken) {
      const existsUser = db.prepare('SELECT id FROM users WHERE lower(username) = lower(?)').get(singleToken[1]);
      if (existsUser) {
        userIntent.username = singleToken[1];
        userIntent.cleanedText = '';
        userIntent.strict = true;
      }
    }
  }
  const parsed = advancedSearchEnabled ? parsePopularSearchIntents(userIntent.cleanedText || q) : {
    semanticQuery: normalizeText(userIntent.cleanedText || q),
    city: '',
    minPrice: '',
    maxPrice: '',
    category: '',
    subcategory: '',
  };
  const resolvedCategory = advancedSearchEnabled ? (normalizeText(category) || parsed.category || '') : '';
  let resolvedSubcategory = normalizeText(subcategory) || parsed.subcategory || '';
  if (resolvedCategory && resolvedSubcategory && !isValidCategory(resolvedCategory, resolvedSubcategory)) {
    resolvedSubcategory = '';
  }
  const resolvedCountry = normalizeText(country) || '';
  const resolvedCity = normalizeText(city) || (advancedSearchEnabled ? (parsed.city || '') : '');
  const resolvedMinPrice = advancedSearchEnabled ? (normalizeText(minPrice) || parsed.minPrice || '') : '';
  const resolvedMaxPrice = advancedSearchEnabled ? (normalizeText(maxPrice) || parsed.maxPrice || '') : '';
  const semanticBase = parsed.semanticQuery || userIntent.cleanedText || normalizeText(q);
  const semanticText = (userIntent.username && !normalizeText(userIntent.cleanedText)) ? '' : semanticBase;

  let where = `offers.status = 'active'`;
  const params = [];
  const normalizedQuery = normalizeForSearch(semanticText);
  const tokenGroups = expandSearchTokenGroups(tokenizeSearch(normalizedQuery));
  const userProfile = req.session.user ? getUserSearchProfile(req.session.user.id) : null;

  if (advancedSearchEnabled && resolvedCategory) {
    where += ' AND offers.category = ?';
    params.push(resolvedCategory);
  }
  if (advancedSearchEnabled && resolvedSubcategory) {
    where += ' AND offers.subcategory = ?';
    params.push(resolvedSubcategory);
  }
  if (resolvedCountry) {
    where += ' AND offers.country LIKE ? COLLATE NOCASE';
    params.push(`%${resolvedCountry}%`);
  }
  if (resolvedCity) {
    where += ' AND offers.city LIKE ? COLLATE NOCASE';
    params.push(`%${resolvedCity}%`);
  }
  if (advancedSearchEnabled && resolvedMinPrice) {
    where += ' AND offers.price >= ?';
    params.push(Number(resolvedMinPrice));
  }
  if (advancedSearchEnabled && resolvedMaxPrice) {
    where += ' AND offers.price <= ?';
    params.push(Number(resolvedMaxPrice));
  }
  if (userIntent.username) {
    if (userIntent.strict) {
      where += ' AND lower(users.username) = lower(?)';
      params.push(userIntent.username);
    } else {
      where += ' AND lower(users.username) LIKE lower(?)';
      params.push(`%${userIntent.username}%`);
    }
  }

  let orderBy = 'offers.created_at DESC';
  if (sort === 'price_asc') orderBy = 'offers.price ASC';
  if (sort === 'price_desc') orderBy = 'offers.price DESC';
  if (sort === 'oldest') orderBy = 'offers.created_at ASC';

  let offers = [];
  if (!normalizedQuery) {
    offers = db.prepare(`
      SELECT offers.*, users.username, users.avatar_url AS seller_avatar
      FROM offers
      JOIN users ON users.id = offers.user_id
      WHERE ${where}
      ORDER BY ${orderBy}
      LIMIT 100
    `).all(...params);
  } else if (!advancedSearchEnabled) {
    const qLike = `%${normalizedQuery}%`;
    offers = db.prepare(`
      SELECT offers.*, users.username, users.avatar_url AS seller_avatar
      FROM offers
      JOIN users ON users.id = offers.user_id
      WHERE ${where}
        AND (
          lower(offers.title) LIKE ?
          OR lower(offers.description) LIKE ?
          OR lower(users.username) LIKE ?
        )
      ORDER BY ${orderBy}
      LIMIT 100
    `).all(...params, qLike, qLike, qLike);
  } else {
    const candidatesById = new Map();
    const ftsQuery = buildFtsSearchQuery(tokenGroups);
    const stemTokens = stemWords(tokenizeSearch(normalizedQuery));
    const qLike = `%${normalizedQuery}%`;

    if (ftsQuery) {
      try {
        const ftsRows = db.prepare(`
          SELECT offers.*, users.username, users.avatar_url AS seller_avatar, bm25(offers_fts, 2.0, 1.0) AS fts_rank
          FROM offers_fts
          JOIN offers ON offers_fts.rowid = offers.id
          JOIN users ON users.id = offers.user_id
          WHERE ${where}
            AND offers_fts MATCH ?
          ORDER BY fts_rank ASC
          LIMIT ${SEARCH_CANDIDATE_FTS_LIMIT}
        `).all(...params, ftsQuery);

        for (const row of ftsRows) candidatesById.set(row.id, row);
      } catch (e) {
        // Fallback below handles malformed inputs and edge tokenizer cases.
      }
    }

    const stemPredicate = stemTokens.length
      ? ` OR ${stemTokens.map(() => "(',' || offers.search_stems || ',') LIKE ?").join(' OR ')}`
      : '';
    const stemParams = stemTokens.map((token) => `%,${token},%`);
    const fallbackRows = db.prepare(`
      SELECT offers.*, users.username, users.avatar_url AS seller_avatar, NULL AS fts_rank
      FROM offers
      JOIN users ON users.id = offers.user_id
      WHERE ${where}
        AND (
          lower(offers.title) LIKE ?
          OR lower(offers.description) LIKE ?
          OR lower(offers.subcategory) LIKE ?
          OR lower(offers.city) LIKE ?
          ${stemPredicate}
        )
      ORDER BY offers.created_at DESC
      LIMIT ${SEARCH_CANDIDATE_FALLBACK_LIMIT}
    `).all(...params, qLike, qLike, qLike, qLike, ...stemParams);

    for (const row of fallbackRows) {
      if (!candidatesById.has(row.id)) candidatesById.set(row.id, row);
    }

    offers = Array.from(candidatesById.values())
      .map((offer) => {
        const semantic = semanticScoreOffer(offer, normalizedQuery, tokenGroups);
        const personalized = personalizationBoostOffer(offer, userProfile);
        const ftsBoost = Number.isFinite(offer.fts_rank) ? (26 / (1 + Math.abs(offer.fts_rank))) : 0;
        return {
          ...offer,
          semantic_score: semantic + personalized + ftsBoost,
        };
      })
      .filter((offer) => offer.semantic_score > 0)
      .sort((a, b) => {
        const bySemantic = b.semantic_score - a.semantic_score;
        if (bySemantic !== 0) return bySemantic;
        return compareBySort(a, b, sort);
      })
      .slice(0, 100);

    // If semantic ranking became too strict, return classic fallback candidates instead of empty output.
    if (!offers.length) {
      offers = fallbackRows
        .sort((a, b) => compareBySort(a, b, sort))
        .slice(0, 100);
    }
  }

  offers = attachOfferSignals(offers);

  res.render('home', {
    latestOffers: offers,
    filters: {
      ...req.query,
      category: resolvedCategory,
      subcategory: resolvedSubcategory,
      country: resolvedCountry,
      city: resolvedCity,
      minPrice: resolvedMinPrice,
      maxPrice: resolvedMaxPrice,
    },
    aboutBlock: true,
    advancedSearchEnabled,
    trackingQuery: buildSearchTrackingQuery({
      ...req.query,
      category: resolvedCategory,
      subcategory: resolvedSubcategory,
      country: resolvedCountry,
      city: resolvedCity,
      minPrice: resolvedMinPrice,
      maxPrice: resolvedMaxPrice,
    }),
    resultsCount: offers.length,
    relaxLinks: !offers.length ? [
      {
        label: 'Убрать город',
        href: buildSearchUrl({
          ...req.query,
          q,
          category: resolvedCategory,
          subcategory: resolvedSubcategory,
          country: resolvedCountry,
          city: resolvedCity,
          minPrice: resolvedMinPrice,
          maxPrice: resolvedMaxPrice,
          sort,
        }, { city: '' }),
      },
      {
        label: 'Убрать категорию',
        href: buildSearchUrl({
          ...req.query,
          q,
          category: resolvedCategory,
          subcategory: resolvedSubcategory,
          country: resolvedCountry,
          city: resolvedCity,
          minPrice: resolvedMinPrice,
          maxPrice: resolvedMaxPrice,
          sort,
        }, { category: '', subcategory: '' }),
      },
      {
        label: 'Убрать цену',
        href: buildSearchUrl({
          ...req.query,
          q,
          category: resolvedCategory,
          subcategory: resolvedSubcategory,
          country: resolvedCountry,
          city: resolvedCity,
          minPrice: resolvedMinPrice,
          maxPrice: resolvedMaxPrice,
          sort,
        }, { minPrice: '', maxPrice: '' }),
      },
      {
        label: 'Только по запросу',
        href: buildSearchUrl({ q }),
      },
    ] : [],
  });
});

app.post('/offers/:id/report', requireAuth, reportLimiter, (req, res) => {
  const reason = normalizeText(req.body.reason);
  if (!reason || reason.length < 10) {
    return res.status(400).render('error', { message: 'Причина репорта должна быть не короче 10 символов.' });
  }
  if (reason.length > 2000) {
    return res.status(400).render('error', { message: 'Причина репорта слишком длинная.' });
  }

  const offer = db.prepare('SELECT id FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });

  db.prepare(`
    INSERT INTO reports (reporter_id, target_type, target_id, reason)
    VALUES (?, 'offer', ?, ?)
  `).run(req.session.user.id, req.params.id, reason);

  logAction(req.session.user.id, 'report_create', `offer_id=${req.params.id}`);
  res.redirect(`/offers/${req.params.id}`);
});

app.get('/my/reports', requireAuth, (req, res) => {
  const reports = db.prepare(`
    SELECT r.*, o.title AS offer_title, ra.username AS resolver_name
    FROM reports r
    LEFT JOIN offers o ON o.id = r.target_id AND r.target_type = 'offer'
    LEFT JOIN users ra ON ra.id = r.resolved_by
    WHERE r.reporter_id = ?
    ORDER BY r.created_at DESC
  `).all(req.session.user.id);
  res.render('my-reports', { reports });
});

app.get('/chats', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT m.offer_id, m.sender_id, m.receiver_id, m.body, m.message_type, m.created_at, o.title AS offer_title
    FROM messages m
    JOIN offers o ON o.id = m.offer_id
    WHERE m.sender_id = ? OR m.receiver_id = ?
    ORDER BY m.created_at DESC
  `).all(req.session.user.id, req.session.user.id);

  const seen = new Map();
  for (const row of rows) {
    const peerId = row.sender_id === req.session.user.id ? row.receiver_id : row.sender_id;
    const key = `${row.offer_id}:${peerId}`;
    if (!seen.has(key)) {
      const peer = db.prepare('SELECT username, avatar_url FROM users WHERE id = ?').get(peerId);
      seen.set(key, {
        offer_id: row.offer_id,
        offer_title: row.offer_title,
        peer_id: peerId,
        peer_name: peer?.username || 'Unknown',
        peer_avatar: peer?.avatar_url || null,
        last_message_at: row.created_at,
        last_body: row.message_type === 'image' ? 'Фотография' : row.body,
      });
    }
  }

  res.render('chats', { dialogs: Array.from(seen.values()) });
});

app.post('/offers/:id/chat-start', requireAuth, (req, res) => {
  const offerId = parsePositiveInt(req.params.id);
  if (!offerId) return res.status(404).render('error', { message: 'Оффер не найден.' });
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(offerId);
  if (!offer) return res.status(404).render('error', { message: 'Оффер не найден.' });
  if (offer.status !== 'active') return res.status(404).render('error', { message: 'Оффер недоступен для чата.' });
  if (offer.user_id === req.session.user.id) return res.redirect(`/offers/${offer.id}`);

  const seller = db.prepare('SELECT allow_messages FROM users WHERE id = ?').get(offer.user_id);
  if (!seller?.allow_messages) {
    return res.status(403).render('error', { message: 'Продавец отключил входящие сообщения.' });
  }

  res.redirect(`/chats/${offer.id}/${offer.user_id}`);
});

app.get('/chats/:offerId/:peerId', requireAuth, (req, res) => {
  const offerId = parsePositiveInt(req.params.offerId);
  const peerId = parsePositiveInt(req.params.peerId);
  if (!offerId || !peerId) return res.status(404).render('error', { message: 'Чат не найден.' });
  const offer = db.prepare('SELECT id, title, user_id FROM offers WHERE id = ?').get(offerId);
  const peer = db.prepare('SELECT id, username, avatar_url FROM users WHERE id = ?').get(peerId);
  if (!offer || !peer) return res.status(404).render('error', { message: 'Чат не найден.' });
  if (!canUseOfferChat(req.session.user, peerId, offer)) {
    return res.status(403).render('error', { message: 'Недостаточно прав для доступа к этому чату.' });
  }

  const messages = db.prepare(`
    SELECT m.*, s.username AS sender_name
    FROM messages m
    JOIN users s ON s.id = m.sender_id
    WHERE m.offer_id = ?
      AND ((m.sender_id = ? AND m.receiver_id = ?) OR (m.sender_id = ? AND m.receiver_id = ?))
    ORDER BY m.created_at ASC
  `).all(offerId, req.session.user.id, peerId, peerId, req.session.user.id);

  res.render('chat-room', { offer, peer, messages });
});

app.post('/chats/:offerId/:peerId/message', requireAuth, chatWriteLimiter, (req, res) => {
  const offerId = parsePositiveInt(req.params.offerId);
  const peerId = parsePositiveInt(req.params.peerId);
  if (!offerId || !peerId) return res.status(404).json({ ok: false, message: 'Чат не найден' });
  const offer = db.prepare('SELECT id, user_id FROM offers WHERE id = ?').get(offerId);
  if (!offer || !canUseOfferChat(req.session.user, peerId, offer)) {
    return res.status(403).json({ ok: false, message: 'Недостаточно прав для отправки сообщения' });
  }
  const body = normalizeText(req.body.body);
  if (!body) return res.status(400).json({ ok: false, message: 'Пустое сообщение' });
  if (body.length > 2000) return res.status(400).json({ ok: false, message: 'Сообщение слишком длинное' });

  const peer = db.prepare('SELECT allow_messages FROM users WHERE id = ?').get(peerId);
  if (!peer) return res.status(404).json({ ok: false, message: 'Собеседник не найден' });
  if (!peer?.allow_messages && req.session.user.role !== 'admin') {
    return res.status(403).json({ ok: false, message: 'Пользователь отключил сообщения' });
  }

  const result = db.prepare(`
    INSERT INTO messages (offer_id, sender_id, receiver_id, body, message_type)
    VALUES (?, ?, ?, ?, 'text')
  `).run(offerId, req.session.user.id, peerId, body);

  const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(result.lastInsertRowid);
  logAction(req.session.user.id, 'chat_send', `offer_id=${offerId};to=${peerId}`);

  const room = roomName(Number(offerId), Number(req.session.user.id), Number(peerId));
  io.to(room).emit('chat:new-message', {
    id: msg.id,
    offerId: Number(offerId),
    senderId: req.session.user.id,
    senderName: req.session.user.username,
    body: msg.body,
    messageType: msg.message_type,
    imageUrl: msg.image_url,
    createdAt: msg.created_at,
  });

  res.json({ ok: true });
});

app.post('/chats/:offerId/:peerId/image', requireAuth, chatWriteLimiter, upload.single('image'), (req, res) => {
  const offerId = parsePositiveInt(req.params.offerId);
  const peerId = parsePositiveInt(req.params.peerId);
  if (!offerId || !peerId) return res.status(404).json({ ok: false, message: 'Чат не найден' });
  const offer = db.prepare('SELECT id, user_id FROM offers WHERE id = ?').get(offerId);
  if (!offer || !canUseOfferChat(req.session.user, peerId, offer)) {
    return res.status(403).json({ ok: false, message: 'Недостаточно прав для отправки изображения' });
  }
  if (!req.file) return res.status(400).json({ ok: false, message: 'Изображение не загружено' });
  if (!validateUploadedFileMagic(req.file)) return res.status(400).json({ ok: false, message: 'Файл не является корректным изображением' });

  const peer = db.prepare('SELECT allow_messages FROM users WHERE id = ?').get(peerId);
  if (!peer) return res.status(404).json({ ok: false, message: 'Собеседник не найден' });
  if (!peer?.allow_messages && req.session.user.role !== 'admin') {
    return res.status(403).json({ ok: false, message: 'Пользователь отключил сообщения' });
  }

  const imageUrl = `/uploads/${req.file.filename}`;
  const result = db.prepare(`
    INSERT INTO messages (offer_id, sender_id, receiver_id, body, message_type, image_url)
    VALUES (?, ?, ?, ?, 'image', ?)
  `).run(offerId, req.session.user.id, peerId, '[image]', imageUrl);

  const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(result.lastInsertRowid);
  logAction(req.session.user.id, 'chat_send_image', `offer_id=${offerId};to=${peerId}`);

  const room = roomName(Number(offerId), Number(req.session.user.id), Number(peerId));
  io.to(room).emit('chat:new-message', {
    id: msg.id,
    offerId: Number(offerId),
    senderId: req.session.user.id,
    senderName: req.session.user.username,
    body: msg.body,
    messageType: msg.message_type,
    imageUrl: msg.image_url,
    createdAt: msg.created_at,
  });

  res.json({ ok: true, imageUrl });
});

app.get('/admin', requireAdmin, (req, res) => {
  const stats = {
    users: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
    offers: db.prepare('SELECT COUNT(*) AS c FROM offers').get().c,
    reportsOpen: db.prepare("SELECT COUNT(*) AS c FROM reports WHERE status = 'open'").get().c,
    messages: db.prepare('SELECT COUNT(*) AS c FROM messages').get().c,
  };
  res.render('admin/index', { stats });
});

app.get('/admin/reports', requireAdmin, (req, res) => {
  const reports = db.prepare(`
    SELECT r.*, u.username AS reporter_name, o.title AS offer_title
    FROM reports r
    JOIN users u ON u.id = r.reporter_id
    LEFT JOIN offers o ON o.id = r.target_id AND r.target_type = 'offer'
    ORDER BY r.created_at DESC
  `).all();
  res.render('admin/reports', { reports });
});

app.post('/admin/reports/:id/resolve', requireAdmin, (req, res) => {
  const measure = normalizeText(req.body.measure || 'reviewed');
  const adminNote = normalizeText(req.body.admin_note || '');
  const report = db.prepare('SELECT * FROM reports WHERE id = ?').get(req.params.id);
  if (report && report.target_type === 'offer') {
    const targetOffer = db.prepare('SELECT * FROM offers WHERE id = ?').get(report.target_id);
    if (targetOffer) {
      if (measure === 'offer_archived') {
        db.prepare("UPDATE offers SET status = 'archived', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(targetOffer.id);
        logAction(req.session.user.id, 'offer_archive_by_report', `offer_id=${targetOffer.id};report_id=${report.id}`);
      }
      if (measure === 'user_blocked') {
        db.prepare('UPDATE users SET blocked = 1 WHERE id = ?').run(targetOffer.user_id);
        logAction(req.session.user.id, 'user_block_by_report', `user_id=${targetOffer.user_id};report_id=${report.id}`);
      }
    }
  }
  db.prepare(`
    UPDATE reports
    SET status = 'resolved', measure = ?, admin_note = ?, resolved_by = ?, resolved_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(measure, adminNote || null, req.session.user.id, req.params.id);
  logAction(req.session.user.id, 'report_resolve', `report_id=${req.params.id};measure=${measure}`);
  res.redirect('/admin/reports');
});

app.get('/admin/users', requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT id, username, role, blocked, phone, location, show_phone, show_location, allow_messages, created_at
    FROM users
    ORDER BY created_at DESC
  `).all();
  res.render('admin/users', { users });
});

app.post('/admin/users/:id/toggle-block', requireAdmin, (req, res) => {
  const user = db.prepare('SELECT blocked, username FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.redirect('/admin/users');
  const blocked = user.blocked ? 0 : 1;
  db.prepare('UPDATE users SET blocked = ? WHERE id = ?').run(blocked, req.params.id);
  logAction(req.session.user.id, 'user_block_toggle', `target=${user.username};blocked=${blocked}`);
  res.redirect('/admin/users');
});

app.get('/admin/offers', requireAdmin, (req, res) => {
  const offers = db.prepare(`
    SELECT offers.*, users.username
    FROM offers
    JOIN users ON users.id = offers.user_id
    ORDER BY offers.created_at DESC
  `).all();
  res.render('admin/offers', { offers });
});

app.get('/admin/logs', requireAdmin, (req, res) => {
  const logs = db.prepare(`
    SELECT logs.*, users.username
    FROM logs
    LEFT JOIN users ON users.id = logs.user_id
    ORDER BY logs.created_at DESC
    LIMIT 300
  `).all();
  res.render('admin/logs', { logs });
});

app.use((_, res) => res.status(404).render('error', { message: 'Страница не найдена.' }));

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError || /изображения/.test(err.message || '')) {
    return res.status(400).render('error', { message: `Ошибка загрузки файла: ${err.message}` });
  }
  console.error(err);
  logAction(req.session?.user?.id || null, 'server_error', `${req.method} ${req.originalUrl}`);
  return res.status(500).render('error', { message: 'Внутренняя ошибка сервера. Попробуйте позже.' });
});

io.use((socket, next) => sessionMiddleware(socket.request, {}, next));

function roomName(offerId, a, b) {
  const sorted = [a, b].sort((x, y) => x - y);
  return `room:${offerId}:${sorted[0]}:${sorted[1]}`;
}

io.on('connection', (socket) => {
  const user = socket.request.session?.user;
  if (!user) {
    socket.disconnect(true);
    return;
  }

  socket.on('chat:join', ({ offerId, peerId }) => {
    const numericOfferId = Number(offerId);
    const numericPeerId = Number(peerId);
    if (!Number.isInteger(numericOfferId) || numericOfferId <= 0 || !Number.isInteger(numericPeerId) || numericPeerId <= 0) {
      return;
    }
    const offer = db.prepare('SELECT id, user_id FROM offers WHERE id = ?').get(numericOfferId);
    if (!offer || !canUseOfferChat(user, numericPeerId, offer)) {
      return;
    }
    socket.join(roomName(numericOfferId, Number(user.id), numericPeerId));
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Marketplace app running on http://localhost:${PORT}`);
});
