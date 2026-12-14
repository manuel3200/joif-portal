'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const sqlite3 = require('sqlite3').verbose();

const scryptAsync = promisify(crypto.scrypt);
const SCRYPT_KEYLEN = 64;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

async function hashAdminPassword(password) {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('La contraseña de administrador debe tener al menos 8 caracteres.');
  }
  const saltHex = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, saltHex, SCRYPT_KEYLEN, SCRYPT_PARAMS);
  return `scrypt$${saltHex}$${derived.toString('hex')}`;
}

async function verifyAdminPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, saltHex, hashHex] = parts;
  if (!saltHex || !hashHex || hashHex.length % 2 !== 0) return false;
  try {
    const expectedBuf = Buffer.from(hashHex, 'hex');
    const derivedBuf = await scryptAsync(password, saltHex, expectedBuf.length, SCRYPT_PARAMS);
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

function createDatabase(options = {}) {
  const dbPath = options.dbPath || process.env.DATA_PATH || process.env.DB_PATH || path.resolve(__dirname, 'portal.sqlite');
  const dbDir = path.dirname(dbPath);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  const db = new sqlite3.Database(dbPath);
  db.run('PRAGMA journal_mode = WAL;');
  db.run('PRAGMA synchronous = NORMAL;');

  const query = (sql, params = []) => {
    return new Promise((resolve, reject) => {
      const trimmed = sql.trim().toUpperCase();
      if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
        db.all(sql, params, (err, rows) => {
          if (err) return reject(err);
          resolve({ rows, rowCount: rows.length });
        });
      } else {
        db.run(sql, params, function (err) {
          if (err) return reject(err);
          resolve({ changes: this.changes, lastID: this.lastID, rowCount: this.changes });
        });
      }
    });
  };

  const init = async () => {
    await query(`
      CREATE TABLE IF NOT EXISTS servers (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        country_code TEXT NOT NULL DEFAULT 'US',
        country_name TEXT NOT NULL DEFAULT 'Estados Unidos',
        flag TEXT NOT NULL DEFAULT '🇺🇸',
        domain TEXT NOT NULL,
        ip TEXT NOT NULL,
        ssh_port INTEGER NOT NULL DEFAULT 22,
        proxy_port INTEGER NOT NULL DEFAULT 80,
        ssl_port INTEGER NOT NULL DEFAULT 443,
        udpgw_port INTEGER NOT NULL DEFAULT 7300,
        api_url TEXT NOT NULL,
        api_secret TEXT NOT NULL DEFAULT '',
        payload_template TEXT NOT NULL DEFAULT '',
        daily_limit INTEGER NOT NULL DEFAULT 50,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        server_id TEXT NOT NULL,
        username TEXT NOT NULL,
        password TEXT NOT NULL DEFAULT '',
        created_by_ip TEXT NOT NULL,
        expires_at DATETIME NOT NULL,
        api_key_id INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (server_id) REFERENCES servers(id)
      );
    `);

    // Migración idempotente para bases existentes sin columna api_key_id
    const accCols = await query('PRAGMA table_info(accounts)');
    const hasApiKeyId = Array.isArray(accCols.rows) && accCols.rows.some((c) => c.name === 'api_key_id');
    if (!hasApiKeyId) {
      await query('ALTER TABLE accounts ADD COLUMN api_key_id INTEGER');
    }
    await query('CREATE INDEX IF NOT EXISTS idx_accounts_api_key_created ON accounts (api_key_id, created_at)');
    await query('CREATE INDEX IF NOT EXISTS idx_accounts_server_created ON accounts (server_id, created_at)');

    await query(`
      CREATE TABLE IF NOT EXISTS admin_config (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS api_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_token TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL DEFAULT 'Token Principal Reseller',
        role TEXT NOT NULL DEFAULT 'reseller',
        is_active INTEGER NOT NULL DEFAULT 1,
        daily_limit INTEGER NOT NULL DEFAULT 500,
        total_created INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_used_at DATETIME
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS verification_tokens (
        code TEXT PRIMARY KEY,
        telegram_user_id TEXT NOT NULL,
        telegram_username TEXT,
        expires_at DATETIME NOT NULL,
        is_used INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS webhook_events (
        provider TEXT NOT NULL,
        event_id TEXT NOT NULL,
        status TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        updated_at_ms INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (provider, event_id)
      );
    `);

    const whCols = await query('PRAGMA table_info(webhook_events)');
    const hasWhUpdatedAt = Array.isArray(whCols.rows) && whCols.rows.some((c) => c.name === 'updated_at_ms');
    if (!hasWhUpdatedAt) {
      await query('ALTER TABLE webhook_events ADD COLUMN updated_at_ms INTEGER');
    }

    await query(`
      CREATE TABLE IF NOT EXISTS payment_orders (
        order_id TEXT PRIMARY KEY,
        subscription_id TEXT NOT NULL,
        plan_id INTEGER,
        days INTEGER NOT NULL,
        expected_amount_cents INTEGER NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        created_at_ms INTEGER NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_plans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        tier TEXT NOT NULL DEFAULT 'VIP',
        max_slots INTEGER NOT NULL DEFAULT 10,
        duration_days INTEGER NOT NULL DEFAULT 30,
        price_ars REAL NOT NULL DEFAULT 0,
        price_usd REAL NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'reseller',
        auspex_reseller_id TEXT UNIQUE NOT NULL,
        parent_reseller_id TEXT,
        auspex_delegate_key_enc TEXT,
        tokens_valid_after_ms INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS topup_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT UNIQUE NOT NULL,
        account_id INTEGER,
        auspex_reseller_id TEXT NOT NULL,
        amount_usd_cents INTEGER NOT NULL,
        amount_milles INTEGER NOT NULL,
        provider TEXT NOT NULL DEFAULT 'MANUAL',
        external_receipt_ref TEXT UNIQUE NOT NULL,
        note TEXT,
        status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
        reviewed_by TEXT,
        review_note TEXT,
        auspex_topup_id TEXT,
        created_at_ms INTEGER NOT NULL,
        reviewed_at_ms INTEGER
      );
    `);
    await query('CREATE INDEX IF NOT EXISTS idx_topup_requests_reseller_status ON topup_requests (auspex_reseller_id, status, created_at_ms)');

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_api_keys_v2 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_id TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        auspex_reseller_id TEXT,
        role TEXT NOT NULL DEFAULT 'reseller',
        key_prefix TEXT NOT NULL,
        key_hash TEXT UNIQUE NOT NULL,
        daily_limit INTEGER NOT NULL DEFAULT 500,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL,
        last_used_at_ms INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER
      );
    `);
    await query('CREATE INDEX IF NOT EXISTS idx_rkey_v2_reseller ON reseller_api_keys_v2 (auspex_reseller_id, is_active)');

    // Sembrar API Key por defecto si no existe
    const keysCount = await query("SELECT COUNT(*) as count FROM api_keys");
    if (!keysCount.rows[0]?.count) {
      const initialKey = 'joif_live_' + crypto.randomBytes(24).toString('hex');
      await query("INSERT INTO api_keys (key_token, name) VALUES (?, 'Token Principal JOIF Reseller')", [initialKey]);
    }

    // Inicializar hash scrypt de contraseña admin si se proveyó por options o env y aún no existe
    const initialAdminPassword = options.adminPassword || process.env.ADMIN_PASSWORD;
    const existingAdminHash = await query("SELECT value FROM admin_config WHERE key = 'admin_password_hash'");
    if (existingAdminHash.rowCount === 0 && typeof initialAdminPassword === 'string' && initialAdminPassword.length >= 8) {
      const hashed = await hashAdminPassword(initialAdminPassword);
      await query("INSERT INTO admin_config (key, value) VALUES ('admin_password_hash', ?)", [hashed]);
      await query("DELETE FROM admin_config WHERE key = 'admin_password'");
    }

    // Persistir JWT_SECRET seguro (>= 32 bytes / 64 hex chars) en admin_config si no se pasó por options/env
    const providedJwtSecret = options.jwtSecret || process.env.JWT_SECRET;
    const hasValidExternalJwt = typeof providedJwtSecret === 'string' && Buffer.byteLength(providedJwtSecret, 'utf8') >= 32;
    if (!hasValidExternalJwt) {
      const existingJwt = await query("SELECT value FROM admin_config WHERE key = 'jwt_secret'");
      if (existingJwt.rowCount === 0 || Buffer.byteLength(existingJwt.rows[0]?.value || '', 'utf8') < 32) {
        const generatedSecret = crypto.randomBytes(32).toString('hex');
        await query(`
          INSERT INTO admin_config (key, value) VALUES ('jwt_secret', ?)
          ON CONFLICT(key) DO UPDATE SET value = excluded.value
        `, [generatedSecret]);
      }
    }

    // Sembrar configuraciones por defecto (sin admin_password en texto plano)
    const defaultConfigs = [
      { key: 'reseller_api_enabled', value: 'true' },
      { key: 'reseller_limit_gb', value: 'true' },
      { key: 'default_account_duration_days', value: '2' },
      { key: 'site_title', value: 'JOIF Cloud' },
      { key: 'telegram_verification_enabled', value: 'false' },
      { key: 'telegram_bot_token', value: '' },
      { key: 'telegram_group_id', value: '' },
      { key: 'telegram_group_link', value: '' },
      { key: 'telegram_bot_username', value: '' },
      { key: 'legacy_reseller_v1_enabled', value: 'true' }
    ];

    for (const item of defaultConfigs) {
      const existing = await query("SELECT value FROM admin_config WHERE key = ?", [item.key]);
      if (existing.rowCount === 0) {
        await query("INSERT INTO admin_config (key, value) VALUES (?, ?)", [item.key, item.value]);
      }
    }
  };

  const ready = init();

  return {
    db,
    dbPath,
    query: async (sql, params) => {
      await ready;
      return query(sql, params);
    },
    ready,
    close: () => new Promise((resolve) => db.close(resolve))
  };
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

module.exports = {
  createDatabase,
  hashAdminPassword,
  verifyAdminPassword,
  sha256Hex
};
