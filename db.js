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

    // --- FASE V3: FX ARS/USDT, Niveles TYRO..PRAETOR, Overrides, Cupones, Marca Blanca & Compilador APK ---
    const topupCols = await query('PRAGMA table_info(topup_requests)');
    const topupColNames = new Set((topupCols.rows || []).map((c) => c.name));
    if (!topupColNames.has('rate_ars_per_usdt')) {
      await query('ALTER TABLE topup_requests ADD COLUMN rate_ars_per_usdt REAL');
    }
    if (!topupColNames.has('amount_ars')) {
      await query('ALTER TABLE topup_requests ADD COLUMN amount_ars REAL');
    }
    if (!topupColNames.has('rate_locked_until_ms')) {
      await query('ALTER TABLE topup_requests ADD COLUMN rate_locked_until_ms INTEGER');
    }
    if (!topupColNames.has('coupon_code')) {
      await query('ALTER TABLE topup_requests ADD COLUMN coupon_code TEXT');
    }

    await query(`
      CREATE TABLE IF NOT EXISTS fx_rates_cache (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        rate_ars_per_usdt REAL NOT NULL,
        source TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        spread_pct REAL NOT NULL DEFAULT 0,
        manual_override_ars REAL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_tiers (
        tier_code TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        price_ars REAL NOT NULL DEFAULT 0,
        included_seats INTEGER NOT NULL DEFAULT 0,
        discount_3m_pct REAL NOT NULL DEFAULT 0,
        discount_6m_pct REAL NOT NULL DEFAULT 0,
        build_quota INTEGER NOT NULL DEFAULT 0,
        extra_build_jcr REAL NOT NULL DEFAULT 2.0,
        daily_trials INTEGER NOT NULL DEFAULT 5,
        extra_credit_discount_pct REAL NOT NULL DEFAULT 0,
        hwid_reset_limit INTEGER NOT NULL DEFAULT 4,
        powered_by_joif INTEGER NOT NULL DEFAULT 1,
        can_whitelabel INTEGER NOT NULL DEFAULT 0,
        can_sub_resellers INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL
      );
    `);

    const tierCols = await query('PRAGMA table_info(reseller_tiers)');
    const tierColNames = new Set((tierCols.rows || []).map((c) => c.name));
    if (!tierColNames.has('hwid_reset_limit')) {
      await query('ALTER TABLE reseller_tiers ADD COLUMN hwid_reset_limit INTEGER NOT NULL DEFAULT 4');
    }
    if (!tierColNames.has('can_whitelabel')) {
      await query('ALTER TABLE reseller_tiers ADD COLUMN can_whitelabel INTEGER NOT NULL DEFAULT 0');
    }
    if (!tierColNames.has('can_sub_resellers')) {
      await query('ALTER TABLE reseller_tiers ADD COLUMN can_sub_resellers INTEGER NOT NULL DEFAULT 0');
    }

    const nowMs = Date.now();
    const defaultTiers = [
      ['BASE', 'Nivel 0 Base', 0, 0, 0, 0, 0, 2.0, 5, 0, 4, 1, 0, 0],
      ['TYRO', 'TYRO', 30000, 7, 5, 10, 3, 2.0, 5, 0, 4, 1, 1, 0],
      ['CUSTOS', 'CUSTOS', 45000, 15, 5, 10, 3, 1.5, 10, 5, 4, 0, 1, 0],
      ['QUAESITOR', 'QUAESITOR', 60000, 25, 5, 10, 20, 1.0, 15, 10, 4, 0, 1, 0],
      ['PRAETOR', 'PRAETOR', 75000, 40, 10, 20, 20, 0.5, 20, 15, -1, 0, 1, 1]
    ];
    for (const t of defaultTiers) {
      await query(
        `INSERT OR IGNORE INTO reseller_tiers
         (tier_code, display_name, price_ars, included_seats, discount_3m_pct, discount_6m_pct, build_quota, extra_build_jcr, daily_trials, extra_credit_discount_pct, hwid_reset_limit, powered_by_joif, can_whitelabel, can_sub_resellers, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [...t, nowMs]
      );
    }

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_overrides (
        auspex_reseller_id TEXT PRIMARY KEY,
        tier_code TEXT,
        custom_seats INTEGER,
        custom_price_ars REAL,
        custom_build_quota INTEGER,
        custom_daily_trials INTEGER,
        custom_hwid_resets INTEGER,
        powered_by_joif INTEGER,
        can_create_userpass INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS coupons (
        code TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        value REAL NOT NULL,
        max_uses INTEGER NOT NULL DEFAULT 1,
        used_count INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_by TEXT,
        created_at_ms INTEGER NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS coupon_redemptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL,
        auspex_reseller_id TEXT NOT NULL,
        redeemed_at_ms INTEGER NOT NULL,
        UNIQUE(code, auspex_reseller_id)
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS reseller_brand_configs (
        auspex_reseller_id TEXT PRIMARY KEY,
        slug TEXT UNIQUE,
        app_name TEXT,
        package_name TEXT,
        package_locked INTEGER NOT NULL DEFAULT 0,
        service_mode TEXT NOT NULL DEFAULT 'VIP_ONLY',
        countries_json TEXT NOT NULL DEFAULT '[]',
        methods_json TEXT NOT NULL DEFAULT '[]',
        dns_profile TEXT NOT NULL DEFAULT 'default',
        banner_html_sanitized TEXT NOT NULL DEFAULT '',
        ui_theme_json TEXT NOT NULL DEFAULT '{}',
        theme_history_json TEXT NOT NULL DEFAULT '[]',
        whatsapp_template TEXT NOT NULL DEFAULT '',
        logo_png_base64 TEXT,
        keystore_enc TEXT,
        latest_apk_url TEXT,
        latest_apk_sha256 TEXT,
        latest_apk_version TEXT,
        builds_used_month INTEGER NOT NULL DEFAULT 0,
        builds_month_key TEXT NOT NULL DEFAULT '',
        updated_at_ms INTEGER NOT NULL
      );
    `);

    await query(`
      CREATE TABLE IF NOT EXISTS apk_build_jobs (
        job_id TEXT PRIMARY KEY,
        auspex_reseller_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'QUEUED',
        version_name TEXT NOT NULL,
        apk_url TEXT,
        apk_sha256 TEXT,
        is_extra_paid INTEGER NOT NULL DEFAULT 0,
        cost_jcr REAL NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
    `);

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
      { key: 'legacy_reseller_v1_enabled', value: 'true' },
      { key: 'recharge_cbu_alias', value: '' },
      { key: 'recharge_usdt_bep20', value: '' },
      { key: 'recharge_usdt_trc20', value: '' },
      { key: 'recharge_qr_url', value: '' },
      { key: 'recharge_instructions', value: 'Transferí el monto exacto en ARS o USDT y subí el comprobante.' },
      { key: 'android_base_version', value: '1.0.0' },
      { key: 'global_emergency_notice_json', value: '{"enabled":false,"scope":"ALL_APKS","message":""}' }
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
