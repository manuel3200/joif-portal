'use strict';

const express = require('express');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDatabase, hashAdminPassword, verifyAdminPassword } = require('./db');
const { checkEdgeHealth, createEdgeAccount, deleteEdgeAccount } = require('./server-client');
const { createAuspexClient, AuspexError } = require('./auspex-client');
const { TelegramService } = require('./telegram-service');

require('dotenv').config();

const PORT = Number(process.env.PORT) || 3000;
const CAPTCHA_SECRET = process.env.CAPTCHA_SECRET || crypto.randomBytes(32).toString('hex');

const AUSPEX_SERVER_ID_RE = /^(?!\.{1,2}$)(?!.*\.\.)[a-zA-Z0-9._-]{2,64}$/;
const AUSPEX_ENTITY_ID_RE = /^(?!\.{1,2}$)(?!.*\.\.)[a-zA-Z0-9._:-]{1,128}$/;
const AUSPEX_SETTINGS_KEYS = new Set([
  'free_gb_limit_enabled',
  'free_ad_reward_minutes',
  'free_ad_reward_mb',
  'free_tank_max_minutes',
  'free_tank_recharge_threshold_minutes',
  'free_max_ads_per_window',
  'free_ad_window_minutes',
  'announcement'
]);
const SENSITIVE_ADMIN_CONFIG_KEYS = new Set([
  'admin_password',
  'admin_password_hash',
  'jwt_secret'
]);

function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizeIp(ip) {
  if (typeof ip !== 'string') return '';
  let cleaned = ip.trim();
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice(7);
  }
  return cleaned;
}

function isTrustedProxyIp(rawIp) {
  const ip = normalizeIp(rawIp);
  if (!ip) return false;
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) return true;
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  return false;
}

function getClientIpFromRequest(req, trustProxy = false) {
  const remoteAddr = normalizeIp(req.socket?.remoteAddress || '127.0.0.1') || '127.0.0.1';
  if (trustProxy && isTrustedProxyIp(remoteAddr)) {
    const cfIp = req.headers?.['cf-connecting-ip'];
    if (typeof cfIp === 'string' && cfIp.trim()) {
      const candidate = normalizeIp(cfIp.split(',')[0]);
      if (candidate && candidate.length <= 64 && !/[\r\n\s]/.test(candidate)) {
        return candidate;
      }
    }
  }
  return remoteAddr;
}

function sendSafeServerError(res, context, err) {
  const code = `ERR-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  console.error(`[${context}] [${code}]`, err && err.stack ? err.stack : err);
  if (res.headersSent) return;
  return res.status(500).json({
    error: 'Error interno del servidor.',
    code
  });
}

function computeTrafficLight(capacity) {
  if (!capacity || typeof capacity !== 'object') return 'RED';
  const fleetCap = Number(capacity.vip_fleet_capacity ?? 0);
  const safeLimit = Number(capacity.vip_safe_sell_limit ?? 0);
  const sold = Number(
    capacity.vip_sold_slots ??
      capacity.vip_active_slots ??
      capacity.vip_slots_sold ??
      capacity.active_vip_slots ??
      capacity.vip_used_slots ??
      capacity.vip_sold ??
      0
  );
  if (!Number.isFinite(fleetCap) || fleetCap <= 0 || !Number.isFinite(safeLimit) || safeLimit <= 0) {
    return 'RED';
  }
  const ratioPct = (sold / safeLimit) * 100;
  if (ratioPct >= 95) return 'RED';
  if (ratioPct >= 75) return 'YELLOW';
  return 'GREEN';
}

function signAdminToken(payload, secret) {
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < 32) {
    throw new Error('JWT_SECRET inválido o demasiado corto.');
  }
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyAdminToken(token, secret) {
  if (typeof token !== 'string' || !token) return null;
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < 32) return null;
  const dotIndex = token.indexOf('.');
  if (dotIndex === -1) return null;
  const data = token.slice(0, dotIndex);
  const sig = token.slice(dotIndex + 1);
  if (!data || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  const bufA = Buffer.from(sig);
  const bufB = Buffer.from(expectedSig);
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return null;
  }

  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || typeof payload.exp !== 'number' || payload.exp <= Date.now()) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function createRateLimiter({ windowMs, max, getKey, message = 'Demasiadas solicitudes. Intenta nuevamente más tarde.' }) {
  const buckets = new Map();
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [k, item] of buckets.entries()) {
      if (item.resetAt <= now) buckets.delete(k);
    }
  }, Math.min(Math.max(windowMs, 10000), 60000));
  if (cleanupTimer.unref) cleanupTimer.unref();

  const middleware = (req, res, next) => {
    const now = Date.now();
    const key = getKey(req);
    let entry = buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
    }
    entry.count += 1;
    buckets.set(key, entry);

    if (entry.count > max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: message,
        code: 'RATE_LIMITED',
        retry_after_seconds: retryAfterSec
      });
    }
    return next();
  };

  middleware.close = () => {
    clearInterval(cleanupTimer);
    buckets.clear();
  };

  return middleware;
}

class AntibotChallengeCache {
  constructor() {
    this.challenges = new Map();
    this.failedAttempts = new Map();
    this.cleanupTimer = setInterval(() => {
      const now = Date.now();
      for (const [id, item] of this.challenges.entries()) {
        if (item.expiresAt < now) this.challenges.delete(id);
      }
      for (const [ip, item] of this.failedAttempts.entries()) {
        if (item.lockedUntil < now) this.failedAttempts.delete(ip);
      }
    }, 60000);
    if (this.cleanupTimer.unref) this.cleanupTimer.unref();
  }

  createChallenge(secret) {
    const isAddition = Math.random() > 0.35;
    let a, b, answer, question;

    if (isAddition) {
      a = Math.floor(Math.random() * 25) + 5;
      b = Math.floor(Math.random() * 15) + 1;
      answer = a + b;
      question = `¿Cuánto es ${a} + ${b}?`;
    } else {
      a = Math.floor(Math.random() * 30) + 15;
      b = Math.floor(Math.random() * 12) + 1;
      answer = a - b;
      question = `¿Cuánto es ${a} - ${b}?`;
    }

    const challengeId = crypto.randomBytes(16).toString('hex');
    const expiresAt = Date.now() + 180000; // 3 minutos
    const signature = crypto
      .createHmac('sha256', secret)
      .update(`${challengeId}:${expiresAt}:${answer}`)
      .digest('hex');

    this.challenges.set(challengeId, {
      answer,
      expiresAt,
      used: false
    });

    return {
      question,
      challengeId,
      expiresAt,
      signature,
      token: signature
    };
  }

  isIpLocked(ip) {
    const record = this.failedAttempts.get(ip);
    return Boolean(record && record.lockedUntil > Date.now());
  }

  recordFailure(ip) {
    const now = Date.now();
    const item = this.failedAttempts.get(ip) || { count: 0, lockedUntil: 0 };
    item.count += 1;
    if (item.count >= 5) {
      item.lockedUntil = now + 600000; // 10 minutos de bloqueo
    }
    this.failedAttempts.set(ip, item);
  }

  clearFailures(ip) {
    this.failedAttempts.delete(ip);
  }

  verify(challengeId, answer, signature, expiresAt, secret) {
    // 1. Verificación basada en caché (One-Time-Use con ChallengeId)
    if (challengeId && this.challenges.has(challengeId)) {
      const record = this.challenges.get(challengeId);
      if (record.used) {
        return { valid: false, reason: 'Este desafío anti-bot ya fue utilizado. Recarga la pregunta.' };
      }
      if (Date.now() > record.expiresAt) {
        this.challenges.delete(challengeId);
        return { valid: false, reason: 'El desafío anti-bot ha caducado. Genera uno nuevo.' };
      }
      if (Number(answer) !== record.answer) {
        return { valid: false, reason: 'Respuesta de verificación matemática incorrecta.' };
      }

      // Validar firma HMAC en tiempo constante
      const expectedSig = crypto
        .createHmac('sha256', secret)
        .update(`${challengeId}:${record.expiresAt}:${record.answer}`)
        .digest('hex');

      if (!safeCompare(String(signature || ''), expectedSig)) {
        return { valid: false, reason: 'Firma de verificación anti-bot inválida.' };
      }

      // Marcar de inmediato como usado en memoria para evitar repeticiones (Zero-Replay)
      record.used = true;
      return { valid: true };
    }

    // 2. Modo fallback (para tests o solicitudes de firma directa)
    if (signature) {
      const expectedToken = crypto
        .createHmac('sha256', secret)
        .update(String(answer).trim())
        .digest('hex');
      if (safeCompare(String(signature), expectedToken)) {
        return { valid: true };
      }
    }

    return { valid: false, reason: 'Respuesta de verificación incorrecta o desafío expirado.' };
  }

  close() {
    clearInterval(this.cleanupTimer);
    this.challenges.clear();
    this.failedAttempts.clear();
  }
}

function createApp(options = {}) {
  const database = options.database || createDatabase(options);
  const antibot = options.antibot || new AntibotChallengeCache();
  const telegramService = options.telegramService || new TelegramService({ database });
  const trustProxy =
    options.trustProxy !== undefined
      ? Boolean(options.trustProxy)
      : process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1';

  const auspexClient =
    options.auspexClient ||
    createAuspexClient({
      primaryUrl: options.auspexPrimaryUrl ?? process.env.AUSPEX_PRIMARY_URL ?? process.env.AUSPEX_URL ?? '',
      standbyUrl: options.auspexStandbyUrl ?? process.env.AUSPEX_STANDBY_URL ?? 'https://sync-stb.joif.net',
      adminSecret: options.auspexAdminSecret ?? process.env.AUSPEX_ADMIN_SECRET ?? '',
      timeoutMs: options.auspexTimeoutMs || 8000
    });

  if (options.autoStartTelegram !== false) {
    telegramService.init().catch((err) => console.warn('[TELEGRAM-BOT] Error al iniciar:', err.message));
  }

  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', false);
  app.use(
    express.json({
      limit: '512kb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      }
    })
  );

  // CloudFront / Static Assets Caching (1 hora para HTML con stale-while-revalidate, 7 días para estáticos)
  app.use(
    express.static(path.resolve(__dirname, 'public'), {
      maxAge: '1d',
      setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html')) {
          res.setHeader('Cache-Control', 'public, max-age=3600, stale-while-revalidate=86400');
        } else {
          res.setHeader('Cache-Control', 'public, max-age=604800, immutable');
        }
      }
    })
  );

  // Healthcheck para Portainer y Docker
  app.get('/health', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      status: 'ok',
      uptime: Math.round(process.uptime()),
      timestamp: new Date().toISOString()
    });
  });

  // No-Cache estricto para APIs dinámicas
  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
  });

  // IP real del cliente blindada contra spoofing
  const getClientIp = (req) => getClientIpFromRequest(req, trustProxy);

  // Rate limiters por IP real
  const rlConfig = options.rateLimits || {};
  const adminLoginLimiter = createRateLimiter({
    windowMs: rlConfig.adminLoginWindowMs || 15 * 60 * 1000,
    max: rlConfig.adminLoginMax || 20,
    getKey: (req) => `admin_login:${getClientIp(req)}`,
    message: 'Demasiados intentos de inicio de sesión. Intenta nuevamente más tarde.'
  });
  const adminApiLimiter = createRateLimiter({
    windowMs: rlConfig.adminApiWindowMs || 60 * 1000,
    max: rlConfig.adminApiMax || 180,
    getKey: (req) => `admin_api:${getClientIp(req)}`,
    message: 'Límite de solicitudes administrativas alcanzado. Intenta en unos segundos.'
  });
  const webhookLimiter = createRateLimiter({
    windowMs: rlConfig.webhookWindowMs || 60 * 1000,
    max: rlConfig.webhookMax || 60,
    getKey: (req) => `webhook:${getClientIp(req)}`,
    message: 'Demasiadas solicitudes de webhook.'
  });
  const publicReadLimiter = createRateLimiter({
    windowMs: rlConfig.publicReadWindowMs || 60 * 1000,
    max: rlConfig.publicReadMax || 120,
    getKey: (req) => `public_read:${getClientIp(req)}`,
    message: 'Demasiadas consultas públicas desde tu IP. Espera un momento.'
  });
  const publicSensitiveLimiter = createRateLimiter({
    windowMs: rlConfig.publicWindowMs || 60 * 1000,
    max: rlConfig.publicMax || 60,
    getKey: (req) => `public:${getClientIp(req)}`,
    message: 'Demasiadas solicitudes públicas desde tu IP. Espera un momento.'
  });
  const resellerApiLimiter = createRateLimiter({
    windowMs: rlConfig.resellerWindowMs || 60 * 1000,
    max: rlConfig.resellerMax || 120,
    getKey: (req) => `reseller:${getClientIp(req)}`,
    message: 'Límite de solicitudes Reseller excedido.'
  });

  // Control compartido anti-fuerza bruta para contraseña admin (login + x-admin-password)
  const adminLoginAttempts = new Map();
  const cleanupAdminAttempts = setInterval(() => {
    const now = Date.now();
    for (const [ip, item] of adminLoginAttempts.entries()) {
      if (item.lockedUntil < now && item.resetAt < now) adminLoginAttempts.delete(ip);
    }
  }, 60000);
  if (cleanupAdminAttempts.unref) cleanupAdminAttempts.unref();

  const getAdminAuthLockSeconds = (clientIp) => {
    const attempt = adminLoginAttempts.get(clientIp);
    const now = Date.now();
    if (attempt && attempt.lockedUntil > now) {
      return Math.max(1, Math.ceil((attempt.lockedUntil - now) / 1000));
    }
    return 0;
  };

  const recordAdminAuthFailure = (clientIp) => {
    const now = Date.now();
    const attempt = adminLoginAttempts.get(clientIp) || { count: 0, lockedUntil: 0, resetAt: now + 600000 };
    if (attempt.resetAt <= now && attempt.lockedUntil <= now) {
      attempt.count = 0;
      attempt.resetAt = now + 600000;
    }
    attempt.count += 1;
    if (attempt.count >= 5) {
      attempt.lockedUntil = now + 900000; // 15 minutos de bloqueo tras 5 fallos
    }
    adminLoginAttempts.set(clientIp, attempt);
  };

  const clearAdminAuthFailures = (clientIp) => {
    adminLoginAttempts.delete(clientIp);
  };

  // Resolución segura y persistente de JWT_SECRET (>= 32 bytes)
  let cachedJwtSecret = null;
  const getJwtSecret = async () => {
    if (typeof options.jwtSecret === 'string' && Buffer.byteLength(options.jwtSecret, 'utf8') >= 32) {
      return options.jwtSecret;
    }
    if (typeof process.env.JWT_SECRET === 'string' && Buffer.byteLength(process.env.JWT_SECRET, 'utf8') >= 32) {
      return process.env.JWT_SECRET;
    }
    if (cachedJwtSecret && Buffer.byteLength(cachedJwtSecret, 'utf8') >= 32) {
      return cachedJwtSecret;
    }

    const row = await database.query("SELECT value FROM admin_config WHERE key = 'jwt_secret'");
    if (row.rowCount > 0 && Buffer.byteLength(row.rows[0].value || '', 'utf8') >= 32) {
      cachedJwtSecret = row.rows[0].value;
      return cachedJwtSecret;
    }

    const generated = crypto.randomBytes(32).toString('hex');
    await database.query(
      `INSERT INTO admin_config (key, value) VALUES ('jwt_secret', ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      [generated]
    );
    cachedJwtSecret = generated;
    return cachedJwtSecret;
  };

  // Resolución segura del hash scrypt de contraseña admin (sin fallback 'Admin12345!')
  const getAdminPasswordHash = async () => {
    const row = await database.query("SELECT value FROM admin_config WHERE key = 'admin_password_hash'");
    const stored = row.rows[0]?.value;
    if (typeof stored === 'string' && stored.startsWith('scrypt$')) {
      return stored;
    }

    const envPassword = options.adminPassword || process.env.ADMIN_PASSWORD;
    if (typeof envPassword === 'string' && envPassword.length >= 8) {
      const hashed = hashAdminPassword(envPassword);
      await database.query(
        `INSERT INTO admin_config (key, value) VALUES ('admin_password_hash', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        [hashed]
      );
      await database.query("DELETE FROM admin_config WHERE key = 'admin_password'");
      return hashed;
    }

    return null;
  };

  // Middleware de Admin ESTRICTO: solo acepta JWT firmado de admin o x-admin-password (scrypt).
  // JAMÁS acepta api_keys de Reseller (joif_live_*, bc_live_* o x-api-key).
  const requireAdmin = async (req, res, next) => {
    try {
      const authHeader = typeof req.headers['authorization'] === 'string' ? req.headers['authorization'] : '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const adminPassHeader = typeof req.headers['x-admin-password'] === 'string' ? req.headers['x-admin-password'] : '';

      if (token) {
        if (token.startsWith('joif_live_') || token.startsWith('bc_live_')) {
          return res.status(401).json({ error: 'Acceso no autorizado. Un token de Reseller no tiene permisos de administrador.' });
        }
        const jwtSecret = await getJwtSecret();
        const decoded = verifyAdminToken(token, jwtSecret);
        if (decoded && decoded.role === 'admin') {
          req.admin = decoded;
          return next();
        }
      }

      if (adminPassHeader) {
        const clientIp = getClientIp(req);
        const lockSec = getAdminAuthLockSeconds(clientIp);
        if (lockSec > 0) {
          const waitMinutes = Math.ceil(lockSec / 60);
          res.setHeader('Retry-After', String(lockSec));
          return res.status(429).json({
            error: `Demasiados intentos fallidos. Intenta nuevamente en ${waitMinutes} minutos.`,
            code: 'LOGIN_LOCKED'
          });
        }
        const storedHash = await getAdminPasswordHash();
        if (!storedHash) {
          return res.status(503).json({ error: 'Administrador no configurado.' });
        }
        if (verifyAdminPassword(adminPassHeader, storedHash)) {
          clearAdminAuthFailures(clientIp);
          req.admin = { role: 'admin', auth: 'password' };
          return next();
        }
        recordAdminAuthFailure(clientIp);
      }

      return res.status(401).json({ error: 'Acceso no autorizado. Se requiere autenticación de administrador.' });
    } catch (err) {
      return sendSafeServerError(res, 'REQUIRE_ADMIN', err);
    }
  };

  // Middleware para autenticar llamadas de Reseller con Token JOIF (joif_live_...)
  const requireResellerAuth = async (req, res, next) => {
    try {
      const enabledRes = await database.query("SELECT value FROM admin_config WHERE key = 'reseller_api_enabled'");
      const isEnabled = enabledRes.rows[0]?.value !== 'false';
      if (!isEnabled) {
        return res.status(403).json({ error: 'La API Reseller está desactivada actualmente.' });
      }

      const authHeader = req.headers['authorization'] || '';
      let token = '';
      if (authHeader.startsWith('Bearer ')) {
        token = authHeader.slice(7).trim();
      } else if (req.headers['x-api-key']) {
        token = String(req.headers['x-api-key']).trim();
      }

      if (!token) {
        return res.status(401).json({ error: 'Token de autorización requerido en header Authorization: Bearer <apiKey>' });
      }

      const keyRes = await database.query("SELECT * FROM api_keys WHERE key_token = ? AND is_active = 1", [token]);
      if (keyRes.rowCount === 0) {
        return res.status(401).json({ error: 'Token de API inválido, revocado o inactivo.' });
      }

      req.resellerKey = keyRes.rows[0];
      return next();
    } catch (err) {
      return sendSafeServerError(res, 'REQUIRE_RESELLER', err);
    }
  };

  const handleAuspexError = (res, context, err) => {
    if (err instanceof AuspexError || err?.code === 'AUSPEX_NOT_CONFIGURED' || err?.code === 'AUSPEX_UNREACHABLE') {
      const status = err.status || 503;
      return res.status(status).json({
        ok: false,
        error:
          err.code === 'AUSPEX_NOT_CONFIGURED'
            ? 'Auspex Sync no está configurado.'
            : 'Auspex Sync no está disponible temporalmente.',
        code: err.code || 'AUSPEX_ERROR'
      });
    }
    return sendSafeServerError(res, context, err);
  };

  // ==========================================
  // RUTAS PÚBLICAS
  // ==========================================

  // 1. Listado de servidores disponibles con cupos en vivo
  app.get('/api/public/servers', publicReadLimiter, async (req, res) => {
    try {
      const serversResult = await database.query(`
        SELECT
          s.id, s.name, s.country_code, s.country_name, s.flag,
          s.domain, s.ip, s.ssh_port, s.proxy_port, s.ssl_port, s.udpgw_port,
          s.payload_template, s.daily_limit,
          COUNT(CASE WHEN date(a.created_at) = date('now') THEN 1 END) as accounts_today
        FROM servers s
        LEFT JOIN accounts a ON s.id = a.server_id
        WHERE s.is_active = 1
        GROUP BY s.id
        ORDER BY s.country_name ASC, s.name ASC
      `);

      const servers = serversResult.rows.map((srv) => ({
        id: srv.id,
        name: srv.name,
        country_code: srv.country_code,
        country_name: srv.country_name,
        flag: srv.flag,
        domain: srv.domain,
        ip: srv.ip,
        ports: {
          ssh: srv.ssh_port,
          proxy: srv.proxy_port,
          ssl: srv.ssl_port,
          udpgw: srv.udpgw_port
        },
        payload_template: srv.payload_template,
        daily_limit: srv.daily_limit,
        accounts_today: Number(srv.accounts_today) || 0,
        slots_remaining: Math.max(0, srv.daily_limit - (Number(srv.accounts_today) || 0)),
        status: 'online'
      }));

      res.json({ success: true, servers });
    } catch (err) {
      return sendSafeServerError(res, 'PUBLIC_SERVERS', err);
    }
  });

  // 2. Configuración pública del portal (Telegram bot, título, enlaces)
  app.get('/api/public/config', publicReadLimiter, async (req, res) => {
    try {
      const rows = await database.query(`
        SELECT key, value FROM admin_config
        WHERE key IN ('telegram_verification_enabled', 'telegram_bot_username', 'telegram_group_link', 'telegram_group_id', 'site_title')
      `);
      const map = {};
      rows.rows.forEach((r) => {
        map[r.key] = r.value;
      });
      res.json({
        success: true,
        telegram_verification_enabled: map.telegram_verification_enabled === 'true',
        telegram_bot_username: map.telegram_bot_username || '',
        telegram_group_link: map.telegram_group_link || '',
        telegram_group_id: map.telegram_group_id || '',
        site_title: map.site_title || 'JOIF Cloud'
      });
    } catch (err) {
      return sendSafeServerError(res, 'PUBLIC_CONFIG', err);
    }
  });

  // 3. Generador de Captcha matemático con caché anti-replay (Modo fallback)
  app.get('/api/public/captcha', publicSensitiveLimiter, (req, res) => {
    const challenge = antibot.createChallenge(CAPTCHA_SECRET);
    res.json(challenge);
  });

  // 4. Creación de cuenta pública (2 días de vigencia)
  app.post('/api/public/create-account', publicSensitiveLimiter, async (req, res) => {
    try {
      const { serverId, username, password, captchaAnswer, captchaToken, challengeId, expiresAt, signature, telegramCode } = req.body || {};
      const clientIp = getClientIp(req);

      // a. Verificar si la IP está bloqueada por exceso de intentos erróneos
      if (antibot.isIpLocked(clientIp)) {
        res.setHeader('Retry-After', '600');
        return res.status(429).json({ error: 'Demasiados intentos fallidos de verificación. Tu IP está temporalmente en espera (10 min).' });
      }

      // b. Validar verificación según el modo activo (Telegram o Captcha matemático)
      const tgEnabledRow = await database.query("SELECT value FROM admin_config WHERE key = 'telegram_verification_enabled'");
      const isTelegramEnabled = tgEnabledRow.rows[0]?.value === 'true';

      if (isTelegramEnabled) {
        if (!telegramCode) {
          return res.status(400).json({ error: 'Debes ingresar el código de verificación de 6 dígitos entregado por el Bot de Telegram.' });
        }
        const codeCheck = await telegramService.verifyAndConsumeCode(telegramCode);
        if (!codeCheck.valid) {
          antibot.recordFailure(clientIp);
          return res.status(400).json({ error: codeCheck.reason });
        }
        antibot.clearFailures(clientIp);
      } else {
        const sig = signature || captchaToken;
        if (captchaAnswer === undefined || captchaAnswer === null || captchaAnswer === '' || !sig) {
          return res.status(400).json({ error: 'Por favor responde la pregunta de verificación (anti-bot).' });
        }

        const verification = antibot.verify(challengeId, captchaAnswer, sig, expiresAt, CAPTCHA_SECRET);
        if (!verification.valid) {
          antibot.recordFailure(clientIp);
          return res.status(400).json({ error: verification.reason || 'Respuesta de verificación incorrecta. Inténtalo de nuevo.' });
        }

        antibot.clearFailures(clientIp);
      }

      // c. Validar formato de usuario y contraseña
      if (!username || !/^[a-zA-Z0-9]{3,12}$/.test(username)) {
        return res.status(400).json({ error: 'El usuario debe ser alfanumérico (3 a 12 caracteres, sin espacios).' });
      }
      if (!password || !/^[a-zA-Z0-9_.-]{4,20}$/.test(password)) {
        return res.status(400).json({ error: 'La contraseña debe tener entre 4 y 20 caracteres.' });
      }

      // d. Anti-Abuso: Límite por IP (máximo 2 cuentas por IP cada 24 horas)
      const ipCheck = await database.query(
        `SELECT COUNT(*) as count
         FROM accounts
         WHERE created_by_ip = ? AND created_at > datetime('now', '-24 hours')`,
        [clientIp]
      );

      if (ipCheck.rows[0]?.count >= 2) {
        res.setHeader('Retry-After', '86400');
        return res.status(429).json({ error: 'Has alcanzado el límite máximo de 2 cuentas por día desde tu IP. Vuelve mañana.' });
      }

      // e. Buscar servidor y verificar cupo diario
      const srvResult = await database.query('SELECT * FROM servers WHERE id = ? AND is_active = 1', [serverId]);
      if (srvResult.rowCount === 0) {
        return res.status(404).json({ error: 'Servidor no encontrado o temporalmente fuera de servicio.' });
      }
      const server = srvResult.rows[0];

      const todayCountRes = await database.query(
        `SELECT COUNT(*) as count
         FROM accounts
         WHERE server_id = ? AND date(created_at) = date('now')`,
        [serverId]
      );

      if (todayCountRes.rows[0]?.count >= server.daily_limit) {
        return res.status(400).json({ error: 'Este servidor ya alcanzó su cupo máximo de cuentas diarias. Elige otro servidor disponible.' });
      }

      // f. Calcular vigencia exacta: 2 días (48 horas)
      const DURATION_DAYS = 2;
      const expiresDate = new Date(Date.now() + DURATION_DAYS * 24 * 60 * 60 * 1000);
      const expiresIso = expiresDate.toISOString();

      // g. Ordenar creación en el nodo Edge VPS
      try {
        await createEdgeAccount({
          apiUrl: server.api_url,
          apiSecret: server.api_secret,
          username,
          password,
          expirationDate: expiresIso,
          maxConnections: 1
        });
      } catch (edgeErr) {
        console.error(`[HUB] Error al crear cuenta en nodo edge ${server.name}:`, edgeErr.message);
        return res.status(502).json({
          error: `Error al crear cuenta en ${server.name}. Verifica que el nodo esté activo.`
        });
      }

      // h. Guardar registro en la base de datos central
      await database.query(
        `INSERT INTO accounts (server_id, username, password, created_by_ip, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        [serverId, username, password, clientIp, expiresIso]
      );

      // i. Armar payload listo para usar
      let payload = server.payload_template;
      if (!payload) {
        payload = `GET / HTTP/1.3[crlf]Host: rexo.personal.com.ar[crlf][crlf][crlf][split][crlf][split]GETT / HTTP/1.1[crlf]Host: ${server.domain}[crlf]Connection: Keep-Alive[crlf]Upgrade: websocket[crlf][crlf]`;
      }

      return res.status(201).json({
        success: true,
        server: {
          id: server.id,
          name: server.name,
          country: server.country_name,
          flag: server.flag,
          domain: server.domain,
          ip: server.ip
        },
        account: {
          username,
          password,
          duration_days: DURATION_DAYS,
          expires_at: expiresIso
        },
        ports: {
          ssh: server.ssh_port,
          proxy: server.proxy_port,
          ssl: server.ssl_port,
          udpgw: server.udpgw_port
        },
        payload
      });
    } catch (err) {
      return sendSafeServerError(res, 'PUBLIC_CREATE_ACCOUNT', err);
    }
  });

  // ==========================================
  // WEBHOOKS VERIFICADOS (CHYTAPAY)
  // ==========================================

  app.post('/api/webhooks/chytapay', webhookLimiter, async (req, res) => {
    try {
      const webhookSecret = options.chytapayWebhookSecret ?? process.env.CHYTAPAY_WEBHOOK_SECRET ?? '';
      if (!webhookSecret) {
        return res.status(503).json({
          ok: false,
          error: 'Webhook ChytaPay no configurado.',
          code: 'WEBHOOK_NOT_CONFIGURED'
        });
      }

      const timestampHeader = req.headers['x-chytapay-timestamp'];
      const signatureHeader = req.headers['x-chytapay-signature'];
      if (!timestampHeader || !signatureHeader) {
        return res.status(401).json({
          ok: false,
          error: 'Faltan headers de firma del webhook.',
          code: 'WEBHOOK_MISSING_HEADERS'
        });
      }

      const tsNum = Number(timestampHeader);
      const nowSec = Math.floor(Date.now() / 1000);
      if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > 300) {
        return res.status(401).json({
          ok: false,
          error: 'Timestamp de webhook inválido o fuera de ventana anti-replay.',
          code: 'WEBHOOK_REPLAY_OR_INVALID_TS'
        });
      }

      const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
      const expectedSig = crypto
        .createHmac('sha256', webhookSecret)
        .update(`${String(timestampHeader)}.${rawBody}`)
        .digest('hex');

      const providedSig = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
      if (!safeCompare(providedSig, expectedSig)) {
        return res.status(401).json({
          ok: false,
          error: 'Firma HMAC de webhook inválida.',
          code: 'WEBHOOK_INVALID_SIGNATURE'
        });
      }

      const payload = req.body && typeof req.body === 'object' ? req.body : {};
      const orderId = payload.order_id ?? payload.event_id;
      if (!orderId || typeof orderId !== 'string' || orderId.trim().length === 0 || orderId.length > 128) {
        return res.status(400).json({
          ok: false,
          error: 'El payload debe incluir un order_id válido.',
          code: 'FIELD_INVALID',
          fields: { order_id: 'Requerido (string 1-128 caracteres)' }
        });
      }

      const cleanOrderId = orderId.trim();
      const payloadHash = crypto.createHash('sha256').update(rawBody).digest('hex');

      // Idempotencia atómica
      const insertRes = await database.query(
        `INSERT OR IGNORE INTO webhook_events (provider, event_id, status, payload_hash)
         VALUES ('chytapay', ?, 'PROCESSING', ?)`,
        [cleanOrderId, payloadHash]
      );

      if (insertRes.changes === 0) {
        return res.status(200).json({
          ok: true,
          ignored: true,
          reason: 'ORDER_ALREADY_PROCESSED'
        });
      }

      const subId = payload.subscription_id || payload.sub_id || '';
      const rawDays = payload.days !== undefined ? Number(payload.days) : 30;
      const days = Number.isInteger(rawDays) && rawDays >= 1 && rawDays <= 3650 ? rawDays : 30;

      if (subId && AUSPEX_ENTITY_ID_RE.test(String(subId)) && auspexClient.isConfigured()) {
        try {
          const auspexRes = await auspexClient.renewSubscription(String(subId), { days });
          if (auspexRes.ok) {
            await database.query(
              "UPDATE webhook_events SET status = 'PROCESSED' WHERE provider = 'chytapay' AND event_id = ?",
              [cleanOrderId]
            );
            return res.status(200).json({
              ok: true,
              processed: true,
              order_id: cleanOrderId,
              auspex: auspexRes.data
            });
          }
        } catch (auspexErr) {
          console.error('[CHYTAPAY_WEBHOOK] Fallo reenviando a Auspex, marcando para conciliación:', auspexErr.message);
        }
      }

      await database.query(
        "UPDATE webhook_events SET status = 'PENDING_RECONCILIATION' WHERE provider = 'chytapay' AND event_id = ?",
        [cleanOrderId]
      );

      return res.status(200).json({
        ok: true,
        processed: false,
        status: 'PENDING_RECONCILIATION',
        order_id: cleanOrderId
      });
    } catch (err) {
      return sendSafeServerError(res, 'CHYTAPAY_WEBHOOK', err);
    }
  });

  // ==========================================
  // RUTAS DE ADMINISTRACIÓN
  // ==========================================

  // Rate limit general para /api/admin/*
  app.use('/api/admin', adminApiLimiter);

  // Login de Admin con Rate Limiting anti-fuerza bruta (compartido con x-admin-password)
  app.post('/api/admin/login', adminLoginLimiter, async (req, res) => {
    try {
      const clientIp = getClientIp(req);
      const lockSec = getAdminAuthLockSeconds(clientIp);
      if (lockSec > 0) {
        const waitMinutes = Math.ceil(lockSec / 60);
        res.setHeader('Retry-After', String(lockSec));
        return res.status(429).json({
          error: `Demasiados intentos fallidos. Intenta nuevamente en ${waitMinutes} minutos.`,
          code: 'LOGIN_LOCKED'
        });
      }

      const storedHash = await getAdminPasswordHash();
      if (!storedHash) {
        return res.status(503).json({ error: 'Administrador no configurado.' });
      }

      const { password } = req.body || {};
      if (verifyAdminPassword(password, storedHash)) {
        clearAdminAuthFailures(clientIp);
        const jwtSecret = await getJwtSecret();
        const token = signAdminToken({ role: 'admin', exp: Date.now() + 24 * 60 * 60 * 1000 }, jwtSecret);
        return res.json({ success: true, token });
      }

      recordAdminAuthFailure(clientIp);
      return res.status(401).json({ error: 'Contraseña de administrador incorrecta.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_LOGIN', err);
    }
  });

  // Listar todos los servidores (Admin)
  app.get('/api/admin/servers', requireAdmin, async (req, res) => {
    try {
      const result = await database.query(`
        SELECT s.*, COUNT(a.id) as total_accounts,
               COUNT(CASE WHEN date(a.created_at) = date('now') THEN 1 END) as today_accounts
        FROM servers s
        LEFT JOIN accounts a ON s.id = a.server_id
        GROUP BY s.id
        ORDER BY s.created_at DESC
      `);
      res.json({ success: true, servers: result.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SERVERS_LIST', err);
    }
  });

  // Agregar servidor (Admin)
  app.post('/api/admin/servers', requireAdmin, async (req, res) => {
    const {
      id, name, country_code, country_name, flag, domain, ip,
      ssh_port, proxy_port, ssl_port, udpgw_port, api_url, api_secret,
      payload_template, daily_limit, is_active
    } = req.body || {};

    if (!id || !name || !domain || !ip || !api_url) {
      return res.status(400).json({ error: 'Faltan campos obligatorios (id, name, domain, ip, api_url).' });
    }

    try {
      await database.query(
        `INSERT INTO servers (
          id, name, country_code, country_name, flag, domain, ip,
          ssh_port, proxy_port, ssl_port, udpgw_port, api_url, api_secret,
          payload_template, daily_limit, is_active
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id.trim().toLowerCase(),
          name.trim(),
          country_code || 'US',
          country_name || 'Estados Unidos',
          flag || '🌐',
          domain.trim(),
          ip.trim(),
          Number(ssh_port) || 22,
          Number(proxy_port) || 80,
          Number(ssl_port) || 443,
          Number(udpgw_port) || 7300,
          api_url.trim(),
          api_secret || '',
          payload_template || '',
          Number(daily_limit) || 50,
          is_active !== undefined ? (is_active ? 1 : 0) : 1
        ]
      );

      res.status(201).json({ success: true, message: 'Servidor agregado con éxito.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SERVERS_CREATE', err);
    }
  });

  // Editar servidor (Admin)
  app.put('/api/admin/servers/:id', requireAdmin, async (req, res) => {
    const srvId = req.params.id;
    const {
      name, country_code, country_name, flag, domain, ip,
      ssh_port, proxy_port, ssl_port, udpgw_port, api_url, api_secret,
      payload_template, daily_limit, is_active
    } = req.body || {};

    try {
      await database.query(
        `UPDATE servers SET
          name = COALESCE(?, name),
          country_code = COALESCE(?, country_code),
          country_name = COALESCE(?, country_name),
          flag = COALESCE(?, flag),
          domain = COALESCE(?, domain),
          ip = COALESCE(?, ip),
          ssh_port = COALESCE(?, ssh_port),
          proxy_port = COALESCE(?, proxy_port),
          ssl_port = COALESCE(?, ssl_port),
          udpgw_port = COALESCE(?, udpgw_port),
          api_url = COALESCE(?, api_url),
          api_secret = COALESCE(?, api_secret),
          payload_template = COALESCE(?, payload_template),
          daily_limit = COALESCE(?, daily_limit),
          is_active = COALESCE(?, is_active)
        WHERE id = ?`,
        [
          name, country_code, country_name, flag, domain, ip,
          ssh_port, proxy_port, ssl_port, udpgw_port, api_url, api_secret,
          payload_template, daily_limit, is_active,
          srvId
        ]
      );

      res.json({ success: true, message: 'Servidor actualizado.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SERVERS_UPDATE', err);
    }
  });

  // Eliminar servidor (Admin)
  app.delete('/api/admin/servers/:id', requireAdmin, async (req, res) => {
    try {
      await database.query('DELETE FROM accounts WHERE server_id = ?', [req.params.id]);
      await database.query('DELETE FROM servers WHERE id = ?', [req.params.id]);
      res.json({ success: true, message: 'Servidor eliminado.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SERVERS_DELETE', err);
    }
  });

  // Probar conectividad con un servidor (Ping / Health)
  app.post('/api/admin/servers/:id/ping', requireAdmin, async (req, res) => {
    try {
      const srv = await database.query('SELECT api_url, api_secret FROM servers WHERE id = ?', [req.params.id]);
      if (srv.rowCount === 0) return res.status(404).json({ error: 'Servidor no encontrado' });

      const startTime = Date.now();
      const health = await checkEdgeHealth(srv.rows[0].api_url, srv.rows[0].api_secret);
      const latency = Date.now() - startTime;

      res.json({ ...health, latency_ms: latency });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SERVERS_PING', err);
    }
  });

  // Listar todas las cuentas creadas (Admin)
  app.get('/api/admin/accounts', requireAdmin, async (req, res) => {
    try {
      const accountsRes = await database.query(`
        SELECT a.id, a.server_id, s.name as server_name, s.flag,
               a.username, a.created_by_ip, a.expires_at, a.created_at
        FROM accounts a
        JOIN servers s ON a.server_id = s.id
        ORDER BY a.created_at DESC
        LIMIT 100
      `);
      res.json({ success: true, accounts: accountsRes.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_ACCOUNTS_LIST', err);
    }
  });

  // Revocar / eliminar cuenta remotamente (Admin)
  app.delete('/api/admin/accounts/:id', requireAdmin, async (req, res) => {
    try {
      const accRes = await database.query(
        `SELECT a.username, a.server_id, s.api_url, s.api_secret
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.id = ?`,
        [req.params.id]
      );

      if (accRes.rowCount === 0) return res.status(404).json({ error: 'Cuenta no encontrada' });
      const acc = accRes.rows[0];

      await deleteEdgeAccount({
        apiUrl: acc.api_url,
        apiSecret: acc.api_secret,
        username: acc.username
      }).catch((e) => console.warn('[HUB] Advertencia eliminando en VPS:', e.message));

      await database.query('DELETE FROM accounts WHERE id = ?', [req.params.id]);

      res.json({ success: true, message: 'Cuenta eliminada exitosamente.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_ACCOUNTS_DELETE', err);
    }
  });

  // ==========================================
  // RUTAS ADMIN CONECTADAS A AUSPEX-SYNC
  // ==========================================

  // 1. Overview con Semáforo de Capacidad Comercial
  app.get('/api/admin/auspex/overview', requireAdmin, async (req, res) => {
    try {
      const result = await auspexClient.getOverview();
      if (!result.ok) {
        return res.status(result.status).json(result.data);
      }

      const payload = result.data && typeof result.data === 'object' ? { ...result.data } : {};
      const capacity =
        payload.commercial_capacity && typeof payload.commercial_capacity === 'object'
          ? { ...payload.commercial_capacity }
          : {};
      capacity.traffic_light = computeTrafficLight(capacity);
      payload.commercial_capacity = capacity;
      payload.auspex_target = result.target;
      payload.auspex_failover = result.failover;

      return res.status(200).json(payload);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_OVERVIEW', err);
    }
  });

  // 2. Alta de Servidor en Auspex Sync
  app.post('/api/admin/auspex/servers', requireAdmin, async (req, res) => {
    try {
      const { server_id, tier, host, max_capacity, catalog_cfg } = req.body || {};
      const fields = {};

      if (typeof server_id !== 'string' || !AUSPEX_SERVER_ID_RE.test(server_id.trim())) {
        fields.server_id = 'Requerido (2-64 caracteres alfanuméricos, ".", "_" o "-").';
      }
      const normalizedTier = typeof tier === 'string' ? tier.trim().toUpperCase() : '';
      if (normalizedTier !== 'FREE' && normalizedTier !== 'VIP') {
        fields.tier = 'Debe ser FREE o VIP.';
      }
      if (typeof host !== 'string' || !host.trim() || host.trim().length > 253 || /[\s\r\n]/.test(host.trim())) {
        fields.host = 'Host o IP válido requerido.';
      }
      const capNum = Number(max_capacity);
      if (!Number.isInteger(capNum) || capNum < 1 || capNum > 100000) {
        fields.max_capacity = 'Debe ser un entero entre 1 y 100000.';
      }
      if (!catalog_cfg || typeof catalog_cfg !== 'object' || Array.isArray(catalog_cfg)) {
        fields.catalog_cfg = 'Debe ser un objeto JSON válido.';
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Datos de servidor inválidos.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const result = await auspexClient.createServer({
        server_id: server_id.trim(),
        tier: normalizedTier,
        host: host.trim(),
        max_capacity: capNum,
        catalog_cfg
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SERVERS_CREATE', err);
    }
  });

  // 3. Drain (Drenado programado) de servidor Auspex
  app.post('/api/admin/auspex/servers/:serverId/drain', requireAdmin, async (req, res) => {
    try {
      const { serverId } = req.params;
      if (!AUSPEX_SERVER_ID_RE.test(serverId)) {
        return res.status(400).json({ ok: false, error: 'serverId inválido.', code: 'FIELD_INVALID' });
      }
      const { drain_in_hours } = req.body || {};
      const hours = drain_in_hours !== undefined ? Number(drain_in_hours) : 24;
      if (!Number.isFinite(hours) || hours < 0 || hours > 720) {
        return res.status(400).json({
          ok: false,
          error: 'drain_in_hours inválido.',
          code: 'FIELD_INVALID',
          fields: { drain_in_hours: 'Debe ser un número entre 0 y 720.' }
        });
      }

      const result = await auspexClient.drainServer(serverId, { drain_in_hours: hours });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SERVER_DRAIN', err);
    }
  });

  // 4. Update remoto de servidor Auspex
  app.post('/api/admin/auspex/servers/:serverId/update', requireAdmin, async (req, res) => {
    try {
      const { serverId } = req.params;
      if (!AUSPEX_SERVER_ID_RE.test(serverId)) {
        return res.status(400).json({ ok: false, error: 'serverId inválido.', code: 'FIELD_INVALID' });
      }
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const cleanPayload = {};
      if (typeof body.force === 'boolean') {
        cleanPayload.force = body.force;
      }
      if (typeof body.target_version === 'string' && body.target_version.trim() && body.target_version.trim().length <= 64) {
        cleanPayload.target_version = body.target_version.trim();
      }
      const result = await auspexClient.updateServer(serverId, cleanPayload);
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SERVER_UPDATE', err);
    }
  });

  // 5. Eliminar servidor en Auspex
  app.delete('/api/admin/auspex/servers/:serverId', requireAdmin, async (req, res) => {
    try {
      const { serverId } = req.params;
      if (!AUSPEX_SERVER_ID_RE.test(serverId)) {
        return res.status(400).json({ ok: false, error: 'serverId inválido.', code: 'FIELD_INVALID' });
      }
      const result = await auspexClient.deleteServer(serverId);
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SERVER_DELETE', err);
    }
  });

  // 6. Listar / buscar usuarios en Auspex
  app.get('/api/admin/auspex/users', requireAdmin, async (req, res) => {
    try {
      const q = typeof req.query.q === 'string' ? req.query.q.trim() : undefined;
      const tier = typeof req.query.tier === 'string' && req.query.tier.trim() ? req.query.tier.trim().toUpperCase() : undefined;
      if (tier && tier !== 'FREE' && tier !== 'VIP') {
        return res.status(400).json({
          ok: false,
          error: 'Filtro tier inválido.',
          code: 'FIELD_INVALID',
          fields: { tier: 'Debe ser FREE o VIP.' }
        });
      }
      const result = await auspexClient.listUsers({ q, tier });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USERS_LIST', err);
    }
  });

  // 7. Crear cuenta VIP USERPASS o paquete Multi-HWID en Auspex
  app.post('/api/admin/auspex/users', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const fields = {};

      const isMultiHwid = Array.isArray(body.hwids);
      if (isMultiHwid) {
        if (body.hwids.length === 0 || !body.hwids.every((h) => typeof h === 'string' && h.trim().length >= 4 && h.trim().length <= 128)) {
          fields.hwids = 'Debe ser un arreglo no vacío de HWIDs válidos (4-128 caracteres).';
        }
      } else {
        if (typeof body.username !== 'string' || !/^[a-zA-Z0-9._-]{3,32}$/.test(body.username.trim())) {
          fields.username = 'Usuario requerido (3-32 caracteres alfanuméricos, ".", "_" o "-").';
        }
        if (typeof body.password !== 'string' || body.password.length < 4 || body.password.length > 64 || /[\r\n\0:]/.test(body.password)) {
          fields.password = 'Contraseña requerida (4-64 caracteres válidos).';
        }
      }

      if (body.max_connections !== undefined) {
        const mc = Number(body.max_connections);
        if (!Number.isInteger(mc) || mc < 1 || mc > 100) {
          fields.max_connections = 'Debe ser un entero entre 1 y 100.';
        }
      }
      if (body.days !== undefined) {
        const d = Number(body.days);
        if (!Number.isInteger(d) || d < 1 || d > 3650) {
          fields.days = 'Debe ser un entero entre 1 y 3650.';
        }
      }
      if (body.duration_days !== undefined) {
        const d = Number(body.duration_days);
        if (!Number.isInteger(d) || d < 1 || d > 3650) {
          fields.duration_days = 'Debe ser un entero entre 1 y 3650.';
        }
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Datos de usuario inválidos.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const cleanPayload = {};
      if (body.tier !== undefined && typeof body.tier === 'string') {
        const normalizedTier = body.tier.trim().toUpperCase();
        if (normalizedTier === 'VIP' || normalizedTier === 'FREE') {
          cleanPayload.tier = normalizedTier;
        }
      }
      if (body.days !== undefined) cleanPayload.days = Number(body.days);
      else if (body.duration_days !== undefined) cleanPayload.days = Number(body.duration_days);
      if (body.quota_bytes !== undefined && Number.isFinite(Number(body.quota_bytes)) && Number(body.quota_bytes) >= 0) {
        cleanPayload.quota_bytes = Number(body.quota_bytes);
      }
      if (typeof body.alias === 'string' && body.alias.trim()) {
        cleanPayload.alias = body.alias.trim().slice(0, 128);
      }
      if (body.reseller_id !== undefined && body.reseller_id !== null && String(body.reseller_id).trim()) {
        cleanPayload.reseller_id = String(body.reseller_id).trim().slice(0, 128);
      }
      if (typeof body.subscription_id === 'string' && body.subscription_id.trim()) {
        cleanPayload.subscription_id = body.subscription_id.trim().slice(0, 128);
      }
      if (isMultiHwid) {
        cleanPayload.hwids = body.hwids.map((h) => h.trim());
      } else {
        cleanPayload.username = body.username.trim();
        cleanPayload.password = body.password;
      }
      if (body.max_connections !== undefined) {
        cleanPayload.max_connections = Number(body.max_connections);
      }

      const result = await auspexClient.createUser(cleanPayload);
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USERS_CREATE', err);
    }
  });

  // 8. Renovar suscripción en Auspex
  app.post('/api/admin/auspex/subscriptions/:subId/renew', requireAdmin, async (req, res) => {
    try {
      const { subId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(subId)) {
        return res.status(400).json({ ok: false, error: 'subId inválido.', code: 'FIELD_INVALID' });
      }
      const days = Number(req.body?.days);
      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({
          ok: false,
          error: 'Cantidad de días inválida.',
          code: 'FIELD_INVALID',
          fields: { days: 'Debe ser un entero entre 1 y 3650.' }
        });
      }

      const result = await auspexClient.renewSubscription(subId, { days });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SUB_RENEW', err);
    }
  });

  // 9. Banear usuario en Auspex
  app.post('/api/admin/auspex/users/:userId/ban', requireAdmin, async (req, res) => {
    try {
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.', code: 'FIELD_INVALID' });
      }
      const payload = {};
      if (typeof req.body?.reason === 'string' && req.body.reason.trim()) {
        payload.reason = req.body.reason.trim().slice(0, 250);
      }
      const result = await auspexClient.banUser(userId, payload);
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USER_BAN', err);
    }
  });

  // 10. Switches en caliente de Auspex
  app.patch('/api/admin/auspex/settings', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : null;
      if (!body || Object.keys(body).length === 0) {
        return res.status(400).json({ ok: false, error: 'Se requiere al menos un campo de configuración.', code: 'FIELD_INVALID' });
      }

      const filtered = {};
      const fields = {};
      for (const [key, val] of Object.entries(body)) {
        if (!AUSPEX_SETTINGS_KEYS.has(key)) {
          fields[key] = 'Campo no permitido.';
          continue;
        }
        if (key === 'free_gb_limit_enabled') {
          if (typeof val !== 'boolean') {
            fields[key] = 'Debe ser booleano.';
            continue;
          }
          filtered[key] = val;
        } else if (key === 'announcement') {
          if (val !== null && typeof val !== 'string' && typeof val !== 'object') {
            fields[key] = 'Debe ser string, objeto o null.';
            continue;
          }
          filtered[key] = val;
        } else {
          const num = Number(val);
          if (!Number.isFinite(num) || num < 0) {
            fields[key] = 'Debe ser un número mayor o igual a 0.';
            continue;
          }
          filtered[key] = num;
        }
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Configuración de Auspex inválida.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const result = await auspexClient.updateSettings(filtered);
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_SETTINGS_PATCH', err);
    }
  });

  // 11. Disparar backup inmediato en Auspex
  app.post('/api/admin/auspex/backup-now', requireAdmin, async (req, res) => {
    try {
      const result = await auspexClient.backupNow(req.body || {});
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_BACKUP_NOW', err);
    }
  });

  // 12. Forzar publicación del catálogo público hacia api.joif.net desde Auspex
  app.post('/api/admin/auspex/publish-catalog', requireAdmin, async (req, res) => {
    try {
      const result = await auspexClient.request('POST', '/api/v1/admin/publish-catalog', {});
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_PUBLISH_CATALOG', err);
    }
  });

  // ==========================================
  // CRUD DE PLANES RESELLER (ADMIN)
  // ==========================================

  app.get('/api/admin/reseller-plans', requireAdmin, async (req, res) => {
    try {
      const result = await database.query('SELECT * FROM reseller_plans ORDER BY id DESC');
      return res.json({ success: true, plans: result.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_PLANS_LIST', err);
    }
  });

  app.post('/api/admin/reseller-plans', requireAdmin, async (req, res) => {
    try {
      const {
        name,
        tier = 'VIP',
        max_slots = 10,
        duration_days = 30,
        price_ars = 0,
        price_usd = 0,
        is_active = 1
      } = req.body || {};

      const fields = {};
      if (typeof name !== 'string' || !name.trim() || name.trim().length > 100) {
        fields.name = 'Nombre requerido (1-100 caracteres).';
      }
      const normalizedTier = typeof tier === 'string' ? tier.trim().toUpperCase() : '';
      if (normalizedTier !== 'VIP' && normalizedTier !== 'FREE') {
        fields.tier = 'Debe ser VIP o FREE.';
      }
      const slotsNum = Number(max_slots);
      if (!Number.isInteger(slotsNum) || slotsNum < 1 || slotsNum > 100000) {
        fields.max_slots = 'Debe ser un entero positivo.';
      }
      const daysNum = Number(duration_days);
      if (!Number.isInteger(daysNum) || daysNum < 1 || daysNum > 3650) {
        fields.duration_days = 'Debe ser un entero entre 1 y 3650.';
      }
      const arsNum = Number(price_ars);
      if (!Number.isFinite(arsNum) || arsNum < 0) {
        fields.price_ars = 'Debe ser un número >= 0.';
      }
      const usdNum = Number(price_usd);
      if (!Number.isFinite(usdNum) || usdNum < 0) {
        fields.price_usd = 'Debe ser un número >= 0.';
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Datos de plan reseller inválidos.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const activeInt = is_active ? 1 : 0;
      const insertRes = await database.query(
        `INSERT INTO reseller_plans (name, tier, max_slots, duration_days, price_ars, price_usd, is_active)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [name.trim(), normalizedTier, slotsNum, daysNum, arsNum, usdNum, activeInt]
      );

      const created = await database.query('SELECT * FROM reseller_plans WHERE id = ?', [insertRes.lastID]);
      return res.status(201).json({ success: true, plan: created.rows[0] });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_PLANS_CREATE', err);
    }
  });

  app.put('/api/admin/reseller-plans/:id', requireAdmin, async (req, res) => {
    try {
      const planId = Number(req.params.id);
      if (!Number.isInteger(planId) || planId < 1) {
        return res.status(400).json({ ok: false, error: 'ID de plan inválido.', code: 'FIELD_INVALID' });
      }

      const existing = await database.query('SELECT * FROM reseller_plans WHERE id = ?', [planId]);
      if (existing.rowCount === 0) {
        return res.status(404).json({ ok: false, error: 'Plan reseller no encontrado.', code: 'NOT_FOUND' });
      }

      const current = existing.rows[0];
      const body = req.body || {};
      const fields = {};

      const nextName = body.name !== undefined ? String(body.name).trim() : current.name;
      if (!nextName || nextName.length > 100) fields.name = 'Nombre inválido (1-100 caracteres).';

      const nextTier = body.tier !== undefined ? String(body.tier).trim().toUpperCase() : current.tier;
      if (nextTier !== 'VIP' && nextTier !== 'FREE') fields.tier = 'Debe ser VIP o FREE.';

      const nextSlots = body.max_slots !== undefined ? Number(body.max_slots) : current.max_slots;
      if (!Number.isInteger(nextSlots) || nextSlots < 1 || nextSlots > 100000) fields.max_slots = 'Debe ser un entero positivo.';

      const nextDays = body.duration_days !== undefined ? Number(body.duration_days) : current.duration_days;
      if (!Number.isInteger(nextDays) || nextDays < 1 || nextDays > 3650) fields.duration_days = 'Debe ser un entero entre 1 y 3650.';

      const nextArs = body.price_ars !== undefined ? Number(body.price_ars) : current.price_ars;
      if (!Number.isFinite(nextArs) || nextArs < 0) fields.price_ars = 'Debe ser un número >= 0.';

      const nextUsd = body.price_usd !== undefined ? Number(body.price_usd) : current.price_usd;
      if (!Number.isFinite(nextUsd) || nextUsd < 0) fields.price_usd = 'Debe ser un número >= 0.';

      const nextActive = body.is_active !== undefined ? (body.is_active ? 1 : 0) : current.is_active;

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Datos de actualización inválidos.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      await database.query(
        `UPDATE reseller_plans
         SET name = ?, tier = ?, max_slots = ?, duration_days = ?, price_ars = ?, price_usd = ?, is_active = ?
         WHERE id = ?`,
        [nextName, nextTier, nextSlots, nextDays, nextArs, nextUsd, nextActive, planId]
      );

      const updated = await database.query('SELECT * FROM reseller_plans WHERE id = ?', [planId]);
      return res.json({ success: true, plan: updated.rows[0] });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_PLANS_UPDATE', err);
    }
  });

  app.delete('/api/admin/reseller-plans/:id', requireAdmin, async (req, res) => {
    try {
      const planId = Number(req.params.id);
      if (!Number.isInteger(planId) || planId < 1) {
        return res.status(400).json({ ok: false, error: 'ID de plan inválido.', code: 'FIELD_INVALID' });
      }
      const delRes = await database.query('DELETE FROM reseller_plans WHERE id = ?', [planId]);
      if (delRes.changes === 0) {
        return res.status(404).json({ ok: false, error: 'Plan reseller no encontrado.', code: 'NOT_FOUND' });
      }
      return res.json({ success: true, message: 'Plan reseller eliminado.' });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_PLANS_DELETE', err);
    }
  });

  // ==========================================
  // CONFIGURACIÓN Y GESTIÓN DE API KEYS (ADMIN)
  // ==========================================

  // Obtener configuraciones generales y estadísticas (sin filtrar secretos)
  app.get('/api/admin/settings', requireAdmin, async (req, res) => {
    try {
      const configRes = await database.query('SELECT key, value FROM admin_config');
      const configs = {};
      configRes.rows.forEach((r) => {
        if (!SENSITIVE_ADMIN_CONFIG_KEYS.has(r.key)) {
          configs[r.key] = r.value;
        }
      });

      const srvCount = await database.query('SELECT COUNT(*) as count FROM servers');
      const accCount = await database.query('SELECT COUNT(*) as count FROM accounts');
      const todayCount = await database.query("SELECT COUNT(*) as count FROM accounts WHERE date(created_at) = date('now')");
      const keysCount = await database.query('SELECT COUNT(*) as count FROM api_keys WHERE is_active = 1');

      res.json({
        success: true,
        configs,
        stats: {
          total_servers: srvCount.rows[0]?.count || 0,
          total_accounts: accCount.rows[0]?.count || 0,
          today_accounts: todayCount.rows[0]?.count || 0,
          active_api_keys: keysCount.rows[0]?.count || 0
        }
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SETTINGS_GET', err);
    }
  });

  // Actualizar configuraciones
  app.post('/api/admin/settings', requireAdmin, async (req, res) => {
    try {
      const { settings } = req.body || {};
      if (!settings || typeof settings !== 'object') {
        return res.status(400).json({ error: 'Configuración inválida' });
      }

      for (const [key, value] of Object.entries(settings)) {
        if (SENSITIVE_ADMIN_CONFIG_KEYS.has(key)) continue;
        await database.query(
          `INSERT INTO admin_config (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
          [key, String(value)]
        );
      }

      await telegramService.reloadConfig();

      res.json({ success: true, message: 'Configuraciones actualizadas exitosamente.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_SETTINGS_POST', err);
    }
  });

  // Cambiar contraseña de administrador (guarda hash scrypt y borra legacy texto plano)
  app.post('/api/admin/change-password', requireAdmin, async (req, res) => {
    try {
      const { new_password } = req.body || {};
      if (!new_password || typeof new_password !== 'string' || new_password.length < 8) {
        return res.status(400).json({ error: 'La nueva contraseña debe tener al menos 8 caracteres.' });
      }

      const hashed = hashAdminPassword(new_password);
      await database.query(
        `INSERT INTO admin_config (key, value) VALUES ('admin_password_hash', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        [hashed]
      );
      await database.query("DELETE FROM admin_config WHERE key = 'admin_password'");

      res.json({ success: true, message: 'Contraseña de administrador actualizada.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_CHANGE_PASSWORD', err);
    }
  });

  // Probar credenciales del Bot de Telegram y Grupo
  app.post('/api/admin/telegram/test', requireAdmin, async (req, res) => {
    try {
      const { botToken, groupId } = req.body || {};
      const result = await telegramService.testConnection({ botToken, groupId });
      if (!result.success) {
        return res.status(400).json(result);
      }
      if (result.bot?.username) {
        await database.query(
          `INSERT INTO admin_config (key, value) VALUES ('telegram_bot_username', ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
          [result.bot.username]
        );
      }
      res.json(result);
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_TELEGRAM_TEST', err);
    }
  });

  // Listar todas las API Keys
  app.get('/api/admin/api-keys', requireAdmin, async (req, res) => {
    try {
      const result = await database.query(`
        SELECT id, key_token, name, role, is_active, daily_limit, total_created, created_at, last_used_at
        FROM api_keys
        ORDER BY created_at DESC
      `);
      res.json({ success: true, keys: result.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_LIST', err);
    }
  });

  // Generar nueva API Key (estilo joif_live_...)
  app.post('/api/admin/api-keys', requireAdmin, async (req, res) => {
    try {
      const { name, daily_limit } = req.body || {};
      const keyToken = 'joif_live_' + crypto.randomBytes(24).toString('hex');
      const keyName = name && name.trim() ? name.trim() : 'Token JOIF Reseller ' + new Date().toISOString().slice(0, 10);
      const limit = Number(daily_limit) > 0 ? Number(daily_limit) : 500;

      const result = await database.query(
        `INSERT INTO api_keys (key_token, name, daily_limit)
         VALUES (?, ?, ?)`,
        [keyToken, keyName, limit]
      );

      res.status(201).json({
        success: true,
        message: 'API Key generada exitosamente.',
        key: {
          id: result.lastID,
          key_token: keyToken,
          name: keyName,
          daily_limit: limit,
          is_active: 1
        }
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_CREATE', err);
    }
  });

  // Alternar estado activo de API Key
  app.post('/api/admin/api-keys/:id/toggle', requireAdmin, async (req, res) => {
    try {
      const curr = await database.query('SELECT is_active FROM api_keys WHERE id = ?', [req.params.id]);
      if (curr.rowCount === 0) return res.status(404).json({ error: 'Key no encontrada' });
      const newStatus = curr.rows[0].is_active ? 0 : 1;
      await database.query('UPDATE api_keys SET is_active = ? WHERE id = ?', [newStatus, req.params.id]);
      res.json({ success: true, is_active: newStatus });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_TOGGLE', err);
    }
  });

  // Eliminar API Key
  app.delete('/api/admin/api-keys/:id', requireAdmin, async (req, res) => {
    try {
      await database.query('DELETE FROM api_keys WHERE id = ?', [req.params.id]);
      res.json({ success: true, message: 'API Key eliminada.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_DELETE', err);
    }
  });

  // ==========================================
  // API JOIF RESELLER (INTEGRACIÓN EXTERNA)
  // ==========================================

  app.use('/api/v1/reseller', resellerApiLimiter);

  // 1. Crear cuenta SSH en un VPS asignado (POST /api/v1/reseller/ssh/create)
  app.post('/api/v1/reseller/ssh/create', requireResellerAuth, async (req, res) => {
    try {
      const { username, password, connection_limit, expiration_days, vps_id, gb_limity } = req.body || {};

      if (!username || !password) {
        return res.status(400).json({ error: 'Faltan campos obligatorios: username y password.' });
      }

      if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
        return res.status(400).json({ error: 'El nombre de usuario debe contener entre 3 y 24 caracteres alfanuméricos.' });
      }

      if (typeof password !== 'string' || password.length < 4 || password.length > 64 || /[\r\n\0:]/.test(password)) {
        return res.status(400).json({ error: 'La contraseña debe tener entre 4 y 64 caracteres válidos (sin saltos ni dos puntos).' });
      }

      let server = null;
      if (vps_id !== undefined && vps_id !== null && vps_id !== '') {
        const srvRes = await database.query('SELECT * FROM servers WHERE (id = ? OR rowid = ?) AND is_active = 1', [String(vps_id), String(vps_id)]);
        server = srvRes.rows[0];
      }
      if (!server) {
        const fallback = await database.query('SELECT * FROM servers WHERE is_active = 1 ORDER BY created_at ASC LIMIT 1');
        server = fallback.rows[0];
      }
      if (!server) {
        return res.status(503).json({ error: 'No hay servidores VPS disponibles o activos en el clúster.' });
      }

      const durationDays = Number(expiration_days) > 0 ? Number(expiration_days) : 30;
      const expiresDate = new Date(Date.now() + durationDays * 24 * 60 * 60 * 1000);
      const expiresIso = expiresDate.toISOString();

      try {
        await createEdgeAccount({
          apiUrl: server.api_url,
          apiSecret: server.api_secret,
          username,
          password,
          expirationDate: expiresIso,
          maxConnections: Number(connection_limit) || 1
        });
      } catch (edgeErr) {
        console.error(`[RESELLER API] Error creando cuenta en VPS ${server.name}:`, edgeErr.message);
        return res.status(502).json({ error: `Error al crear cuenta en ${server.name}.` });
      }

      await database.query(
        `INSERT INTO accounts (server_id, username, password, created_by_ip, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        [server.id, username, password, 'API_JOIF_RESELLER', expiresIso]
      );

      await database.query(
        `UPDATE api_keys
         SET total_created = total_created + 1, last_used_at = CURRENT_TIMESTAMP
         WHERE id = ?`,
        [req.resellerKey.id]
      );

      let payload = server.payload_template;
      if (!payload) {
        payload = `GET / HTTP/1.3[crlf]Host: rexo.personal.com.ar[crlf][crlf][crlf][split][crlf][split]GETT / HTTP/1.1[crlf]Host: ${server.domain}[crlf]Connection: Keep-Alive[crlf]Upgrade: websocket[crlf][crlf]`;
      }

      return res.status(201).json({
        success: true,
        message: 'Cuenta creada con éxito en el clúster',
        data: {
          username,
          password,
          connection_limit: Number(connection_limit) || 1,
          gb_limit: Number(gb_limity) || 0,
          expiration_days: durationDays,
          expires_at: expiresIso,
          vps_id: server.id,
          server: {
            id: server.id,
            name: server.name,
            country: server.country_name,
            flag: server.flag,
            domain: server.domain,
            ip: server.ip,
            ssh_port: server.ssh_port,
            proxy_port: server.proxy_port,
            ssl_port: server.ssl_port,
            udpgw_port: server.udpgw_port
          },
          payload
        }
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_SSH_CREATE', err);
    }
  });

  // 2. Info de cuenta específica (GET /api/v1/reseller/ssh/info/:username)
  app.get('/api/v1/reseller/ssh/info/:username', requireResellerAuth, async (req, res) => {
    try {
      const { username } = req.params;
      const accRes = await database.query(
        `SELECT a.*, s.name as server_name, s.domain, s.ip, s.ssh_port, s.proxy_port, s.udpgw_port, s.api_url, s.api_secret
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.username = ?
         ORDER BY a.created_at DESC LIMIT 1`,
        [username]
      );

      if (accRes.rowCount === 0) {
        return res.status(404).json({ error: `Usuario ${username} no encontrado` });
      }

      const acc = accRes.rows[0];
      const expDate = new Date(acc.expires_at);
      const now = new Date();
      const daysRemaining = Math.max(0, Math.ceil((expDate - now) / (1000 * 60 * 60 * 24)));

      return res.json({
        success: true,
        username: acc.username,
        server_id: acc.server_id,
        server_name: acc.server_name,
        domain: acc.domain,
        ip: acc.ip,
        ports: {
          ssh: acc.ssh_port,
          proxy: acc.proxy_port,
          udpgw: acc.udpgw_port
        },
        expires_at: acc.expires_at,
        days_remaining: daysRemaining,
        created_at: acc.created_at,
        is_active: expDate > now
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_SSH_INFO', err);
    }
  });

  // 3. Listar cuentas creadas (GET /api/v1/reseller/ssh/list)
  app.get('/api/v1/reseller/ssh/list', requireResellerAuth, async (req, res) => {
    try {
      const result = await database.query(`
        SELECT a.id, a.server_id, s.name as server_name, s.domain, s.ip,
               a.username, a.expires_at, a.created_at,
               CASE WHEN datetime(a.expires_at) > datetime('now') THEN 1 ELSE 0 END as is_active
        FROM accounts a
        JOIN servers s ON a.server_id = s.id
        ORDER BY a.created_at DESC
        LIMIT 200
      `);

      return res.json({
        success: true,
        total: result.rowCount,
        accounts: result.rows || []
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_SSH_LIST', err);
    }
  });

  // 4. Eliminar cuenta permanentemente (DELETE /api/v1/reseller/ssh/delete/:username)
  app.delete('/api/v1/reseller/ssh/delete/:username', requireResellerAuth, async (req, res) => {
    try {
      const { username } = req.params;
      const accRes = await database.query(
        `SELECT a.id, a.username, a.server_id, s.api_url, s.api_secret
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.username = ?
         LIMIT 1`,
        [username]
      );

      if (accRes.rowCount === 0) {
        return res.status(404).json({ error: `Usuario ${username} no encontrado` });
      }

      const acc = accRes.rows[0];

      try {
        await deleteEdgeAccount({
          apiUrl: acc.api_url,
          apiSecret: acc.api_secret,
          username: acc.username
        });
      } catch (e) {
        console.warn('[RESELLER API] Aviso eliminando en VPS:', e.message);
      }

      await database.query('DELETE FROM accounts WHERE id = ?', [acc.id]);

      return res.json({
        success: true,
        message: `Cuenta ${username} eliminada permanentemente del clúster.`
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_SSH_DELETE', err);
    }
  });

  // Manejador seguro de errores de parseo JSON y errores no controlados
  app.use((err, req, res, _next) => {
    if (err && err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Payload demasiado grande (máximo 512kb).', code: 'PAYLOAD_TOO_LARGE' });
    }
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'JSON malformado en el cuerpo de la solicitud.', code: 'INVALID_JSON' });
    }
    return sendSafeServerError(res, 'UNHANDLED_EXPRESS', err);
  });

  const closeResources = () => {
    clearInterval(cleanupAdminAttempts);
    adminLoginLimiter.close();
    adminApiLimiter.close();
    webhookLimiter.close();
    publicReadLimiter.close();
    publicSensitiveLimiter.close();
    resellerApiLimiter.close();
    if (antibot && typeof antibot.close === 'function') antibot.close();
    if (telegramService && typeof telegramService.stopPolling === 'function') telegramService.stopPolling();
  };

  return { app, database, antibot, telegramService, auspexClient, closeResources };
}

if (require.main === module) {
  const { app, closeResources } = createApp();
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`🌐 [PORTAL-HUB] Servidor Central activo en http://0.0.0.0:${PORT}`);
  });

  const shutdown = () => {
    closeResources();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = {
  createApp,
  AntibotChallengeCache,
  TelegramService,
  getClientIpFromRequest,
  isTrustedProxyIp,
  computeTrafficLight,
  sendSafeServerError,
  signAdminToken,
  verifyAdminToken
};
