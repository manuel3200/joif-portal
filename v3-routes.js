'use strict';

const crypto = require('node:crypto');
const forge = require('node-forge');
const sharp = require('sharp');

const PACKAGE_NAME_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/;
const VALID_TIERS = new Set(['BASE', 'TYRO', 'CUSTOS', 'QUAESITOR', 'PRAETOR']);
const VALID_COUPON_TYPES = new Set(['PLAN_DISCOUNT', 'JCR_BONUS_OR_DISCOUNT', 'SEAT_GIVEAWAY']);
const MAX_LOGO_BYTES = 2 * 1024 * 1024;
const VALID_BUILD_STATUSES = new Set(['BUILDING', 'SUCCESS', 'FAILED']);

const BANNER_ALLOWED_TAGS = new Set(['b', 'i', 'u', 'strong', 'em', 'br', 'p', 'span', 'div', 'a', 'h1', 'h2', 'h3', 'h4', 'ul', 'ol', 'li', 'small']);
const RESERVED_SLUGS = new Set([
  'admin', 'panel', 'api', 'www', 'joif', 'app', 'download', 'static', 'public', 'login',
  'reseller', 'portal', 'auth', 'webhooks', 'support', 'status', 'cdn'
]);

function makeErrCode() {
  return `ERR-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

function sendV3Error(res, status, message, err) {
  const code = makeErrCode();
  if (err) {
    console.error(`[${code}]`, err && err.stack ? err.stack : err);
  }
  return res.status(status).json({ error: message, code });
}

function safeCompareBearer(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function createV3RateLimiter({ windowMs = 60_000, max = 10, keyFn, message = 'Demasiadas solicitudes. Intentá nuevamente en un minuto.' } = {}) {
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) {
      if (now >= v.resetAt) hits.delete(k);
    }
  }, windowMs);
  if (typeof timer.unref === 'function') timer.unref();

  return (req, res, next) => {
    const now = Date.now();
    const key = String(typeof keyFn === 'function' ? keyFn(req) : (req.ip || req.socket?.remoteAddress || 'unknown'));
    let entry = hits.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({ error: message, code: 'RATE_LIMITED' });
    }
    next();
  };
}

function normalizeServiceModeForWorker(mode) {
  const raw = String(mode || '').trim().toUpperCase();
  if (raw === 'VIP_AND_FREE' || raw === 'HYBRID') return 'hybrid';
  if (raw === 'VIP_ONLY') return 'vip_only';
  return 'vip_only';
}

function normalizeServiceModeForDb(mode) {
  const raw = String(mode || '').trim().toUpperCase();
  if (raw === 'VIP_AND_FREE' || raw === 'HYBRID') return 'VIP_AND_FREE';
  return 'VIP_ONLY';
}

function normalizeInAppNotice(raw) {
  if (typeof raw === 'string') {
    const trimmed = raw.trim().slice(0, 500);
    return {
      enabled: Boolean(trimmed),
      id: trimmed ? `notice_${Date.now()}` : '',
      title: '',
      body: trimmed,
      cta_label: '',
      cta_url: ''
    };
  }
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const ctaUrl = String(raw.cta_url || '').trim();
    const safeCtaUrl = ctaUrl && /^https:\/\/[^\s"'<>`]{1,280}$/i.test(ctaUrl) ? ctaUrl : '';
    const body = String(raw.body ?? raw.message ?? '').trim().slice(0, 500);
    const title = String(raw.title ?? '').trim().slice(0, 120);
    const ctaLabel = String(raw.cta_label ?? '').trim().slice(0, 60);
    const enabled = Boolean(raw.enabled);
    return {
      enabled,
      id: String(raw.id || (enabled ? `notice_${Date.now()}` : '')).trim().slice(0, 64),
      title,
      body,
      cta_label: ctaLabel,
      cta_url: safeCtaUrl
    };
  }
  return {
    enabled: false,
    id: '',
    title: '',
    body: '',
    cta_label: '',
    cta_url: ''
  };
}

function sanitizeLogoToPng512(rawInput) {
  return (async () => {
    const str = String(rawInput || '').trim();
    if (!str) return { ok: false, error: 'Logo vacío.' };
    if (/data:image\/svg/i.test(str) || /<svg[\s>]/i.test(str)) {
      return { ok: false, error: 'Formato SVG no permitido. Subí PNG, JPEG o WebP.' };
    }
    const stripped = str.replace(/^data:image\/(?:png|jpeg|jpg|webp);base64,/i, '');
    if (/^data:/i.test(stripped)) {
      return { ok: false, error: 'Tipo de imagen no permitido. Subí PNG, JPEG o WebP.' };
    }
    const buf = Buffer.from(stripped, 'base64');
    if (!buf.length) {
      return { ok: false, error: 'Imagen base64 inválida.' };
    }
    if (buf.length > MAX_LOGO_BYTES) {
      return { ok: false, error: 'El logo supera el máximo permitido de 2 MB.' };
    }
    const headUtf8 = buf.slice(0, 256).toString('utf8').toLowerCase();
    if (headUtf8.includes('<svg') || headUtf8.includes('<?xml')) {
      return { ok: false, error: 'Contenido SVG/XML no permitido.' };
    }
    try {
      const meta = await sharp(buf, { limitInputPixels: 4096 * 4096 }).metadata();
      if (!meta || !['png', 'jpeg', 'webp'].includes(String(meta.format || '').toLowerCase())) {
        return { ok: false, error: 'El archivo no es una imagen PNG, JPEG o WebP válida.' };
      }
      const pngBuf = await sharp(buf, { limitInputPixels: 4096 * 4096 })
        .resize(512, 512, { fit: 'cover' })
        .png({ compressionLevel: 9 })
        .toBuffer();
      return { ok: true, base64: pngBuf.toString('base64') };
    } catch {
      return { ok: false, error: 'No se pudo procesar la imagen del logo.' };
    }
  })();
}

function generatePkcs12Keystore({ packageName, appName }) {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString('hex');
  const now = new Date();
  cert.validity.notBefore = now;
  const notAfter = new Date(now);
  notAfter.setFullYear(now.getFullYear() + 25);
  cert.validity.notAfter = notAfter;

  const safeCn = String(appName || packageName || 'JOIF WhiteLabel').replace(/[^\w .-]/g, '').slice(0, 60) || 'JOIF WhiteLabel';
  const attrs = [
    { name: 'commonName', value: safeCn },
    { name: 'organizationName', value: String(packageName || 'com.joif.wl').slice(0, 60) }
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.sign(keys.privateKey, forge.md.sha256.create());

  const storePassword = crypto.randomBytes(24).toString('base64url');
  const alias = 'release';
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, [cert], storePassword, {
    algorithm: '3des',
    friendlyName: alias
  });
  const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
  const p12Buffer = Buffer.from(p12Der, 'binary');
  const derCert = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const sha256Fingerprint = crypto.createHash('sha256').update(Buffer.from(derCert, 'binary')).digest('hex');

  return {
    format: 'PKCS12',
    alias,
    store_password: storePassword,
    p12_base64: p12Buffer.toString('base64'),
    sha256_fingerprint: sha256Fingerprint,
    created_at_ms: Date.now()
  };
}

// Sanitizador por ALLOWLIST: toda etiqueta no permitida se descarta, todos los atributos se eliminan
// salvo href https:// en <a>. El texto se re-escapa, por lo que no hay bypass por anidado/entidades.
function sanitizeBannerHtml(raw) {
  if (typeof raw !== 'string') return '';
  const input = raw.slice(0, 8192);
  const esc = (s) => s.replace(/&(?!(?:amp|lt|gt|quot|#39);)/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  let out = '';
  let last = 0;
  const re = /<([^<>]*)>/g;
  let m;
  while ((m = re.exec(input)) !== null) {
    out += esc(input.slice(last, m.index));
    last = re.lastIndex;
    const tm = /^\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9]*)([\s\S]*)$/.exec(m[1]);
    if (!tm) continue;
    const name = tm[2].toLowerCase();
    if (!BANNER_ALLOWED_TAGS.has(name)) continue;
    if (tm[1] === '/') { if (name !== 'br') out += `</${name}>`; continue; }
    if (name === 'br') { out += '<br>'; continue; }
    if (name === 'a') {
      const hm = /href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tm[3]);
      const href = hm ? (hm[1] !== undefined ? hm[1] : hm[2]) : '';
      out += /^https:\/\/[^\s"'<>`]+$/i.test(href)
        ? `<a href="${escapeHtml(href)}" rel="noopener noreferrer nofollow" target="_blank">`
        : '<a>';
      continue;
    }
    out += `<${name}>`;
  }
  out += esc(input.slice(last));
  return out.trim();
}

const UI_THEME_KEY_MAP = {
  app_name: 'app_name',
  appName: 'app_name',
  primary_color: 'primary_color',
  primaryColor: 'primary_color',
  secondary_color: 'secondary_color',
  secondaryColor: 'secondary_color',
  background_color: 'background_color',
  backgroundColor: 'background_color',
  bgColor: 'background_color',
  surface_color: 'surface_color',
  surfaceColor: 'surface_color',
  cardColor: 'surface_color',
  text_color: 'text_color',
  textColor: 'text_color',
  accent_color: 'accent_color',
  accentColor: 'accent_color',
  logo_url: 'logo_url',
  logoUrl: 'logo_url',
  support_url: 'support_url',
  supportUrl: 'support_url',
  telegram_url: 'telegram_url',
  telegramUrl: 'telegram_url',
  website_url: 'website_url',
  websiteUrl: 'website_url',
  show_powered_by_joif: 'show_powered_by_joif',
  showPoweredByJoif: 'show_powered_by_joif',
  version: 'version'
};

const UI_THEME_COLOR_KEYS = new Set([
  'primary_color', 'secondary_color', 'background_color', 'surface_color', 'text_color', 'accent_color'
]);
const UI_THEME_URL_KEYS = new Set([
  'logo_url', 'support_url', 'telegram_url', 'website_url'
]);
const UI_THEME_LEGACY_KEYS = new Set([
  'layoutPreset', 'buttonShape', 'showLogsButton', 'showWifiTab', 'noticeText'
]);

function validateUiTheme(theme) {
  if (!theme || typeof theme !== 'object' || Array.isArray(theme)) {
    return { valid: false, error: 'ui_theme debe ser un objeto JSON.' };
  }
  const sanitized = {};
  for (const [k, v] of Object.entries(theme)) {
    const canonical = UI_THEME_KEY_MAP[k];
    if (!canonical) {
      if (UI_THEME_LEGACY_KEYS.has(k)) {
        continue;
      }
      return { valid: false, error: `Campo no permitido en ui_theme: ${k}` };
    }
    if (UI_THEME_COLOR_KEYS.has(canonical)) {
      if (typeof v !== 'string' || !/^#[0-9a-fA-F]{6}$/.test(v)) {
        return { valid: false, error: `Color inválido en ${k}` };
      }
      sanitized[canonical] = v;
    } else if (UI_THEME_URL_KEYS.has(canonical)) {
      const s = String(v ?? '').trim();
      if (s && !/^https:\/\/[^\s"'<>`]{1,280}$/i.test(s)) {
        return { valid: false, error: `${k} debe ser una URL https:// válida.` };
      }
      sanitized[canonical] = s;
    } else if (canonical === 'show_powered_by_joif') {
      sanitized[canonical] = Boolean(v);
    } else if (canonical === 'version') {
      const n = Number(v);
      if (!Number.isFinite(n) || n < 1 || n > 100000) {
        return { valid: false, error: 'version inválida en ui_theme.' };
      }
      sanitized[canonical] = Math.trunc(n);
    } else {
      sanitized[canonical] = String(v ?? '').replace(/[<>]/g, '').slice(0, 60);
    }
  }
  return { valid: true, theme: sanitized };
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvSafeCell(val) {
  let s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

function encryptKeystoreAes256Gcm(plainText, secretKeyHex) {
  if (typeof secretKeyHex !== 'string' || Buffer.byteLength(secretKeyHex, 'utf8') < 32) {
    const e = new Error('KEYSTORE_MASTER_SECRET_MISSING');
    e.code = 'KEYSTORE_MASTER_SECRET_MISSING';
    throw e;
  }
  const key = crypto.createHash('sha256').update(secretKeyHex).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function mountV3Routes({
  app,
  db,
  fxService,
  auspexClient = null,
  catalogClient = null,
  githubDispatch = null,
  requireAdmin,
  requireSession,
  adminApiLimiter,
  publicReadLimiter,
  auditLog
}) {
  const logAudit = async (ev, data = {}) => {
    try {
      if (auditLog && typeof auditLog.record === 'function') {
        await auditLog.record({
          actor: String(data.actor || 'admin'),
          ip: '',
          action: String(ev).toUpperCase().replace(/[^A-Z0-9]+/g, '_'),
          resource_id: String(data.resellerId || data.target_reseller || data.code || data.tierCode || ''),
          summary: JSON.stringify(data).slice(0, 500),
          result: 'OK'
        });
      }
    } catch {
      // no bloquear la operación por un fallo de auditoría
    }
  };
  const isNonNegNum = (v, max = 1e9) => v === null || v === undefined || v === '' || (Number.isFinite(Number(v)) && Number(v) >= 0 && Number(v) <= max);
  const couponRedeemLimiter = createV3RateLimiter({
    windowMs: 60_000,
    max: 10,
    keyFn: (req) => `cpn:${(req.auth && req.auth.auspex_reseller_id) || req.ip || 'unknown'}`,
    message: 'Demasiados intentos de canje de cupón. Esperá un minuto.'
  });
  const callbackLimiter = createV3RateLimiter({
    windowMs: 60_000,
    max: 10,
    keyFn: (req) => `cb:${req.ip || req.socket?.remoteAddress || 'unknown'}`,
    message: 'Demasiadas notificaciones de build. Esperá un minuto.'
  });

  // --- FX ARS <-> USDT ---
  app.get('/api/fx/rate', publicReadLimiter, async (req, res) => {
    try {
      const rate = await fxService.getEffectiveRate();
      res.json({ ok: true, ...rate });
    } catch {
      res.status(500).json({ error: 'Error al consultar cotización.', code: 'ERR-FX-01' });
    }
  });

  app.post('/api/admin/fx/refresh', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const rate = await fxService.refreshRate();
      await logAudit('fx.refresh', { actor: 'admin', rate: rate.rate_ars_per_usdt, source: rate.source });
      res.json({ ok: true, ...rate });
    } catch {
      res.status(500).json({ error: 'Error al actualizar cotización.', code: 'ERR-FX-02' });
    }
  });

  app.put('/api/admin/fx/override', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const { manual_override_ars, spread_pct } = req.body || {};
      const rate = await fxService.setManualOverride(manual_override_ars, spread_pct);
      await logAudit('fx.override', { actor: 'admin', manual_override_ars, spread_pct });
      res.json({ ok: true, ...rate });
    } catch (err) {
      if (err.message === 'INVALID_MANUAL_RATE' || err.message === 'INVALID_SPREAD_PCT') {
        return res.status(400).json({ error: 'Valor de cotización o margen inválido.' });
      }
      res.status(500).json({ error: 'Error al guardar override FX.', code: 'ERR-FX-03' });
    }
  });

  // --- Planes TYRO..PRAETOR + BASE ---
  app.get('/api/admin/v3/tiers', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const result = await db.query('SELECT * FROM reseller_tiers ORDER BY price_ars ASC');
      res.json({ ok: true, tiers: result.rows || [] });
    } catch {
      res.status(500).json({ error: 'Error al listar planes.', code: 'ERR-TIER-01' });
    }
  });

  app.put('/api/admin/v3/tiers/:tierCode', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const tierCode = String(req.params.tierCode || '').toUpperCase();
      if (!VALID_TIERS.has(tierCode)) {
        return res.status(400).json({ error: 'Nivel inválido.' });
      }
      const body = req.body || {};
      const priceArs = Number(body.price_ars ?? 0);
      const includedSeats = Number(body.included_seats ?? 0);
      const discount3m = Number(body.discount_3m_pct ?? 0);
      const discount6m = Number(body.discount_6m_pct ?? 0);
      const buildQuota = Number(body.builds_per_month ?? body.build_quota ?? 0);
      const extraBuildMilles = body.extra_build_milles !== undefined
        ? Math.round(Number(body.extra_build_milles))
        : Math.round(Number(body.extra_build_jcr ?? 2) * 1000);
      const extraBuildJcr = Number((extraBuildMilles / 1000).toFixed(3));
      const dailyTrials = Number(body.daily_trial_limit ?? body.daily_trials ?? 5);
      const hwidResetLimit = Number(body.hwid_reset_limit ?? body.hwid_resets ?? 4);
      const extraSeatDiscount = Number(body.extra_seat_discount_pct ?? body.extra_credit_discount_pct ?? 0);
      const showPoweredRaw = body.show_powered_by_joif !== undefined ? body.show_powered_by_joif : body.powered_by_joif;
      const forcePowered = tierCode === 'BASE' || tierCode === 'TYRO';
      const poweredByJoif = forcePowered ? 1 : (showPoweredRaw ? 1 : 0);
      const canWhitelabel = body.can_whitelabel !== undefined
        ? Boolean(body.can_whitelabel)
        : tierCode !== 'BASE';
      const canSubResellers = body.can_sub_resellers !== undefined
        ? Boolean(body.can_sub_resellers)
        : tierCode === 'PRAETOR';

      if ([priceArs, includedSeats, discount3m, discount6m, buildQuota, extraBuildMilles, dailyTrials, extraSeatDiscount].some((n) => !Number.isFinite(n) || n < 0) ||
          !Number.isFinite(hwidResetLimit) || hwidResetLimit < -1 ||
          [discount3m, discount6m].some((n) => n > 100) || extraSeatDiscount > 80 || priceArs > 1e9 || includedSeats > 100000 || buildQuota > 1000 || dailyTrials > 1000 || hwidResetLimit > 1000) {
        return res.status(400).json({ error: 'Parámetros numéricos inválidos.' });
      }

      if (auspexClient && typeof auspexClient.request === 'function') {
        try {
          const r = await auspexClient.request('PATCH', `/api/v1/admin/reseller-plans/${encodeURIComponent(tierCode)}`, {
            body: {
              price_ars: priceArs,
              included_seats: includedSeats,
              discount_3m_pct: discount3m,
              discount_6m_pct: discount6m,
              builds_per_month: buildQuota,
              extra_build_milles: extraBuildMilles,
              daily_trial_limit: dailyTrials,
              hwid_reset_limit: hwidResetLimit,
              show_powered_by_joif: Boolean(poweredByJoif),
              can_whitelabel: canWhitelabel,
              can_sub_resellers: canSubResellers,
              extra_seat_discount_pct: extraSeatDiscount
            }
          });
          if (r && r.ok === false) {
            return sendV3Error(res, r.status || 502, 'Error al actualizar plan en Auspex.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Auspex.', err);
        }
      }

      await db.query(
        `UPDATE reseller_tiers
         SET price_ars = ?, included_seats = ?, discount_3m_pct = ?, discount_6m_pct = ?,
             build_quota = ?, extra_build_jcr = ?, daily_trials = ?, extra_credit_discount_pct = ?,
             hwid_reset_limit = ?, powered_by_joif = ?, can_whitelabel = ?, can_sub_resellers = ?, updated_at_ms = ?
         WHERE tier_code = ?`,
        [
          priceArs, includedSeats, discount3m, discount6m, buildQuota, extraBuildJcr, dailyTrials,
          extraSeatDiscount, hwidResetLimit, poweredByJoif, canWhitelabel ? 1 : 0, canSubResellers ? 1 : 0,
          Date.now(), tierCode
        ]
      );
      await logAudit('tier.update', { actor: 'admin', tierCode, priceArs, includedSeats });
      const updated = await db.query('SELECT * FROM reseller_tiers WHERE tier_code = ?', [tierCode]);
      res.json({ ok: true, tier: updated.rows[0] });
    } catch {
      res.status(500).json({ error: 'Error al actualizar plan.', code: 'ERR-TIER-02' });
    }
  });

  // --- Overrides individuales por Revendedor ---
  app.get('/api/admin/v3/resellers/:resellerId/override', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const resellerId = String(req.params.resellerId || '').trim();
      const row = await db.query('SELECT * FROM reseller_overrides WHERE auspex_reseller_id = ?', [resellerId]);
      res.json({ ok: true, override: row.rows[0] || null });
    } catch {
      res.status(500).json({ error: 'Error al consultar override.', code: 'ERR-OVR-01' });
    }
  });

  app.put('/api/admin/v3/resellers/:resellerId/override', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const resellerId = String(req.params.resellerId || '').trim();
      if (!resellerId || resellerId.includes('..') || resellerId.includes('/')) {
        return res.status(400).json({ error: 'resellerId inválido.' });
      }
      const b = req.body || {};
      const tierCode = b.tier_code ? String(b.tier_code).toUpperCase() : null;
      if (tierCode && !VALID_TIERS.has(tierCode)) {
        return res.status(400).json({ error: 'tier_code inválido.' });
      }
      const existsRes = await db.query('SELECT 1 AS ok FROM reseller_accounts WHERE auspex_reseller_id = ?', [resellerId]);
      if (!existsRes.rows.length) {
        return res.status(404).json({ error: 'Revendedor no encontrado.' });
      }
      const toNullableInt = (v) => (v === null || v === undefined || v === '' ? null : parseInt(v, 10));
      const toNullableNum = (v) => (v === null || v === undefined || v === '' ? null : Number(v));

      const overrideIncludedSeats = toNullableInt(b.override_included_seats ?? b.custom_seats);
      const overridePlanPriceArs = toNullableNum(b.override_plan_price_ars ?? b.custom_price_ars);
      const overrideExtraSeatDiscountPct = toNullableNum(b.override_extra_seat_discount_pct ?? b.custom_extra_seat_discount_pct);
      const overrideMaxActiveSeats = toNullableInt(b.override_max_active_seats ?? b.custom_max_active_seats);
      const overrideBuildsPerMonth = toNullableInt(b.override_builds_per_month ?? b.custom_build_quota);
      const overrideExtraBuildMilles = b.override_extra_build_milles !== undefined && b.override_extra_build_milles !== null && b.override_extra_build_milles !== ''
        ? toNullableInt(b.override_extra_build_milles)
        : (b.override_extra_build_jcr !== undefined && b.override_extra_build_jcr !== null && b.override_extra_build_jcr !== ''
            ? Math.round(Number(b.override_extra_build_jcr) * 1000)
            : (b.extra_build_jcr !== undefined && b.extra_build_jcr !== null && b.extra_build_jcr !== ''
                ? Math.round(Number(b.extra_build_jcr) * 1000)
                : null));
      const overrideDailyTrialLimit = toNullableInt(b.override_daily_trial_limit ?? b.custom_daily_trials);
      const overrideHwidResetLimit = toNullableInt(b.override_hwid_reset_limit ?? b.custom_hwid_resets);
      const rawShowPowered = b.override_show_powered_by_joif !== undefined ? b.override_show_powered_by_joif : b.powered_by_joif;
      let overrideShowPoweredByJoif = rawShowPowered === null || rawShowPowered === undefined || rawShowPowered === '' ? null : Boolean(rawShowPowered);

      if (![overrideIncludedSeats, overridePlanPriceArs, overrideExtraSeatDiscountPct, overrideMaxActiveSeats, overrideBuildsPerMonth, overrideExtraBuildMilles, overrideDailyTrialLimit, overrideHwidResetLimit].every((x) => isNonNegNum(x))) {
        return res.status(400).json({ error: 'Valores de override inválidos (deben ser >= 0).' });
      }
      if (overrideExtraSeatDiscountPct !== null && overrideExtraSeatDiscountPct > 80) {
        return res.status(400).json({ error: 'override_extra_seat_discount_pct debe estar entre 0 y 80.' });
      }

      let effectiveTierForForce = tierCode;
      if (!effectiveTierForForce) {
        const curOvr = await db.query('SELECT tier_code FROM reseller_overrides WHERE auspex_reseller_id = ?', [resellerId]);
        effectiveTierForForce = (curOvr.rows && curOvr.rows[0] && curOvr.rows[0].tier_code) || 'BASE';
      }
      if (effectiveTierForForce === 'BASE' || effectiveTierForForce === 'TYRO') {
        overrideShowPoweredByJoif = true;
      }

      if (auspexClient && typeof auspexClient.request === 'function') {
        try {
          const r = await auspexClient.request('POST', `/api/v1/admin/resellers/${encodeURIComponent(resellerId)}/plan`, {
            body: {
              plan_code: tierCode,
              months: Number(b.months || 1),
              overrides: {
                override_included_seats: overrideIncludedSeats,
                override_plan_price_ars: overridePlanPriceArs,
                override_extra_seat_discount_pct: overrideExtraSeatDiscountPct,
                override_max_active_seats: overrideMaxActiveSeats,
                override_builds_per_month: overrideBuildsPerMonth,
                override_extra_build_milles: overrideExtraBuildMilles,
                override_daily_trial_limit: overrideDailyTrialLimit,
                override_hwid_reset_limit: overrideHwidResetLimit,
                override_show_powered_by_joif: overrideShowPoweredByJoif,
                can_create_userpass: Boolean(b.can_create_userpass)
              }
            }
          });
          if (r && r.ok === false) {
            return sendV3Error(res, r.status || 502, 'Error al asignar plan en Auspex.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Auspex.', err);
        }
      }

      await db.query(
        `INSERT INTO reseller_overrides
         (auspex_reseller_id, tier_code, custom_seats, custom_price_ars, custom_build_quota, custom_daily_trials, custom_hwid_resets, powered_by_joif, can_create_userpass, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(auspex_reseller_id) DO UPDATE SET
           tier_code = excluded.tier_code,
           custom_seats = excluded.custom_seats,
           custom_price_ars = excluded.custom_price_ars,
           custom_build_quota = excluded.custom_build_quota,
           custom_daily_trials = excluded.custom_daily_trials,
           custom_hwid_resets = excluded.custom_hwid_resets,
           powered_by_joif = excluded.powered_by_joif,
           can_create_userpass = excluded.can_create_userpass,
           updated_at_ms = excluded.updated_at_ms`,
        [
          resellerId,
          tierCode,
          overrideIncludedSeats,
          overridePlanPriceArs,
          overrideBuildsPerMonth,
          overrideDailyTrialLimit,
          overrideHwidResetLimit,
          overrideShowPoweredByJoif === null ? null : (overrideShowPoweredByJoif ? 1 : 0),
          b.can_create_userpass ? 1 : 0,
          Date.now()
        ]
      );
      await logAudit('reseller.override', { actor: 'admin', resellerId, tierCode });
      const saved = await db.query('SELECT * FROM reseller_overrides WHERE auspex_reseller_id = ?', [resellerId]);
      res.json({ ok: true, override: saved.rows[0] });
    } catch {
      res.status(500).json({ error: 'Error al guardar override.', code: 'ERR-OVR-02' });
    }
  });

  // --- Cupones (3 tipos) ---
  app.get('/api/admin/v3/coupons', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const rows = await db.query('SELECT * FROM coupons ORDER BY created_at_ms DESC');
      res.json({ ok: true, coupons: rows.rows || [] });
    } catch {
      res.status(500).json({ error: 'Error al listar cupones.', code: 'ERR-CPN-01' });
    }
  });

  app.post('/api/admin/v3/coupons', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const b = req.body || {};
      const code = String(b.code || '').trim().toUpperCase();
      const type = String(b.type || '').trim().toUpperCase();
      const value = Number(b.value);
      const maxUses = Math.max(1, parseInt(b.max_uses ?? 1, 10) || 1);
      const expiresAtMs = b.expires_at_ms ? Number(b.expires_at_ms) : null;

      if (!/^[A-Z0-9_-]{3,32}$/.test(code)) {
        return res.status(400).json({ error: 'Código de cupón inválido (3-32 alfanuméricos).' });
      }
      if (!VALID_COUPON_TYPES.has(type)) {
        return res.status(400).json({ error: 'Tipo de cupón inválido.' });
      }
      if (!Number.isFinite(value) || value <= 0 || value > 1e6 ||
          ((type === 'PLAN_DISCOUNT') && value > 100) || (type === 'SEAT_GIVEAWAY' && value > 1000)) {
        return res.status(400).json({ error: 'Valor de cupón inválido.' });
      }
      if (maxUses > 100000) {
        return res.status(400).json({ error: 'max_uses fuera de rango.' });
      }

      await db.query(
        `INSERT INTO coupons (code, type, value, max_uses, used_count, expires_at_ms, is_active, created_by, created_at_ms)
         VALUES (?, ?, ?, ?, 0, ?, 1, 'admin', ?)`,
        [code, type, value, maxUses, expiresAtMs, Date.now()]
      );
      if (auspexClient && typeof auspexClient.request === 'function') {
        try {
          const r = await auspexClient.request('POST', '/api/v1/admin/coupons', {
            body: {
              code,
              coupon_type: type,
              discount_pct: type === 'PLAN_DISCOUNT' ? value : 0,
              discount_milles: type === 'JCR_BONUS_OR_DISCOUNT' ? Math.round(value * 1000) : 0,
              bonus_milles: type === 'SEAT_GIVEAWAY' ? Math.round(value * 1000) : 0,
              max_total_uses: maxUses,
              expires_at_ms: expiresAtMs
            }
          });
          if (r && r.ok === false) {
            return res.status(r.status || 502).json({ error: 'Error al crear cupón en Auspex.', code: 'ERR-CPN-AUSPEX' });
          }
        } catch (err) {
          console.error('[ERR-CPN-AUSPEX]', err?.message || err);
          return res.status(502).json({ error: 'Error de comunicación con Auspex.', code: 'ERR-CPN-AUSPEX' });
        }
      }
      await logAudit('coupon.create', { actor: 'admin', code, type, value });
      res.status(201).json({ ok: true, code });
    } catch (err) {
      if (String(err.message || '').includes('UNIQUE')) {
        return res.status(409).json({ error: 'Ya existe un cupón con ese código.' });
      }
      res.status(500).json({ error: 'Error al crear cupón.', code: 'ERR-CPN-02' });
    }
  });

  app.patch('/api/admin/v3/coupons/:code', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const code = String(req.params.code || '').trim().toUpperCase();
      const isActive = req.body?.is_active ? 1 : 0;
      const existing = await db.query('SELECT code FROM coupons WHERE code = ?', [code]);
      if (!existing.rows || !existing.rows.length) {
        return res.status(404).json({ error: 'Cupón no encontrado.' });
      }
      if (auspexClient && typeof auspexClient.request === 'function') {
        try {
          const r = await auspexClient.request('PATCH', `/api/v1/admin/coupons/${encodeURIComponent(code)}`, {
            body: { is_active: Boolean(isActive) }
          });
          if (r && r.ok === false) {
            return sendV3Error(res, 502, 'Error al actualizar cupón en Auspex.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Auspex.', err);
        }
      }
      await db.query('UPDATE coupons SET is_active = ? WHERE code = ?', [isActive, code]);
      await logAudit('coupon.toggle', { actor: 'admin', code, is_active: Boolean(isActive) });
      res.json({ ok: true, code, is_active: isActive });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al actualizar cupón.', err);
    }
  });

  app.post('/api/reseller/v3/coupons/redeem', requireSession(['reseller', 'master']), couponRedeemLimiter, async (req, res) => {
    try {
      const code = String(req.body?.code || '').trim().toUpperCase();
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const cpnRes = await db.query('SELECT * FROM coupons WHERE code = ?', [code]);
      const cpn = cpnRes.rows[0];
      if (!cpn || !cpn.is_active) {
        return res.status(404).json({ error: 'Cupón inválido o inactivo.' });
      }
      if (cpn.expires_at_ms && Date.now() > Number(cpn.expires_at_ms)) {
        return res.status(400).json({ error: 'El cupón ha expirado.' });
      }

      if (auspexClient && typeof auspexClient.request === 'function') {
        // Pre-check local de duplicado o agotado antes de ir a Auspex
        const already = await db.query(
          'SELECT 1 AS ok FROM coupon_redemptions WHERE code = ? AND auspex_reseller_id = ?',
          [code, resellerId]
        );
        if (already.rows && already.rows.length) {
          return res.status(409).json({ error: 'Ya canjeaste este cupón anteriormente.' });
        }
        if (Number(cpn.used_count) >= Number(cpn.max_uses)) {
          return res.status(400).json({ error: 'El cupón alcanzó el máximo de usos.' });
        }
        const idempotencyKey = String(req.headers['x-idempotency-key'] || `cpn-${resellerId}-${code}`);
        try {
          const r = await auspexClient.request(
            'POST',
            `/api/v1/admin/resellers/${encodeURIComponent(resellerId)}/coupons/redeem`,
            {
              headers: { 'X-Idempotency-Key': idempotencyKey },
              body: { code }
            }
          );
          if (!r || r.ok === false) {
            return sendV3Error(res, (r && r.status) || 502, 'Error al canjear cupón en Auspex.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Auspex.', err);
        }
        // Solo persistimos localmente tras confirmación explícita de Auspex
        try {
          await db.query(
            'INSERT INTO coupon_redemptions (code, auspex_reseller_id, redeemed_at_ms) VALUES (?, ?, ?)',
            [code, resellerId, Date.now()]
          );
          await db.query(
            'UPDATE coupons SET used_count = used_count + 1 WHERE code = ? AND is_active = 1 AND used_count < max_uses',
            [code]
          );
        } catch (err) {
          if (!String(err.message || '').includes('UNIQUE')) {
            return sendV3Error(res, 500, 'Error al registrar canje de cupón.', err);
          }
        }
        return res.json({ ok: true, code, type: cpn.type, value: cpn.value });
      }

      // Flujo atómico local cuando no hay auspexClient (tests aislados)
      try {
        await db.query(
          'INSERT INTO coupon_redemptions (code, auspex_reseller_id, redeemed_at_ms) VALUES (?, ?, ?)',
          [code, resellerId, Date.now()]
        );
      } catch {
        return res.status(409).json({ error: 'Ya canjeaste este cupón anteriormente.' });
      }
      const inc = await db.query(
        'UPDATE coupons SET used_count = used_count + 1 WHERE code = ? AND is_active = 1 AND used_count < max_uses',
        [code]
      );
      if (!inc.changes) {
        await db.query('DELETE FROM coupon_redemptions WHERE code = ? AND auspex_reseller_id = ?', [code, resellerId]);
        return res.status(400).json({ error: 'El cupón alcanzó el máximo de usos.' });
      }
      res.json({ ok: true, code, type: cpn.type, value: cpn.value });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al canjear cupón.', err);
    }
  });

  // --- Config Centro de Recargas + Cotización congelada 30m ---
  app.get('/api/admin/v3/recharge-config', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const keys = ['recharge_cbu_alias', 'recharge_usdt_bep20', 'recharge_usdt_trc20', 'recharge_qr_url', 'recharge_instructions', 'android_base_version'];
      const rows = await db.query(`SELECT key, value FROM admin_config WHERE key IN (${keys.map(() => '?').join(',')})`, keys);
      const config = {};
      for (const r of rows.rows || []) config[r.key] = r.value;
      res.json({ ok: true, config });
    } catch {
      res.status(500).json({ error: 'Error al leer configuración de recargas.', code: 'ERR-RCG-01' });
    }
  });

  app.put('/api/admin/v3/recharge-config', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const allowed = ['recharge_cbu_alias', 'recharge_usdt_bep20', 'recharge_usdt_trc20', 'recharge_qr_url', 'recharge_instructions', 'android_base_version'];
      for (const k of allowed) {
        if (req.body && req.body[k] !== undefined) {
          await db.query(
            'INSERT INTO admin_config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
            [k, String(req.body[k]).slice(0, 1000)]
          );
        }
      }
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'Error al guardar configuración de recargas.', code: 'ERR-RCG-02' });
    }
  });

  app.get('/api/reseller/v3/recharge-info', requireSession(['reseller', 'master', 'admin']), async (req, res) => {
    try {
      const keys = ['recharge_cbu_alias', 'recharge_usdt_bep20', 'recharge_usdt_trc20', 'recharge_qr_url', 'recharge_instructions'];
      const rows = await db.query(`SELECT key, value FROM admin_config WHERE key IN (${keys.map(() => '?').join(',')})`, keys);
      const config = {};
      for (const r of rows.rows || []) config[r.key] = r.value;
      const fx = await fxService.getEffectiveRate();
      res.json({ ok: true, config, fx });
    } catch {
      res.status(500).json({ error: 'Error al obtener datos de recarga.', code: 'ERR-RCG-03' });
    }
  });

  app.post('/api/reseller/v3/topups/quote', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const currency = String(req.body?.currency || 'ARS').toUpperCase();
      const amount = Number(req.body?.amount);
      if (!['ARS', 'USDT'].includes(currency)) {
        return res.status(400).json({ error: 'Moneda inválida.' });
      }
      if (!Number.isFinite(amount) || amount <= 0 || amount > 1e9) {
        return res.status(400).json({ error: 'Monto inválido.' });
      }
      const fx = await fxService.getEffectiveRate();
      const rate = fx.rate_ars_per_usdt;
      const amountUsdt = currency === 'ARS' ? Number((amount / rate).toFixed(4)) : Number(amount.toFixed(4));
      const amountArs = currency === 'ARS' ? Number(amount.toFixed(2)) : Number((amount * rate).toFixed(2));
      const lockedUntilMs = Date.now() + 30 * 60 * 1000;
      const requestId = `q_${crypto.randomBytes(8).toString('hex')}`;
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const amountUsdCents = Math.round(amountUsdt * 100);
      const amountMilles = Math.round(amountUsdt * 1000);

      await db.query(
        `INSERT INTO topup_requests
         (request_id, auspex_reseller_id, amount_usd_cents, amount_milles, provider, external_receipt_ref, status, rate_ars_per_usdt, amount_ars, rate_locked_until_ms, created_at_ms)
         VALUES (?, ?, ?, ?, 'MANUAL', ?, 'QUOTED', ?, ?, ?, ?)`,
        [requestId, resellerId, amountUsdCents, amountMilles, `QUOTE-${requestId}`, rate, amountArs, lockedUntilMs, Date.now()]
      );

      res.status(201).json({
        ok: true,
        request_id: requestId,
        currency,
        amount_ars: amountArs,
        amount_jcr: amountUsdt,
        rate_ars_per_usdt: rate,
        rate_locked_until_ms: lockedUntilMs
      });
    } catch {
      res.status(500).json({ error: 'Error al cotizar recarga.', code: 'ERR-RCG-04' });
    }
  });

  app.post('/api/reseller/v3/topups/confirm', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const requestId = String(req.body?.request_id || '').trim();
      const receiptRef = String(req.body?.external_receipt_ref || '').trim();
      if (!requestId || !receiptRef) {
        return res.status(400).json({ error: 'request_id y external_receipt_ref son obligatorios.' });
      }
      const qRes = await db.query(
        "SELECT * FROM topup_requests WHERE request_id = ? AND auspex_reseller_id = ? AND status = 'QUOTED'",
        [requestId, resellerId]
      );
      const q = qRes.rows[0];
      if (!q) return res.status(404).json({ error: 'Cotización no encontrada.' });

      let rate = Number(q.rate_ars_per_usdt);
      let amountMilles = Number(q.amount_milles);
      let amountUsdCents = Number(q.amount_usd_cents);
      let recalculated = false;

      if (!q.rate_locked_until_ms || Date.now() > Number(q.rate_locked_until_ms)) {
        const fx = await fxService.getEffectiveRate();
        rate = fx.rate_ars_per_usdt;
        const usdt = Number(q.amount_ars) / rate;
        amountUsdCents = Math.round(usdt * 100);
        amountMilles = Math.round(usdt * 1000);
        recalculated = true;
      }

      await db.query(
        `UPDATE topup_requests
         SET external_receipt_ref = ?, status = 'PENDING_REVIEW', rate_ars_per_usdt = ?, amount_milles = ?, amount_usd_cents = ?
         WHERE request_id = ?`,
        [receiptRef.slice(0, 120), rate, amountMilles, amountUsdCents, requestId]
      );
      res.json({ ok: true, request_id: requestId, status: 'PENDING_REVIEW', rate_ars_per_usdt: rate, amount_milles: amountMilles, recalculated });
    } catch (err) {
      if (String(err.message || '').includes('UNIQUE')) {
        return res.status(409).json({ error: 'Ese comprobante ya fue registrado.' });
      }
      res.status(500).json({ error: 'Error al confirmar recarga.', code: 'ERR-RCG-05' });
    }
  });

  // --- Avisos globales de emergencia ---
  app.get('/api/admin/v3/emergency-notice', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const row = await db.query("SELECT value FROM admin_config WHERE key = 'global_emergency_notice_json'");
      const notice = row.rows[0] ? JSON.parse(row.rows[0].value) : { enabled: false, scope: 'ALL_APKS', message: '' };
      res.json({ ok: true, notice });
    } catch {
      res.status(500).json({ error: 'Error al leer aviso de emergencia.', code: 'ERR-EMG-01' });
    }
  });

  app.put('/api/admin/v3/emergency-notice', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const b = req.body || {};
      const scope = b.scope === 'JOIF_ONLY' ? 'JOIF_ONLY' : 'ALL_APKS';
      const notice = {
        enabled: Boolean(b.enabled),
        scope,
        message: String(b.message || '').slice(0, 500),
        updated_at_ms: Date.now()
      };
      await db.query(
        "INSERT INTO admin_config (key, value) VALUES ('global_emergency_notice_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [JSON.stringify(notice)]
      );
      await logAudit('emergency_notice.update', { actor: 'admin', enabled: notice.enabled, scope });
      res.json({ ok: true, notice });
    } catch {
      res.status(500).json({ error: 'Error al guardar aviso de emergencia.', code: 'ERR-EMG-02' });
    }
  });

  // --- Impersonación segura "Ver como Revendedor" ---
  app.post('/api/admin/v3/impersonate/:resellerId', adminApiLimiter, requireAdmin, async (req, res) => {
    try {
      const resellerId = String(req.params.resellerId || '').trim();
      const acc = await db.query('SELECT id, username, display_name, role, auspex_reseller_id, is_active FROM reseller_accounts WHERE auspex_reseller_id = ? OR username = ?', [resellerId, resellerId]);
      if (!acc.rows.length) {
        return res.status(404).json({ error: 'Revendedor no encontrado.' });
      }
      const target = acc.rows[0];
      await logAudit('admin.impersonate_view', { actor: 'admin', target_reseller: target.auspex_reseller_id, read_only: true });
      res.json({ ok: true, read_only: true, reseller: target });
    } catch {
      res.status(500).json({ error: 'Error al iniciar vista de soporte.', code: 'ERR-IMP-01' });
    }
  });

  // --- Marca Blanca, Theme Studio, Rollbacks, Compilador APK & OTA ---
  async function getEffectiveTierForReseller(resellerId) {
    const ovrRes = await db.query('SELECT * FROM reseller_overrides WHERE auspex_reseller_id = ?', [resellerId]);
    const ovr = ovrRes.rows[0] || null;
    const tierCode = (ovr && ovr.tier_code) || 'BASE';
    const tierRes = await db.query('SELECT * FROM reseller_tiers WHERE tier_code = ?', [tierCode]);
    const tier = tierRes.rows[0] || { tier_code: 'BASE', display_name: 'Nivel 0 Base', build_quota: 0, extra_build_jcr: 2, daily_trials: 5, powered_by_joif: 1 };
    return {
      tier_code: tier.tier_code,
      display_name: tier.display_name,
      included_seats: ovr?.custom_seats ?? tier.included_seats,
      price_ars: ovr?.custom_price_ars ?? tier.price_ars,
      build_quota: ovr?.custom_build_quota ?? tier.build_quota,
      extra_build_jcr: tier.extra_build_jcr,
      daily_trials: ovr?.custom_daily_trials ?? tier.daily_trials,
      powered_by_joif: ovr?.powered_by_joif !== null && ovr?.powered_by_joif !== undefined ? ovr.powered_by_joif : tier.powered_by_joif,
      can_create_userpass: ovr ? Boolean(ovr.can_create_userpass) : false
    };
  }

  app.get('/api/reseller/v3/brand', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const brandRes = await db.query('SELECT * FROM reseller_brand_configs WHERE auspex_reseller_id = ?', [resellerId]);
      const brand = brandRes.rows[0] || {
        auspex_reseller_id: resellerId,
        slug: null,
        app_name: '',
        package_name: '',
        package_locked: 0,
        service_mode: 'VIP_ONLY',
        countries_json: '[]',
        methods_json: '[]',
        dns_profile: 'default',
        banner_html_sanitized: '',
        ui_theme_json: '{}',
        theme_history_json: '[]',
        whatsapp_template: '',
        builds_used_month: 0
      };
      const effectiveTier = await getEffectiveTierForReseller(resellerId);
      const baseVerRow = await db.query("SELECT value FROM admin_config WHERE key = 'android_base_version'");
      res.json({
        ok: true,
        brand: {
          ...brand,
          keystore_enc: undefined,
          has_keystore: Boolean(brand.keystore_enc)
        },
        effective_tier: effectiveTier,
        android_base_version: baseVerRow.rows[0]?.value || '1.0.0'
      });
    } catch {
      res.status(500).json({ error: 'Error al cargar marca blanca.', code: 'ERR-BRD-01' });
    }
  });

  app.get('/api/reseller/v3/catalog-options', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const brandRes = await db.query(
        'SELECT service_mode FROM reseller_brand_configs WHERE auspex_reseller_id = ?',
        [resellerId]
      );
      const mode = normalizeServiceModeForWorker(brandRes.rows[0]?.service_mode);

      let state = null;
      const canUseCatalogClient = Boolean(
        catalogClient &&
        typeof catalogClient.getState === 'function' &&
        (typeof catalogClient.isConfigured !== 'function' || catalogClient.isConfigured())
      );

      if (canUseCatalogClient) {
        let stateResult;
        try {
          stateResult = await catalogClient.getState();
        } catch (err) {
          console.error('[V3_CATALOG_OPTIONS] Error al consultar catalogClient.getState():', err && err.message ? err.message : err);
          return res.status(502).json({
            error: 'No se pudo obtener el catálogo desde el servidor de configuración.',
            code: 'CATALOG_UPSTREAM_ERROR'
          });
        }
        if (stateResult && typeof stateResult === 'object' && ('ok' in stateResult || 'status' in stateResult) && 'data' in stateResult) {
          if (stateResult.ok === false) {
            console.error('[V3_CATALOG_OPTIONS] catalogClient.getState() devolvió ok=false:', stateResult.status);
            return res.status(502).json({
              error: 'El servidor de configuración rechazó la consulta del catálogo.',
              code: 'CATALOG_UPSTREAM_REJECTED'
            });
          }
          state = stateResult.data;
        } else {
          state = stateResult;
        }
      } else {
        const baseUrlWorker = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || '').trim().replace(/\/+$/, '');
        const workerToken = String(process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN || '').trim();
        if (!baseUrlWorker || !workerToken) {
          console.error('[V3_CATALOG_OPTIONS] Worker de catálogo no configurado (faltan URL o token).');
          return res.status(503).json({
            error: 'El catálogo de servidores no está configurado.',
            code: 'CATALOG_NOT_CONFIGURED'
          });
        }
        let wRes;
        try {
          wRes = await fetch(`${baseUrlWorker}/api/v1/admin/state`, {
            headers: { Authorization: `Bearer ${workerToken}` },
            signal: AbortSignal.timeout(6000)
          });
        } catch (err) {
          console.error('[V3_CATALOG_OPTIONS] Error de red al consultar Worker:', err && err.message ? err.message : err);
          return res.status(502).json({
            error: 'No se pudo conectar con el servidor de configuración.',
            code: 'CATALOG_UPSTREAM_UNREACHABLE'
          });
        }
        if (!wRes.ok) {
          console.error(`[V3_CATALOG_OPTIONS] Worker devolvió HTTP ${wRes.status}`);
          return res.status(502).json({
            error: 'El servidor de configuración respondió con un error.',
            code: 'CATALOG_UPSTREAM_ERROR'
          });
        }
        try {
          state = await wRes.json();
        } catch (err) {
          console.error('[V3_CATALOG_OPTIONS] Respuesta JSON inválida del Worker:', err && err.message ? err.message : err);
          return res.status(502).json({
            error: 'Respuesta inválida del servidor de configuración.',
            code: 'CATALOG_INVALID_RESPONSE'
          });
        }
      }

      const published = state?.published || state?.data?.published || state?.catalog || null;

      const servers = [];
      const nodeRegions = Array.isArray(published?.node_regions) ? published.node_regions : [];
      for (const reg of nodeRegions) {
        if (!reg || typeof reg !== 'object') continue;
        const regServers = Array.isArray(reg.servers) ? reg.servers : [];
        const regionLabel = String(reg.name || reg.id || 'General');
        for (const srv of regServers) {
          if (!srv || typeof srv !== 'object' || srv.enabled === false) continue;
          const id = String(srv.id ?? '').trim();
          if (!id) continue;
          const tier = String(srv.access_tier || srv.tier || 'VIP').trim().toUpperCase();
          if (mode === 'vip_only' && tier !== 'VIP') continue;
          servers.push({
            id,
            name: String(srv.name || id),
            region: regionLabel,
            country_code: String(srv.country_code || ''),
            flag: String(srv.flag || ''),
            tier
          });
        }
      }

      const methods = [];
      const methodRegions = Array.isArray(published?.method_regions) ? published.method_regions : [];
      for (const reg of methodRegions) {
        if (!reg || typeof reg !== 'object') continue;
        const list = Array.isArray(reg.servers)
          ? reg.servers
          : (Array.isArray(reg.methods) ? reg.methods : []);
        const regionLabel = String(reg.name || reg.id || 'General');
        for (const m of list) {
          if (!m || typeof m !== 'object' || m.enabled === false) continue;
          const id = String(m.id ?? '').trim();
          if (!id) continue;
          methods.push({
            id,
            name: String(m.name || id),
            region: regionLabel,
            protocol: String(m.protocol || m.type || ''),
            requires_route: String(m.requires_route || 'any')
          });
        }
      }

      return res.json({ ok: true, mode, servers, methods });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al cargar opciones del catálogo.', err);
    }
  });

  app.put('/api/reseller/v3/brand', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const b = req.body || {};
      const existingRes = await db.query('SELECT * FROM reseller_brand_configs WHERE auspex_reseller_id = ?', [resellerId]);
      const existing = existingRes.rows[0];

      const packageName = b.package_name !== undefined ? String(b.package_name).trim() : (existing?.package_name || '');
      if (packageName && !PACKAGE_NAME_RE.test(packageName)) {
        return res.status(400).json({ error: 'Package Name inválido (ej. com.tuempresa.vpn).' });
      }
      if (existing?.package_locked && b.package_name && b.package_name !== existing.package_name) {
        return res.status(409).json({ error: 'Package Name bloqueado tras la primera compilación.' });
      }

      const slug = b.slug !== undefined ? String(b.slug).trim().toLowerCase() : (existing?.slug || null);
      if (slug && (!SLUG_RE.test(slug) || RESERVED_SLUGS.has(slug))) {
        return res.status(400).json({ error: 'Slug inválido (3-50 caracteres minúsculas, números y guiones).' });
      }

      const requestedRawMode = b.service_mode !== undefined ? b.service_mode : b.mode;
      const requestedDbMode = requestedRawMode !== undefined ? normalizeServiceModeForDb(requestedRawMode) : null;
      const existingDbMode = normalizeServiceModeForDb(existing?.service_mode);
      const isAdmin = req.auth && req.auth.role === 'admin';
      if (!isAdmin && requestedDbMode === 'VIP_AND_FREE' && existingDbMode !== 'VIP_AND_FREE') {
        return res.status(403).json({
          error: 'No tienes permiso para habilitar el modo híbrido (VIP + Gratis). Contactá al administrador.',
          code: 'HYBRID_NOT_ALLOWED'
        });
      }
      const serviceMode = requestedDbMode !== null
        ? ((isAdmin || existingDbMode === 'VIP_AND_FREE') ? requestedDbMode : 'VIP_ONLY')
        : existingDbMode;
      const workerMode = normalizeServiceModeForWorker(serviceMode);
      const sanitizedBanner = b.banner_html !== undefined ? sanitizeBannerHtml(b.banner_html) : (existing?.banner_html_sanitized || '');
      const effectiveTier = await getEffectiveTierForReseller(resellerId);
      const mustShowPowered = effectiveTier.tier_code === 'BASE' || effectiveTier.tier_code === 'TYRO' || Boolean(effectiveTier.powered_by_joif);

      let uiThemeJson = existing?.ui_theme_json || '{}';
      let themeHistory = [];
      try {
        themeHistory = JSON.parse(existing?.theme_history_json || '[]');
      } catch {
        themeHistory = [];
      }
      let parsedThemeObj = {};
      try {
        parsedThemeObj = JSON.parse(uiThemeJson || '{}');
      } catch {
        parsedThemeObj = {};
      }
      if (b.ui_theme !== undefined) {
        const check = validateUiTheme(b.ui_theme);
        if (!check.valid) {
          return res.status(400).json({ error: check.error });
        }
        parsedThemeObj = { ...check.theme };
        if (mustShowPowered) {
          parsedThemeObj.show_powered_by_joif = true;
        }
        if (existing?.ui_theme_json && existing.ui_theme_json !== '{}') {
          themeHistory.unshift(existing.ui_theme_json);
          themeHistory = themeHistory.slice(0, 3);
        }
        uiThemeJson = JSON.stringify(parsedThemeObj);
      } else if (mustShowPowered) {
        parsedThemeObj.show_powered_by_joif = true;
        uiThemeJson = JSON.stringify(parsedThemeObj);
      }

      let logoPngBase64 = existing?.logo_png_base64 || null;
      const incomingLogo = b.logo_base64 !== undefined ? b.logo_base64 : b.logo_png_base64;
      if (incomingLogo !== undefined && incomingLogo !== null && incomingLogo !== '') {
        const logoResult = await sanitizeLogoToPng512(incomingLogo);
        if (!logoResult.ok) {
          return res.status(400).json({ error: logoResult.error });
        }
        logoPngBase64 = logoResult.base64;
      }

      const finalAppName = String(b.app_name ?? existing?.app_name ?? '').slice(0, 60);
      await db.query(
        `INSERT INTO reseller_brand_configs
         (auspex_reseller_id, slug, app_name, package_name, package_locked, service_mode, countries_json, methods_json, dns_profile, banner_html_sanitized, ui_theme_json, theme_history_json, whatsapp_template, logo_png_base64, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(auspex_reseller_id) DO UPDATE SET
           slug = excluded.slug,
           app_name = excluded.app_name,
           package_name = excluded.package_name,
           service_mode = excluded.service_mode,
           countries_json = excluded.countries_json,
           methods_json = excluded.methods_json,
           dns_profile = excluded.dns_profile,
           banner_html_sanitized = excluded.banner_html_sanitized,
           ui_theme_json = excluded.ui_theme_json,
           theme_history_json = excluded.theme_history_json,
           whatsapp_template = excluded.whatsapp_template,
           logo_png_base64 = excluded.logo_png_base64,
           updated_at_ms = excluded.updated_at_ms`,
        [
          resellerId,
          slug,
          finalAppName,
          packageName,
          existing?.package_locked || 0,
          serviceMode,
          JSON.stringify(Array.isArray(b.countries) ? b.countries : JSON.parse(existing?.countries_json || '[]')),
          JSON.stringify(Array.isArray(b.methods) ? b.methods : JSON.parse(existing?.methods_json || '[]')),
          String(b.dns_profile ?? existing?.dns_profile ?? 'default').slice(0, 40),
          sanitizedBanner,
          uiThemeJson,
          JSON.stringify(themeHistory),
          String(b.whatsapp_template ?? existing?.whatsapp_template ?? '').slice(0, 1000),
          logoPngBase64,
          Date.now()
        ]
      );

      const baseUrlWorker = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || '').trim().replace(/\/+$/, '');
      const enabledServerIds = Array.isArray(b.countries) ? b.countries : JSON.parse(existing?.countries_json || '[]');
      const enabledMethodIds = Array.isArray(b.methods) ? b.methods : JSON.parse(existing?.methods_json || '[]');
      if (baseUrlWorker) {
        const workerToken = String(process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN || '').trim();
        if (!workerToken) {
          return sendV3Error(res, 503, 'Token de administración del Worker no configurado.');
        }
        const workerUiTheme = {
          app_name: parsedThemeObj.app_name ?? finalAppName,
          primary_color: parsedThemeObj.primary_color ?? '#00D4FF',
          secondary_color: parsedThemeObj.secondary_color ?? '#0A1628',
          background_color: parsedThemeObj.background_color ?? '#050B18',
          surface_color: parsedThemeObj.surface_color ?? '#0F1A2E',
          text_color: parsedThemeObj.text_color ?? '#F8FAFC',
          accent_color: parsedThemeObj.accent_color ?? '#10B981',
          logo_url: parsedThemeObj.logo_url ?? '',
          support_url: parsedThemeObj.support_url ?? '',
          telegram_url: parsedThemeObj.telegram_url ?? '',
          website_url: parsedThemeObj.website_url ?? '',
          show_powered_by_joif: mustShowPowered ? true : Boolean(parsedThemeObj.show_powered_by_joif ?? false),
          version: Number.isInteger(parsedThemeObj.version) && parsedThemeObj.version > 0 ? parsedThemeObj.version : 1
        };
        const workerPayload = {
          mode: workerMode,
          enabled_server_ids: enabledServerIds,
          enabled_method_ids: enabledMethodIds,
          dns_preset_id: String(b.dns_profile ?? existing?.dns_profile ?? 'default'),
          tunnel_banner: sanitizedBanner,
          ui_theme: workerUiTheme
        };
        if (b.in_app_notice !== undefined) {
          workerPayload.in_app_notice = normalizeInAppNotice(b.in_app_notice);
        }
        try {
          const wRes = await fetch(`${baseUrlWorker}/api/v1/admin/tenants/${encodeURIComponent(resellerId)}/config`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${workerToken}` },
            body: JSON.stringify(workerPayload),
            signal: AbortSignal.timeout(5000)
          });
          if (!wRes.ok) {
            return sendV3Error(res, 502, 'Error al publicar configuración en Cloudflare Worker.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Cloudflare Worker.', err);
        }
      }

      res.json({ ok: true, banner_html_sanitized: sanitizedBanner, rollback_available: themeHistory.length });
    } catch (err) {
      if (String(err.message || '').includes('UNIQUE')) {
        return res.status(409).json({ error: 'El slug elegido ya está en uso.' });
      }
      res.status(500).json({ error: 'Error al guardar marca blanca.', code: 'ERR-BRD-02' });
    }
  });

  app.post('/api/reseller/v3/brand/rollback', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const existingRes = await db.query('SELECT * FROM reseller_brand_configs WHERE auspex_reseller_id = ?', [resellerId]);
      const existing = existingRes.rows[0];
      if (!existing) return res.status(404).json({ error: 'Sin configuración previa.' });
      let history = [];
      try {
        history = JSON.parse(existing.theme_history_json || '[]');
      } catch {
        history = [];
      }
      if (!Array.isArray(history) || !history.length) return res.status(400).json({ error: 'No hay versiones anteriores para deshacer.' });
      const previousThemeRaw = history.shift();
      let restoredTheme = {};
      try {
        restoredTheme = JSON.parse(previousThemeRaw || '{}') || {};
      } catch {
        restoredTheme = {};
      }
      const effectiveTier = await getEffectiveTierForReseller(resellerId);
      const mustShowPowered = effectiveTier.tier_code === 'BASE' || effectiveTier.tier_code === 'TYRO' || Boolean(effectiveTier.powered_by_joif);
      if (mustShowPowered) {
        restoredTheme.show_powered_by_joif = true;
      }
      const restoredThemeJson = JSON.stringify(restoredTheme);
      await db.query(
        'UPDATE reseller_brand_configs SET ui_theme_json = ?, theme_history_json = ?, updated_at_ms = ? WHERE auspex_reseller_id = ?',
        [restoredThemeJson, JSON.stringify(history), Date.now(), resellerId]
      );

      const baseUrlWorker = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || '').trim().replace(/\/+$/, '');
      const workerToken = String(process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN || '').trim();
      if (baseUrlWorker && workerToken) {
        let enabledServerIds = [];
        let enabledMethodIds = [];
        try { enabledServerIds = JSON.parse(existing.countries_json || '[]'); } catch { enabledServerIds = []; }
        try { enabledMethodIds = JSON.parse(existing.methods_json || '[]'); } catch { enabledMethodIds = []; }
        const workerUiTheme = {
          app_name: restoredTheme.app_name ?? existing.app_name ?? '',
          primary_color: restoredTheme.primary_color ?? '#00D4FF',
          secondary_color: restoredTheme.secondary_color ?? '#0A1628',
          background_color: restoredTheme.background_color ?? '#050B18',
          surface_color: restoredTheme.surface_color ?? '#0F1A2E',
          text_color: restoredTheme.text_color ?? '#F8FAFC',
          accent_color: restoredTheme.accent_color ?? '#10B981',
          logo_url: restoredTheme.logo_url ?? '',
          support_url: restoredTheme.support_url ?? '',
          telegram_url: restoredTheme.telegram_url ?? '',
          website_url: restoredTheme.website_url ?? '',
          show_powered_by_joif: mustShowPowered ? true : Boolean(restoredTheme.show_powered_by_joif ?? false),
          version: Number.isInteger(restoredTheme.version) && restoredTheme.version > 0 ? restoredTheme.version : 1
        };
        try {
          const wRes = await fetch(`${baseUrlWorker}/api/v1/admin/tenants/${encodeURIComponent(resellerId)}/config`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${workerToken}` },
            body: JSON.stringify({
              mode: normalizeServiceModeForWorker(existing.service_mode),
              enabled_server_ids: enabledServerIds,
              enabled_method_ids: enabledMethodIds,
              dns_preset_id: String(existing.dns_profile ?? 'default'),
              tunnel_banner: existing.banner_html_sanitized || '',
              ui_theme: workerUiTheme
            }),
            signal: AbortSignal.timeout(5000)
          });
          if (!wRes.ok) {
            return sendV3Error(res, 502, 'Error al propagar rollback en Cloudflare Worker.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error de comunicación con Cloudflare Worker.', err);
        }
      }

      res.json({ ok: true, ui_theme: restoredTheme, rollback_available: history.length });
    } catch {
      res.status(500).json({ error: 'Error al deshacer diseño.', code: 'ERR-BRD-03' });
    }
  });

  app.post('/api/reseller/v3/apk/build', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const brandRes = await db.query('SELECT * FROM reseller_brand_configs WHERE auspex_reseller_id = ?', [resellerId]);
      const brand = brandRes.rows[0];
      if (!brand || !brand.package_name) {
        return res.status(400).json({ error: 'Configurá primero el Package Name de tu app.' });
      }

      const incomingLogo = req.body?.logo_base64 !== undefined ? req.body.logo_base64 : req.body?.logo_png_base64;
      let logoPngBase64 = brand.logo_png_base64 || null;
      let hasNewLogo = false;
      if (incomingLogo !== undefined && incomingLogo !== null && incomingLogo !== '') {
        const logoResult = await sanitizeLogoToPng512(incomingLogo);
        if (!logoResult.ok) {
          return res.status(400).json({ error: logoResult.error });
        }
        logoPngBase64 = logoResult.base64;
        hasNewLogo = true;
      }

      const ghToken = String(process.env.GITHUB_TOKEN || '').trim();
      const ghRepo = String(process.env.GITHUB_WL_REPO || '').trim();
      const ghWorkflow = String(process.env.GITHUB_WL_WORKFLOW || 'build-whitelabel-apk.yml').trim();
      const ghRef = String(process.env.GITHUB_WL_REF || 'main').trim();
      const hasDispatcher = typeof githubDispatch === 'function' || Boolean(ghToken && ghRepo);
      if (!hasDispatcher) {
        return res.status(503).json({
          error: 'Compilador GitHub Actions no configurado.',
          code: 'BUILDER_NOT_CONFIGURED'
        });
      }

      const tier = await getEffectiveTierForReseller(resellerId);
      const monthKey = new Date().toISOString().slice(0, 7);
      const used = brand.builds_month_key === monthKey ? Number(brand.builds_used_month || 0) : 0;
      const isExtra = used >= Number(tier.build_quota || 0);
      const costJcr = isExtra ? Number(tier.extra_build_jcr || 2) : 0;

      let keystoreEnc = brand.keystore_enc;
      if (!keystoreEnc) {
        try {
          const keystoreObj = generatePkcs12Keystore({
            packageName: brand.package_name,
            appName: brand.app_name || brand.package_name
          });
          keystoreEnc = encryptKeystoreAes256Gcm(JSON.stringify(keystoreObj), process.env.KEYSTORE_MASTER_SECRET);
        } catch (err) {
          if (err && err.code === 'KEYSTORE_MASTER_SECRET_MISSING') {
            return res.status(503).json({ error: 'Compilador de APK no configurado en el servidor.', code: 'KEYSTORE_NOT_CONFIGURED' });
          }
          return sendV3Error(res, 500, 'Error al generar keystore de firma APK.', err);
        }
      }

      const jobId = `bld_${crypto.randomBytes(8).toString('hex')}`;
      const versionName = String(req.body?.version_name || '1.0.0').slice(0, 20);
      const now = Date.now();

      if (auspexClient && typeof auspexClient.request === 'function') {
        const idempotencyKey = String(req.headers['x-idempotency-key'] || `apk-${resellerId}-${jobId}`);
        try {
          const consumeRes = await auspexClient.request(
            'POST',
            `/api/v1/admin/resellers/${encodeURIComponent(resellerId)}/apk-builds/consume`,
            {
              headers: { 'X-Idempotency-Key': idempotencyKey },
              body: { job_id: jobId, is_extra: isExtra }
            }
          );
          if (!consumeRes || consumeRes.ok === false) {
            const status = consumeRes && consumeRes.status ? consumeRes.status : 402;
            return sendV3Error(res, status, status === 402 ? 'Saldo JCr insuficiente para build extra.' : 'No se pudo consumir cuota de build en Auspex.');
          }
        } catch (err) {
          return sendV3Error(res, 502, 'Error al consumir cuota de build en Auspex.', err);
        }
      }

      const rawVersionCode = req.body?.version_code;
      const parsedVersionCode = (typeof rawVersionCode === 'number' || (typeof rawVersionCode === 'string' && /^\d+$/.test(rawVersionCode.trim())))
        ? Number(rawVersionCode)
        : NaN;
      let versionCode;
      if (Number.isSafeInteger(parsedVersionCode) && parsedVersionCode > 0) {
        versionCode = String(parsedVersionCode);
      } else {
        const cntRes = await db.query('SELECT COUNT(*) AS cnt FROM apk_build_jobs WHERE auspex_reseller_id = ?', [resellerId]);
        const cntRow = cntRes.rows && cntRes.rows[0];
        versionCode = String((Number(cntRow?.cnt) || 0) + 1);
      }

      const workerUrl = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || 'https://api.joif.net').trim().replace(/\/+$/, '');
      const portalPublicUrl = String(process.env.PORTAL_PUBLIC_URL || 'https://panel.joif.net').trim().replace(/\/+$/, '');
      const portalCallbackUrl = `${portalPublicUrl}/api/internal/v3/apk-builds/${jobId}/status`;

      let logoUrl = '';
      try {
        const parsedTheme = JSON.parse(brand.ui_theme_json || '{}');
        const candidateLogoUrl = String(parsedTheme?.logo_url ?? parsedTheme?.logoUrl ?? '').trim();
        if (candidateLogoUrl && /^https:\/\/[^\s"'<>`]{1,280}$/i.test(candidateLogoUrl)) {
          logoUrl = candidateLogoUrl;
        }
      } catch {
        logoUrl = '';
      }

      if (hasNewLogo && logoPngBase64) {
        await db.query(
          'UPDATE reseller_brand_configs SET logo_png_base64 = ?, updated_at_ms = ? WHERE auspex_reseller_id = ?',
          [logoPngBase64, now, resellerId]
        );
      }

      if (logoPngBase64 && !logoUrl) {
        logoUrl = `${portalPublicUrl}/api/public/v3/brand/${encodeURIComponent(resellerId)}/logo.png`;
      }

      const dispatchPayload = {
        ref: ghRef,
        inputs: {
          job_id: String(jobId),
          reseller_id: String(resellerId),
          package_name: String(brand.package_name),
          app_name: String(brand.app_name || 'JOIF VPN'),
          version_name: String(versionName),
          version_code: String(versionCode),
          worker_url: String(workerUrl),
          portal_callback_url: String(portalCallbackUrl),
          logo_url: String(logoUrl || ''),
          logo_base64: (!logoUrl && logoPngBase64 && logoPngBase64.length <= 45000) ? String(logoPngBase64) : ''
        }
      };

      try {
        if (typeof githubDispatch === 'function') {
          const dRes = await githubDispatch({
            repo: ghRepo || 'injected',
            workflow: ghWorkflow,
            payload: dispatchPayload,
            job_id: jobId,
            reseller_id: resellerId,
            logo_png_base64: logoPngBase64
          });
          if (dRes && dRes.ok === false) {
            return sendV3Error(res, 502, 'Error al disparar compilación en GitHub Actions.');
          }
        } else {
          const ghUrl = `https://api.github.com/repos/${ghRepo}/actions/workflows/${encodeURIComponent(ghWorkflow)}/dispatches`;
          const ghRes = await fetch(ghUrl, {
            method: 'POST',
            headers: {
              Accept: 'application/vnd.github+json',
              Authorization: `Bearer ${ghToken}`,
              'X-GitHub-Api-Version': '2022-11-28',
              'Content-Type': 'application/json',
              'User-Agent': 'joif-central-portal'
            },
            body: JSON.stringify(dispatchPayload),
            signal: AbortSignal.timeout(10000)
          });
          if (!ghRes.ok) {
            return sendV3Error(res, 502, 'Error al disparar compilación en GitHub Actions.');
          }
        }
      } catch (err) {
        return sendV3Error(res, 502, 'Error de comunicación con GitHub Actions.', err);
      }

      await db.query(
        'UPDATE reseller_brand_configs SET package_locked = 1, keystore_enc = ?, logo_png_base64 = ?, builds_used_month = ?, builds_month_key = ?, updated_at_ms = ? WHERE auspex_reseller_id = ?',
        [keystoreEnc, logoPngBase64, used + 1, monthKey, now, resellerId]
      );
      await db.query(
        `INSERT INTO apk_build_jobs (job_id, auspex_reseller_id, status, version_name, is_extra_paid, cost_jcr, created_at_ms, updated_at_ms)
         VALUES (?, ?, 'QUEUED', ?, ?, ?, ?, ?)`,
        [jobId, resellerId, versionName, isExtra ? 1 : 0, costJcr, now, now]
      );

      res.status(202).json({
        ok: true,
        job_id: jobId,
        status: 'QUEUED',
        package_locked: true,
        is_extra_paid: isExtra,
        cost_jcr: costJcr
      });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al iniciar compilación APK.', err);
    }
  });

  app.get('/api/reseller/v3/apk/builds', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const result = await db.query(
        `SELECT job_id, status, version_name, apk_url, apk_sha256, is_extra_paid, cost_jcr, created_at_ms, updated_at_ms
         FROM apk_build_jobs
         WHERE auspex_reseller_id = ?
         ORDER BY created_at_ms DESC
         LIMIT 5`,
        [resellerId]
      );
      res.json({ ok: true, builds: result.rows || [] });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al listar compilaciones APK.', err);
    }
  });

  app.post('/api/internal/v3/apk-builds/:jobId/status', callbackLimiter, async (req, res) => {
    try {
      const expectedSecret = String(process.env.GITHUB_CALLBACK_SECRET || '').trim();
      if (!expectedSecret) {
        return sendV3Error(res, 503, 'Callback secret no configurado.');
      }
      const authHeader = String(req.headers.authorization || '').trim();
      const match = /^Bearer\s+(.+)$/i.exec(authHeader);
      const providedToken = match ? match[1].trim() : '';
      if (!safeCompareBearer(providedToken, expectedSecret)) {
        return res.status(401).json({ error: 'No autorizado.', code: 'UNAUTHORIZED' });
      }

      const jobId = String(req.params.jobId || '').trim();
      if (!/^bld_[a-f0-9]{16}$/.test(jobId)) {
        return res.status(400).json({ error: 'jobId inválido.' });
      }
      const status = String(req.body?.status || '').trim().toUpperCase();
      if (!VALID_BUILD_STATUSES.has(status)) {
        return res.status(400).json({ error: 'status inválido (BUILDING, SUCCESS o FAILED).' });
      }
      const rawUrl = req.body?.download_url ?? req.body?.apk_url ?? null;
      const downloadUrl = rawUrl && /^https:\/\/[^\s"'<>`]+$/i.test(String(rawUrl).trim()) ? String(rawUrl).trim() : null;
      const rawSha = req.body?.sha256 ?? req.body?.apk_sha256 ?? null;
      const sha256 = rawSha && /^[a-fA-F0-9]{64}$/.test(String(rawSha).trim()) ? String(rawSha).trim().toLowerCase() : null;

      const jobRes = await db.query('SELECT * FROM apk_build_jobs WHERE job_id = ?', [jobId]);
      const job = jobRes.rows && jobRes.rows[0];
      if (!job) {
        return res.status(404).json({ error: 'Build job no encontrado.' });
      }

      const baseUrlWorker = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || 'https://api.joif.net').trim().replace(/\/+$/, '');
      const effectiveDownloadUrl = downloadUrl || (status === 'SUCCESS' && baseUrlWorker ? `${baseUrlWorker}/api/v1/apk/download?tenant=${encodeURIComponent(job.auspex_reseller_id)}` : null);

      const now = Date.now();
      await db.query(
        'UPDATE apk_build_jobs SET status = ?, apk_url = COALESCE(?, apk_url), apk_sha256 = COALESCE(?, apk_sha256), updated_at_ms = ? WHERE job_id = ?',
        [status, effectiveDownloadUrl, sha256, now, jobId]
      );
      if (status === 'SUCCESS') {
        await db.query(
          `UPDATE reseller_brand_configs
           SET latest_apk_url = COALESCE(?, latest_apk_url),
               latest_apk_sha256 = COALESCE(?, latest_apk_sha256),
               latest_apk_version = ?,
               updated_at_ms = ?
           WHERE auspex_reseller_id = ?`,
          [effectiveDownloadUrl, sha256, job.version_name, now, job.auspex_reseller_id]
        );
      }

      res.json({ ok: true, job_id: jobId, status, download_url: effectiveDownloadUrl, sha256 });
    } catch (err) {
      return sendV3Error(res, 500, 'Error al actualizar estado de compilación.', err);
    }
  });

  app.get('/api/reseller/v3/extract.csv', requireSession(['reseller', 'master']), async (req, res) => {
    try {
      const resellerId = req.auth && req.auth.auspex_reseller_id;
      const rows = await db.query(
        'SELECT request_id, amount_usd_cents, amount_milles, amount_ars, rate_ars_per_usdt, provider, status, created_at_ms FROM topup_requests WHERE auspex_reseller_id = ? ORDER BY created_at_ms DESC LIMIT 500',
        [resellerId]
      );
      const header = ['request_id', 'usd_cents', 'jcr_milles', 'amount_ars', 'rate_ars_per_usdt', 'provider', 'status', 'created_at_ms'].join(',');
      const lines = (rows.rows || []).map((r) => [
        csvSafeCell(r.request_id),
        csvSafeCell(r.amount_usd_cents),
        csvSafeCell(r.amount_milles),
        csvSafeCell(r.amount_ars ?? ''),
        csvSafeCell(r.rate_ars_per_usdt ?? ''),
        csvSafeCell(r.provider),
        csvSafeCell(r.status),
        csvSafeCell(r.created_at_ms)
      ].join(','));
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="extracto-joif.csv"');
      res.send([header, ...lines].join('\n'));
    } catch {
      res.status(500).json({ error: 'Error al exportar extracto.', code: 'ERR-CSV-01' });
    }
  });

  // --- Logo público PNG de marca blanca (para descarga por GitHub Actions / clientes) ---
  app.get('/api/public/v3/brand/:resellerId/logo.png', publicReadLimiter, async (req, res) => {
    try {
      const resellerId = String(req.params.resellerId || '').trim();
      if (!/^[a-zA-Z0-9_-]{3,48}$/.test(resellerId)) {
        return res.status(404).end();
      }
      const row = await db.query(
        'SELECT logo_png_base64 FROM reseller_brand_configs WHERE auspex_reseller_id = ?',
        [resellerId]
      );
      const rawLogo = row.rows && row.rows[0] ? row.rows[0].logo_png_base64 : null;
      if (!rawLogo || typeof rawLogo !== 'string' || !rawLogo.trim()) {
        return res.status(404).end();
      }
      const cleaned = rawLogo.trim().replace(/^data:image\/png;base64,/i, '');
      const buf = Buffer.from(cleaned, 'base64');
      if (!buf.length) {
        return res.status(404).end();
      }
      res.setHeader('Content-Type', 'image/png');
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      return res.status(200).send(buf);
    } catch (err) {
      return sendV3Error(res, 500, 'Error al obtener logo.', err);
    }
  });

  // --- Página Pública de Descarga (/app/:slug) ---
  app.get('/app/:slug', publicReadLimiter, async (req, res) => {
    try {
      const slug = String(req.params.slug || '').trim().toLowerCase();
      if (!SLUG_RE.test(slug)) {
        return res.status(404).send('App no encontrada.');
      }
      const row = await db.query('SELECT app_name, package_name, latest_apk_url, latest_apk_sha256, latest_apk_version, logo_png_base64 FROM reseller_brand_configs WHERE slug = ?', [slug]);
      const appCfg = row.rows[0];
      if (!appCfg) {
        return res.status(404).send('App no encontrada.');
      }
      const safeName = escapeHtml(appCfg.app_name || 'JOIF VPN');
      const safeVer = escapeHtml(appCfg.latest_apk_version || '1.0.0');
      const safeSha = escapeHtml(appCfg.latest_apk_sha256 || 'Pendiente de compilación');
      const safeUrl = appCfg.latest_apk_url && /^https:\/\//i.test(appCfg.latest_apk_url) ? escapeHtml(appCfg.latest_apk_url) : '#';
      const logoImg = appCfg.logo_png_base64 ? `<img src="data:image/png;base64,${escapeHtml(appCfg.logo_png_base64)}" alt="${safeName}" width="96" height="96" style="border-radius:20px;">` : '';

      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${safeName} - Descarga Android</title></head><body style="font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px;"><main style="max-width:420px;width:100%;background:#1e293b;border-radius:16px;padding:24px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4);">${logoImg}<h1 style="margin:16px 0 4px;">${safeName}</h1><p style="color:#94a3b8;margin:0 0 16px;">Versión ${safeVer}</p><a href="${safeUrl}" style="display:inline-block;background:#10b981;color:#022c22;font-weight:700;padding:12px 24px;border-radius:10px;text-decoration:none;">Descargar APK Android</a><p style="font-size:12px;color:#64748b;word-break:break-all;margin-top:16px;">SHA-256: ${safeSha}</p></main></body></html>`);
    } catch {
      res.status(500).send('Error interno.');
    }
  });
}

module.exports = {
  mountV3Routes,
  sanitizeBannerHtml,
  validateUiTheme
};
