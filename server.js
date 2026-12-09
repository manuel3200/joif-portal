'use strict';

const express = require('express');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDatabase, hashAdminPassword, verifyAdminPassword } = require('./db');
const { checkEdgeHealth, createEdgeAccount, deleteEdgeAccount } = require('./server-client');
const { createAuspexClient, AuspexError } = require('./auspex-client');
const { createCatalogClient, CatalogClientError } = require('./catalog-client');
const { createAuditLog } = require('./audit-log');
const { TelegramService } = require('./telegram-service');

require('dotenv').config();

const PORT = Number(process.env.PORT) || 3000;
const CAPTCHA_SECRET = process.env.CAPTCHA_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 horas
const CF_ACCESS_JWKS_TTL_MS = 60 * 60 * 1000; // 1 hora
const CF_ACCESS_MIN_REFRESH_GAP_MS = 60 * 1000; // anti-DoS ante kids desconocidos

const KNOWN_PAYLOAD_PLACEHOLDERS = new Set([
  '[crlf]',
  '[lf]',
  '[cr]',
  '[host]',
  '[host_port]',
  '[port]',
  '[split]',
  '[delay_split]',
  '[instant_split]',
  '[ua]',
  '[protocol]',
  '[netData]',
  '[ssh]',
  '[sni]',
  '[raw]',
  '[real_raw]',
  '[auth]'
]);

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
  'jwt_secret',
  'admin_tokens_valid_after_ms',
  'telegram_bot_token'
]);
const ALLOWED_ADMIN_SETTINGS_KEYS = new Set([
  'reseller_api_enabled',
  'reseller_limit_gb',
  'default_account_duration_days',
  'site_title',
  'telegram_verification_enabled',
  'telegram_bot_token',
  'telegram_group_id',
  'telegram_group_link',
  'telegram_bot_username'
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

function parseIpv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const oct = Number(p);
    if (oct < 0 || oct > 255) return null;
    num = (num << 8) | oct;
  }
  return num >>> 0;
}

function ipMatchesCidr(ip, entry) {
  const cleanEntry = normalizeIp(entry);
  if (!cleanEntry) return false;
  if (!cleanEntry.includes('/')) {
    return ip === cleanEntry;
  }
  const [net, prefixStr] = cleanEntry.split('/');
  const prefix = Number(prefixStr);
  const ipInt = parseIpv4ToInt(ip);
  const netInt = parseIpv4ToInt(net);
  if (ipInt === null || netInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function parseTrustedProxyList(rawList) {
  if (!rawList) return null;
  const items = Array.isArray(rawList)
    ? rawList
    : String(rawList).split(',');
  const cleaned = items.map((s) => String(s || '').trim()).filter(Boolean);
  return cleaned.length > 0 ? cleaned : null;
}

function isTrustedProxyIp(rawIp, trustedCidrs = null) {
  const ip = normalizeIp(rawIp);
  if (!ip) return false;
  const customList = parseTrustedProxyList(trustedCidrs);
  if (customList) {
    return customList.some((entry) => ipMatchesCidr(ip, entry));
  }
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) return true;
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(ip)) return true;
  return false;
}

function getClientIpFromRequest(req, trustProxy = false, trustedCidrs = null) {
  const remoteAddr = normalizeIp(req.socket?.remoteAddress || '127.0.0.1') || '127.0.0.1';
  if (trustProxy && isTrustedProxyIp(remoteAddr, trustedCidrs)) {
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

function verifyAdminToken(token, secret, tokensValidAfterMs = 0) {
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
    if (Number.isFinite(tokensValidAfterMs) && tokensValidAfterMs > 0) {
      if (typeof payload.iat !== 'number' || payload.iat < tokensValidAfterMs) {
        return null;
      }
    }
    return payload;
  } catch {
    return null;
  }
}

function validateEdgeApiUrl(rawUrl, { allowInsecureHttp = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, error: 'api_url es obligatoria.' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, error: 'api_url no tiene un formato de URL válido.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'api_url solo permite esquemas https:// (o http:// en loopback).' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'api_url no puede contener credenciales embebidas.' };
  }
  const host = normalizeIp(parsed.hostname.replace(/^\[|\]$/g, '')).toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host.startsWith('127.');
  const isBlockedMetaOrUnspecified =
    host === '0.0.0.0' ||
    host === '::' ||
    host.startsWith('169.254.') ||
    host.startsWith('fe80:') ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host === 'metadata.google.internal';

  if (isBlockedMetaOrUnspecified) {
    return { valid: false, error: 'api_url apunta a una dirección interna/metadata prohibida.' };
  }
  if (parsed.protocol === 'http:' && !isLoopback && !allowInsecureHttp) {
    return { valid: false, error: 'api_url remota debe usar https:// (http:// solo está permitido en loopback).' };
  }
  return { valid: true, url: parsed.toString().replace(/\/+$/, '') };
}

/**
 * Verificador de Cloudflare Access (Cf-Access-Jwt-Assertion) con caché JWKS de 1h.
 * Falla cerrado (fail-closed) ante configuración parcial (solo dominio o solo AUD)
 * o cuando requireCfAccess=true sin ambas variables configuradas.
 */
function createCfAccessVerifier({ teamDomain, aud, fetcher, jwksTtlMs = CF_ACCESS_JWKS_TTL_MS, requireCfAccess = false } = {}) {
  const cleanDomain = typeof teamDomain === 'string'
    ? teamDomain.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '')
    : '';
  const cleanAud = typeof aud === 'string' ? aud.trim() : '';

  if (Boolean(cleanDomain) !== Boolean(cleanAud)) {
    throw new Error('Configuración parcial de Cloudflare Access: debes definir tanto CF_ACCESS_TEAM_DOMAIN como CF_ACCESS_AUD.');
  }

  const enabled = Boolean(cleanDomain && cleanAud);

  if (!enabled) {
    if (requireCfAccess) {
      throw new Error('REQUIRE_CF_ACCESS=true exige configurar CF_ACCESS_TEAM_DOMAIN y CF_ACCESS_AUD.');
    }
    return {
      enabled: false,
      verify: async () => ({ valid: true, skipped: true })
    };
  }

  const certsUrl = `https://${cleanDomain}/cdn-cgi/access/certs`;
  const expectedIssuer = `https://${cleanDomain}`;
  let jwksCache = { keys: new Map(), fetchedAt: 0, expiresAt: 0 };

  const loadJwks = async (force = false) => {
    const now = Date.now();
    if (!force && jwksCache.expiresAt > now && jwksCache.keys.size > 0) {
      return jwksCache.keys;
    }
    if (force && now - jwksCache.fetchedAt < CF_ACCESS_MIN_REFRESH_GAP_MS && jwksCache.keys.size > 0) {
      return jwksCache.keys;
    }

    const httpFetch = fetcher || global.fetch;
    const res = await httpFetch(certsUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) {
      throw new Error(`JWKS HTTP ${res.status}`);
    }
    const body = await res.json();
    const nextKeys = new Map();
    const list = Array.isArray(body?.keys) ? body.keys : [];
    for (const jwk of list) {
      if (jwk && typeof jwk.kid === 'string' && jwk.kty) {
        try {
          nextKeys.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: 'jwk' }));
        } catch {
          // Ignorar clave no compatible
        }
      }
    }
    jwksCache = {
      keys: nextKeys,
      fetchedAt: now,
      expiresAt: now + jwksTtlMs
    };
    return nextKeys;
  };

  const verify = async (jwtToken) => {
    if (typeof jwtToken !== 'string' || !jwtToken.trim()) {
      return { valid: false, reason: 'MISSING_CF_ACCESS_JWT' };
    }
    const parts = jwtToken.trim().split('.');
    if (parts.length !== 3) {
      return { valid: false, reason: 'MALFORMED_CF_ACCESS_JWT' };
    }

    const [headerB64, payloadB64, sigB64] = parts;
    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
      payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return { valid: false, reason: 'INVALID_JWT_ENCODING' };
    }

    if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
      return { valid: false, reason: 'UNSUPPORTED_ALG_OR_KID' };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload?.exp !== 'number' || payload.exp <= nowSec) {
      return { valid: false, reason: 'CF_ACCESS_JWT_EXPIRED' };
    }
    if (typeof payload?.nbf === 'number' && payload.nbf > nowSec + 60) {
      return { valid: false, reason: 'CF_ACCESS_JWT_NOT_YET_VALID' };
    }

    const iss = typeof payload?.iss === 'string' ? payload.iss.replace(/\/+$/, '') : '';
    if (!safeCompare(iss, expectedIssuer)) {
      return { valid: false, reason: 'CF_ACCESS_ISSUER_MISMATCH' };
    }

    const audList = Array.isArray(payload?.aud)
      ? payload.aud.map(String)
      : typeof payload?.aud === 'string'
        ? [payload.aud]
        : [];
    if (!audList.some((a) => safeCompare(a, cleanAud))) {
      return { valid: false, reason: 'CF_ACCESS_AUD_MISMATCH' };
    }

    try {
      let keys = await loadJwks(false);
      let pubKey = keys.get(header.kid);
      if (!pubKey) {
        keys = await loadJwks(true);
        pubKey = keys.get(header.kid);
      }
      if (!pubKey) {
        return { valid: false, reason: 'CF_ACCESS_KID_NOT_FOUND' };
      }

      const verified = crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
        pubKey,
        Buffer.from(sigB64, 'base64url')
      );
      if (!verified) {
        return { valid: false, reason: 'CF_ACCESS_BAD_SIGNATURE' };
      }

      return {
        valid: true,
        email: typeof payload.email === 'string' ? payload.email : (typeof payload.sub === 'string' ? payload.sub : 'cf-access'),
        sub: typeof payload.sub === 'string' ? payload.sub : null
      };
    } catch (err) {
      console.warn('[CF-ACCESS] Error verificando JWKS:', err?.message || err);
      return { valid: false, reason: 'CF_ACCESS_JWKS_ERROR' };
    }
  };

  return { enabled: true, verify };
}

/**
 * Validador/linter rápido de payloads SSH/WebSocket para el editor de catálogo.
 */
function validateVpnPayload(payload) {
  const errors = [];
  const warnings = [];
  const placeholdersSet = new Set();

  if (typeof payload !== 'string') {
    return {
      ok: true,
      valid: false,
      errors: ['El payload debe ser una cadena de texto.'],
      warnings: [],
      placeholders_found: [],
      stats: { length: 0, splits: 0, has_crlf: false, has_crlf_terminator: false, has_host: false, has_port: false, has_ua: false }
    };
  }

  const trimmed = payload.trim();
  if (!trimmed) {
    errors.push('El payload no puede estar vacío.');
  }
  if (payload.length > 4096) {
    errors.push('El payload supera el máximo recomendado de 4096 caracteres.');
  }
  if (payload.includes('\0')) {
    errors.push('El payload contiene caracteres nulos inválidos.');
  }

  // Verificar balance de corchetes [ ... ]
  let depth = 0;
  for (let i = 0; i < payload.length; i += 1) {
    const ch = payload[i];
    if (ch === '[') {
      depth += 1;
      if (depth > 1) {
        errors.push(`Corchete '[' anidado sin cerrar en la posición ${i}.`);
        break;
      }
    } else if (ch === ']') {
      depth -= 1;
      if (depth < 0) {
        errors.push(`Corchete ']' inesperado sin apertura previa en la posición ${i}.`);
        break;
      }
    }
  }
  if (depth > 0) {
    errors.push('Existe un corchete "[" sin cerrar en el payload.');
  }

  if (/[\r\n]/.test(payload)) {
    warnings.push('El payload contiene saltos de línea literales; usa el placeholder [crlf] para mayor compatibilidad.');
  }

  const tokenRe = /\[[^\[\]]+\]/g;
  const unknownTokens = new Set();
  let match;
  let splitCount = 0;

  while ((match = tokenRe.exec(payload)) !== null) {
    const rawToken = match[0];
    const lowerToken = rawToken.toLowerCase();
    placeholdersSet.add(rawToken);

    if (lowerToken === '[split]' || lowerToken === '[delay_split]' || lowerToken === '[instant_split]') {
      splitCount += 1;
    }

    const isKnown = KNOWN_PAYLOAD_PLACEHOLDERS.has(lowerToken) || /^\[rotate=[^\]]+\]$/i.test(rawToken);
    if (!isKnown) {
      unknownTokens.add(rawToken);
    }
  }

  if (unknownTokens.size > 0) {
    warnings.push(`Placeholders no reconocidos: ${[...unknownTokens].join(', ')}.`);
  }

  const lowerPayload = payload.toLowerCase();
  const hasCrlf = lowerPayload.includes('[crlf]') || lowerPayload.includes('[lf]');
  const hasCrlfTerminator = /\[crlf\]\s*\[crlf\]\s*$/i.test(trimmed) || /\[lf\]\s*\[lf\]\s*$/i.test(trimmed);
  const hasHost = lowerPayload.includes('[host]') || lowerPayload.includes('[host_port]') || /host\s*:/i.test(payload);
  const hasPort = lowerPayload.includes('[port]') || lowerPayload.includes('[host_port]');
  const hasUa = lowerPayload.includes('[ua]');

  if (trimmed && !hasCrlf) {
    warnings.push('No se detectó [crlf]; los proxies HTTP/WS suelen requerir terminadores [crlf].');
  } else if (trimmed && !hasCrlfTerminator) {
    warnings.push('El payload no termina con [crlf][crlf] (fin de cabeceras HTTP).');
  }

  if (trimmed && !hasHost) {
    warnings.push('No se detectó cabecera Host: ni placeholder [host].');
  }

  if (/upgrade\s*:\s*websocket/i.test(payload) && !/connection\s*:/i.test(payload)) {
    warnings.push('Se detectó "Upgrade: websocket" sin cabecera "Connection: Upgrade" o "Connection: Keep-Alive".');
  }

  if (/\[(delay_|instant_)?split\]\s*$/i.test(trimmed)) {
    warnings.push('El payload termina en [split] sin contenido posterior.');
  }

  return {
    ok: true,
    valid: errors.length === 0,
    errors,
    warnings,
    placeholders_found: [...placeholdersSet],
    stats: {
      length: payload.length,
      splits: splitCount,
      has_crlf: hasCrlf,
      has_crlf_terminator: hasCrlfTerminator,
      has_host: hasHost,
      has_port: hasPort,
      has_ua: hasUa
    }
  };
}

function normalizeHostKey(raw) {
  if (typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (!s) return '';
  if (s.includes('://')) {
    try {
      return new URL(s).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  s = s.replace(/\/.*$/, '').replace(/:\d+$/, '').trim();
  return s;
}

function extractCatalogServerMatchKeys(srv) {
  const ids = new Set();
  const hosts = new Set();
  if (!srv || typeof srv !== 'object') return { ids, hosts };

  for (const idCandidate of [srv.id, srv.server_id, srv.auspex_server_id]) {
    if (typeof idCandidate === 'string' && idCandidate.trim()) {
      ids.add(idCandidate.trim());
    }
  }
  for (const hostCandidate of [srv.host, srv.server, srv.server_host, srv.domain, srv.ip, srv.checkuser_url]) {
    const h = normalizeHostKey(hostCandidate);
    if (h) hosts.add(h);
  }
  return { ids, hosts };
}

function collectCatalogServersFromState(catalogStateData) {
  const collected = [];
  if (!catalogStateData || typeof catalogStateData !== 'object') return collected;

  const pushRegionList = (regions) => {
    if (!Array.isArray(regions)) return 0;
    let added = 0;
    for (const reg of regions) {
      if (reg && Array.isArray(reg.servers)) {
        for (const s of reg.servers) {
          if (s && typeof s === 'object') {
            collected.push(s);
            added += 1;
          }
        }
      }
    }
    return added;
  };

  const published = catalogStateData.published;
  if (published && typeof published === 'object') {
    const fromNodeRegions = pushRegionList(published.node_regions);
    if (fromNodeRegions === 0) {
      pushRegionList(published.regions);
    }
    if (Array.isArray(published.servers)) {
      for (const s of published.servers) {
        if (s && typeof s === 'object') collected.push(s);
      }
    }
  }

  // Fallback si el payload solo trae draft o servers raíz
  if (collected.length === 0) {
    const draft = catalogStateData.draft;
    if (draft && typeof draft === 'object') {
      const fromDraftNodeRegions = pushRegionList(draft.node_regions);
      if (fromDraftNodeRegions === 0) {
        pushRegionList(draft.regions);
      }
      if (Array.isArray(draft.servers)) {
        for (const s of draft.servers) {
          if (s && typeof s === 'object') collected.push(s);
        }
      }
    }
    if (Array.isArray(catalogStateData.servers)) {
      for (const s of catalogStateData.servers) {
        if (s && typeof s === 'object') collected.push(s);
      }
    }
  }

  // Incluir telemetría viva (live_status.servers como array o mapa { [id]: {...} })
  const liveServers = catalogStateData.live_status?.servers ?? catalogStateData.live?.servers;
  if (Array.isArray(liveServers)) {
    for (const s of liveServers) {
      if (s && typeof s === 'object') {
        collected.push({ ...s, _fromLiveStatus: true });
      }
    }
  } else if (liveServers && typeof liveServers === 'object') {
    for (const [key, val] of Object.entries(liveServers)) {
      if (val && typeof val === 'object') {
        collected.push({ id: val.id || val.server_id || key, ...val, _fromLiveStatus: true });
      }
    }
  }

  return collected;
}

function buildAuspexSyncSummary(auspexOverviewResult, catalogStateData) {
  if (!auspexOverviewResult) {
    return {
      configured: false,
      reachable: false,
      in_sync: null,
      auspex_online_count: 0,
      auspex_draining_count: 0,
      auspex_server_ids: [],
      catalog_auspex_count: 0,
      missing_in_catalog: [],
      extra_in_catalog: []
    };
  }
  if (!auspexOverviewResult.ok || !auspexOverviewResult.data) {
    return {
      configured: true,
      reachable: false,
      in_sync: false,
      auspex_online_count: 0,
      auspex_draining_count: 0,
      auspex_server_ids: [],
      catalog_auspex_count: 0,
      missing_in_catalog: [],
      extra_in_catalog: []
    };
  }

  const auspexServers = Array.isArray(auspexOverviewResult.data.servers)
    ? auspexOverviewResult.data.servers
    : Array.isArray(auspexOverviewResult.data.nodes)
      ? auspexOverviewResult.data.nodes
      : [];

  const publishableAuspex = auspexServers.filter((s) => s && (s.status === 'ONLINE' || s.status === 'DRAINING'));
  const auspexOnlineCount = publishableAuspex.filter((s) => s.status === 'ONLINE').length;
  const auspexDrainingCount = publishableAuspex.filter((s) => s.status === 'DRAINING').length;
  const auspexIds = publishableAuspex.map((s) => String(s.server_id || s.id)).filter(Boolean);
  const auspexIdSet = new Set(auspexIds);
  const auspexHostSet = new Set(
    publishableAuspex
      .map((s) => normalizeHostKey(s.host || s.domain || s.server))
      .filter(Boolean)
  );

  const catalogServers = collectCatalogServersFromState(catalogStateData);
  const catalogAllIds = new Set();
  const catalogAllHosts = new Set();
  const catalogAuspexMap = new Map();

  for (const srv of catalogServers) {
    const { ids, hosts } = extractCatalogServerMatchKeys(srv);
    for (const id of ids) catalogAllIds.add(id);
    for (const h of hosts) catalogAllHosts.add(h);

    const origin = String(srv.source || srv.origin || srv.managed_by || '').toUpperCase();
    const isAuspexManaged = origin === 'AUSPEX' || (srv._fromLiveStatus && origin !== 'MANUAL');
    if (isAuspexManaged) {
      const canonicalId = String(srv.id || srv.server_id || srv.auspex_server_id || [...hosts][0] || '').trim();
      if (canonicalId && !catalogAuspexMap.has(canonicalId)) {
        catalogAuspexMap.set(canonicalId, { canonicalId, ids, hosts });
      } else if (canonicalId) {
        const existing = catalogAuspexMap.get(canonicalId);
        for (const id of ids) existing.ids.add(id);
        for (const h of hosts) existing.hosts.add(h);
      }
    }
  }

  // Deduplicar si el mismo nodo aparece en published (por id o host) y en live_status
  const dedupedCatalogAuspex = [];
  for (const entry of catalogAuspexMap.values()) {
    const alreadyMerged = dedupedCatalogAuspex.find((prev) => {
      for (const id of entry.ids) if (prev.ids.has(id)) return true;
      for (const h of entry.hosts) if (prev.hosts.has(h)) return true;
      return false;
    });
    if (alreadyMerged) {
      for (const id of entry.ids) alreadyMerged.ids.add(id);
      for (const h of entry.hosts) alreadyMerged.hosts.add(h);
    } else {
      dedupedCatalogAuspex.push(entry);
    }
  }

  const missingInCatalog = [];
  for (const srv of publishableAuspex) {
    const id = String(srv.server_id || srv.id || '').trim();
    if (!id) continue;
    const hostKey = normalizeHostKey(srv.host || srv.domain || srv.server);
    const matchedById = catalogAllIds.has(id);
    const matchedByHost = Boolean(hostKey && catalogAllHosts.has(hostKey));
    if (!matchedById && !matchedByHost) {
      missingInCatalog.push(id);
    }
  }

  const extraInCatalog = [];
  for (const entry of dedupedCatalogAuspex) {
    let matchedInAuspex = false;
    for (const id of entry.ids) {
      if (auspexIdSet.has(id)) {
        matchedInAuspex = true;
        break;
      }
    }
    if (!matchedInAuspex) {
      for (const h of entry.hosts) {
        if (auspexHostSet.has(h)) {
          matchedInAuspex = true;
          break;
        }
      }
    }
    if (!matchedInAuspex) {
      extraInCatalog.push(entry.canonicalId);
    }
  }

  return {
    configured: true,
    reachable: true,
    target: auspexOverviewResult.target || 'primary',
    failover: Boolean(auspexOverviewResult.failover),
    auspex_online_count: auspexOnlineCount,
    auspex_draining_count: auspexDrainingCount,
    auspex_server_ids: auspexIds,
    catalog_auspex_count: dedupedCatalogAuspex.length,
    missing_in_catalog: missingInCatalog,
    extra_in_catalog: extraInCatalog,
    in_sync: missingInCatalog.length === 0 && extraInCatalog.length === 0
  };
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

    return { valid: false, reason: 'Respuesta de verificación incorrecta o desafío expirado.' };
  }

  close() {
    clearInterval(this.cleanupTimer);
    this.challenges.clear();
    this.failedAttempts.clear();
  }
}

function createApp(options = {}) {
  const requireCfAccess =
    options.requireCfAccess !== undefined
      ? Boolean(options.requireCfAccess)
      : process.env.REQUIRE_CF_ACCESS === 'true' || process.env.REQUIRE_CF_ACCESS === '1';

  const cfAccessVerifier =
    options.cfAccessVerifier ||
    createCfAccessVerifier({
      teamDomain: options.cfAccessTeamDomain ?? process.env.CF_ACCESS_TEAM_DOMAIN ?? '',
      aud: options.cfAccessAud ?? process.env.CF_ACCESS_AUD ?? '',
      fetcher: options.cfAccessFetcher,
      requireCfAccess
    });

  if (!cfAccessVerifier.enabled && process.env.NODE_ENV === 'production' && options.autoStartTelegram !== false) {
    console.warn('[CF-ACCESS] Advertencia: CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD no configurados; verificación de Cf-Access-Jwt-Assertion desactivada.');
  }

  const database = options.database || createDatabase(options);
  const antibot = options.antibot || new AntibotChallengeCache();
  const telegramService = options.telegramService || new TelegramService({ database });
  const trustProxy =
    options.trustProxy !== undefined
      ? Boolean(options.trustProxy)
      : process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1';
  const trustedProxyCidrs = parseTrustedProxyList(
    options.trustedProxyCidrs !== undefined ? options.trustedProxyCidrs : process.env.TRUSTED_PROXY_CIDRS
  );

  const auspexClient =
    options.auspexClient ||
    createAuspexClient({
      primaryUrl: options.auspexPrimaryUrl ?? process.env.AUSPEX_PRIMARY_URL ?? process.env.AUSPEX_URL ?? '',
      standbyUrl: options.auspexStandbyUrl ?? process.env.AUSPEX_STANDBY_URL ?? 'https://sync-stb.joif.net',
      adminSecret: options.auspexAdminSecret ?? process.env.AUSPEX_ADMIN_SECRET ?? '',
      timeoutMs: options.auspexTimeoutMs || 8000
    });

  const catalogClient =
    options.catalogClient ||
    createCatalogClient({
      baseUrl: options.catalogApiUrl ?? process.env.CATALOG_API_URL ?? 'https://api.joif.net',
      secret: options.portalCatalogSecret ?? process.env.PORTAL_CATALOG_SECRET ?? '',
      keyId: options.portalCatalogKeyId ?? process.env.PORTAL_CATALOG_KEY_ID ?? 'v1',
      timeoutMs: options.catalogTimeoutMs || 12000,
      uploadTimeoutMs: options.catalogUploadTimeoutMs || 120000,
      maxApkBytes: options.maxApkBytes
    });

  const auditLog =
    options.auditLog ||
    createAuditLog({
      filePath: options.auditLogPath,
      dataDir: options.auditLogDir || (database.dbPath ? path.dirname(database.dbPath) : undefined),
      telegramBotToken: options.telegramAlertBotToken ?? process.env.TELEGRAM_BOT_TOKEN ?? '',
      telegramChatId: options.telegramAlertChatId ?? process.env.TELEGRAM_ALERT_CHAT_ID ?? '',
      telegramThreadId: options.telegramAlertThreadId ?? process.env.TELEGRAM_AUDIT_THREAD_ID ?? '',
      fetcher: options.telegramAlertFetcher
    });

  if (options.autoStartTelegram !== false) {
    telegramService.init().catch((err) => console.warn('[TELEGRAM-BOT] Error al iniciar:', err.message));
  }

  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', false);

  // Headers defensivos mínimos contra clickjacking y MIME sniffing
  app.use((req, res, next) => {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
    next();
  });

  // No-Cache estricto para APIs dinámicas (se aplica antes de rutas streaming y JSON)
  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
  });

  // IP real del cliente blindada contra spoofing
  const getClientIp = (req) => getClientIpFromRequest(req, trustProxy, trustedProxyCidrs);

  const getAuditActor = (req) => {
    if (req.cfAccess?.email) return `cf:${req.cfAccess.email}`;
    if (req.admin?.auth === 'password') return 'admin:password';
    return 'admin:jwt';
  };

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

  // Watermark de revocación de JWT admin (invalida todos los tokens emitidos antes de un cambio de contraseña)
  let cachedTokensValidAfterMs = null;
  const getTokensValidAfterMs = async () => {
    if (typeof cachedTokensValidAfterMs === 'number') {
      return cachedTokensValidAfterMs;
    }
    const row = await database.query("SELECT value FROM admin_config WHERE key = 'admin_tokens_valid_after_ms'");
    const parsed = Number(row.rows[0]?.value);
    cachedTokensValidAfterMs = Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
    return cachedTokensValidAfterMs;
  };

  const advanceTokensValidAfterMs = async () => {
    const prev = await getTokensValidAfterMs();
    const nextWatermark = Math.max(Date.now() + 1, prev + 1);
    await database.query(
      `INSERT INTO admin_config (key, value) VALUES ('admin_tokens_valid_after_ms', ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      [String(nextWatermark)]
    );
    cachedTokensValidAfterMs = nextWatermark;
    // Si JWT_SECRET vive en SQLite (no externo), rotarlo además para defensa en profundidad
    const hasExternalJwt =
      (typeof options.jwtSecret === 'string' && Buffer.byteLength(options.jwtSecret, 'utf8') >= 32) ||
      (typeof process.env.JWT_SECRET === 'string' && Buffer.byteLength(process.env.JWT_SECRET, 'utf8') >= 32);
    if (!hasExternalJwt) {
      const rotated = crypto.randomBytes(32).toString('hex');
      await database.query(
        `INSERT INTO admin_config (key, value) VALUES ('jwt_secret', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        [rotated]
      );
      cachedJwtSecret = rotated;
    }
    return nextWatermark;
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

  const enforceCfAccess = async (req, res) => {
    if (!cfAccessVerifier.enabled) return true;
    const cfJwt = typeof req.headers['cf-access-jwt-assertion'] === 'string'
      ? req.headers['cf-access-jwt-assertion']
      : '';
    const cfCheck = await cfAccessVerifier.verify(cfJwt);
    if (!cfCheck.valid) {
      res.status(401).json({
        ok: false,
        error: 'Token de Cloudflare Access faltante o inválido.',
        code: 'CF_ACCESS_INVALID'
      });
      return false;
    }
    req.cfAccess = { email: cfCheck.email, sub: cfCheck.sub };
    return true;
  };

  // Middleware de Admin ESTRICTO: solo acepta JWT firmado de admin o x-admin-password (scrypt).
  // Si CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD están configurados, valida además Cf-Access-Jwt-Assertion.
  // JAMÁS acepta api_keys de Reseller (joif_live_*, bc_live_* o x-api-key).
  const requireAdmin = async (req, res, next) => {
    try {
      if (!(await enforceCfAccess(req, res))) return;

      const authHeader = typeof req.headers['authorization'] === 'string' ? req.headers['authorization'] : '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const adminPassHeader = typeof req.headers['x-admin-password'] === 'string' ? req.headers['x-admin-password'] : '';

      if (token) {
        if (token.startsWith('joif_live_') || token.startsWith('bc_live_')) {
          return res.status(401).json({ error: 'Acceso no autorizado. Un token de Reseller no tiene permisos de administrador.' });
        }
        const jwtSecret = await getJwtSecret();
        const validAfterMs = await getTokensValidAfterMs();
        const decoded = verifyAdminToken(token, jwtSecret, validAfterMs);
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

  const handleCatalogError = (res, context, err) => {
    if (err instanceof CatalogClientError) {
      const status = err.status || 503;
      if (status >= 500 && status !== 502 && status !== 503 && status !== 504) {
        return sendSafeServerError(res, context, err);
      }
      if (res.headersSent) return;
      return res.status(status).json({
        ok: false,
        error: err.message,
        code: err.code || 'CATALOG_ERROR'
      });
    }
    return sendSafeServerError(res, context, err);
  };

  // ==========================================
  // RUTA STREAMING OTA APK (MONTADA ANTES DE express.json() — HASTA 60 MB SIN CARGAR EN RAM)
  // ==========================================
  app.put('/api/admin/catalog/apk', adminApiLimiter, requireAdmin, async (req, res) => {
    const rawChannel = req.query.channel === undefined || req.query.channel === null || String(req.query.channel).trim() === ''
      ? 'prod'
      : String(req.query.channel).trim().toLowerCase();
    const channel = rawChannel;
    const rawVersionCode = req.query.version_code ?? req.query.versionCode;
    const versionCode = Number(rawVersionCode);
    const versionName = String(req.query.version_name ?? req.query.versionName ?? '').trim();

    const fields = {};
    if (channel !== 'prod' && channel !== 'beta') {
      fields.channel = 'Canal inválido. Valores permitidos: prod o beta.';
    }
    if (!Number.isInteger(versionCode) || versionCode < 1 || versionCode > 2147483647) {
      fields.version_code = 'Debe ser un entero positivo válido.';
    }
    if (!/^[a-zA-Z0-9._+-]{1,64}$/.test(versionName)) {
      fields.version_name = 'Versión inválida (1-64 caracteres ej. 2.4.0).';
    }
    if (Object.keys(fields).length > 0) {
      return res.status(400).json({
        ok: false,
        error: 'Parámetros de subida APK inválidos.',
        code: 'FIELD_INVALID',
        fields
      });
    }

    const actor = getAuditActor(req);
    const clientIp = getClientIp(req);
    const resourceId = `${channel}:${versionName} (${versionCode})`;

    try {
      const result = await catalogClient.streamApkUpload(req, {
        channel,
        versionCode,
        versionName
      });

      const sizeMb = ((Number(result.bytes_streamed) || 0) / (1024 * 1024)).toFixed(2);
      auditLog.record({
        actor,
        ip: clientIp,
        action: 'CATALOG_APK_UPLOADED',
        resource_id: resourceId,
        summary: result.ok
          ? `APK OTA subida (${channel} v${versionName} code ${versionCode}, ${sizeMb} MB)`
          : `Fallo subiendo APK OTA (${channel} v${versionName}, HTTP ${result.status})`,
        result: result.ok ? 'OK' : 'ERROR'
      });

      if (result.ok) {
        void auditLog.sendTelegramForensicAlert(
          `📦 Nueva APK OTA subida desde panel.joif.net\n` +
          `• Canal: ${channel}\n` +
          `• Versión: ${versionName} (code ${versionCode})\n` +
          `• Tamaño: ${sizeMb} MB\n` +
          `• Actor: ${actor} | IP: ${clientIp}`
        );
      }

      return res.status(result.status).json(result.data);
    } catch (err) {
      if (err instanceof CatalogClientError && err.status === 413) {
        auditLog.record({
          actor,
          ip: clientIp,
          action: 'CATALOG_APK_UPLOADED',
          resource_id: resourceId,
          summary: `Subida APK rechazada por exceder 60 MB (${channel} v${versionName})`,
          result: 'DENIED'
        });
        if (!res.headersSent) {
          res.setHeader('Connection', 'close');
          return res.status(413).json({
            ok: false,
            error: err.message,
            code: err.code || 'APK_TOO_LARGE'
          });
        }
        return;
      }
      auditLog.record({
        actor,
        ip: clientIp,
        action: 'CATALOG_APK_UPLOADED',
        resource_id: resourceId,
        summary: `Error subiendo APK OTA (${err?.code || 'CATALOG_ERROR'})`,
        result: 'ERROR'
      });
      return handleCatalogError(res, 'CATALOG_APK_UPLOAD', err);
    }
  });

  // Límite estricto 2mb en JSON global (las subidas binarias OTA pasan por la ruta streaming superior)
  app.use(
    express.json({
      limit: '2mb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      }
    })
  );

  // CloudFront / Static Assets Caching (1 hora para HTML con stale-while-revalidate, no-cache para catalog-ui.js, 7 días para estáticos)
  app.use(
    express.static(path.resolve(__dirname, 'public'), {
      maxAge: '1d',
      setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html')) {
          res.setHeader('Cache-Control', 'public, max-age=3600, stale-while-revalidate=86400');
        } else if (path.basename(filePath) === 'catalog-ui.js') {
          res.setHeader('Cache-Control', 'no-cache');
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

  // Reservas en memoria y mutex secuencial para evitar carreras TOCTOU en creación de cuentas
  const inFlightPublicByIp = new Map();
  const inFlightByServer = new Map();
  const inFlightByResellerKey = new Map();
  let quotaMutexChain = Promise.resolve();

  const withQuotaMutex = (fn) => {
    const run = quotaMutexChain.then(fn, fn);
    quotaMutexChain = run.then(() => {}, () => {});
    return run;
  };

  const bumpCounter = (map, key, delta) => {
    const next = (map.get(key) || 0) + delta;
    if (next <= 0) map.delete(key);
    else map.set(key, next);
  };

  // 4. Creación de cuenta pública (2 días de vigencia)
  app.post('/api/public/create-account', publicSensitiveLimiter, async (req, res) => {
    let reservedIp = null;
    let reservedServerId = null;
    try {
      const { serverId, username, password, captchaAnswer, captchaToken, challengeId, expiresAt, signature, telegramCode } = req.body || {};
      const clientIp = getClientIp(req);

      // a. Verificar si la IP está bloqueada por exceso de intentos erróneos
      if (antibot.isIpLocked(clientIp)) {
        res.setHeader('Retry-After', '600');
        return res.status(429).json({ error: 'Demasiados intentos fallidos de verificación. Tu IP está temporalmente en espera (10 min).' });
      }

      // b. Validar formato de usuario y contraseña ANTES de consumir código de Telegram o captcha
      if (!username || !/^[a-zA-Z0-9]{3,12}$/.test(username)) {
        return res.status(400).json({ error: 'El usuario debe ser alfanumérico (3 a 12 caracteres, sin espacios).' });
      }
      if (!password || !/^[a-zA-Z0-9_.-]{4,20}$/.test(password)) {
        return res.status(400).json({ error: 'La contraseña debe tener entre 4 y 20 caracteres.' });
      }

      // c. Reserva atómica de cupo (IP 2/24h + daily_limit del servidor) ANTES de consumir código o llamar al Edge
      const reservation = await withQuotaMutex(async () => {
        const ipCheck = await database.query(
          `SELECT COUNT(*) as count
           FROM accounts
           WHERE created_by_ip = ? AND created_at > datetime('now', '-24 hours')`,
          [clientIp]
        );
        const usedIp = (Number(ipCheck.rows[0]?.count) || 0) + (inFlightPublicByIp.get(clientIp) || 0);
        if (usedIp >= 2) {
          return { errorStatus: 429, retryAfter: '86400', error: 'Has alcanzado el límite máximo de 2 cuentas por día desde tu IP. Vuelve mañana.' };
        }

        const srvResult = await database.query('SELECT * FROM servers WHERE id = ? AND is_active = 1', [serverId]);
        if (srvResult.rowCount === 0) {
          return { errorStatus: 404, error: 'Servidor no encontrado o temporalmente fuera de servicio.' };
        }
        const srv = srvResult.rows[0];

        const todayCountRes = await database.query(
          `SELECT COUNT(*) as count
           FROM accounts
           WHERE server_id = ? AND date(created_at) = date('now')`,
          [serverId]
        );
        const usedSrv = (Number(todayCountRes.rows[0]?.count) || 0) + (inFlightByServer.get(srv.id) || 0);
        if (usedSrv >= srv.daily_limit) {
          return { errorStatus: 400, error: 'Este servidor ya alcanzó su cupo máximo de cuentas diarias. Elige otro servidor disponible.' };
        }

        bumpCounter(inFlightPublicByIp, clientIp, 1);
        bumpCounter(inFlightByServer, srv.id, 1);
        return { ok: true, server: srv };
      });

      if (!reservation.ok) {
        if (reservation.retryAfter) res.setHeader('Retry-After', reservation.retryAfter);
        return res.status(reservation.errorStatus).json({ error: reservation.error });
      }
      reservedIp = clientIp;
      reservedServerId = reservation.server.id;
      const server = reservation.server;

      // d. Validar verificación según el modo activo (Telegram o Captcha matemático)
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

      // e. Calcular vigencia exacta: 2 días (48 horas)
      const DURATION_DAYS = 2;
      const expiresDate = new Date(Date.now() + DURATION_DAYS * 24 * 60 * 60 * 1000);
      const expiresIso = expiresDate.toISOString();

      // f. Ordenar creación en el nodo Edge VPS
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

      // g. Guardar registro en la base de datos central (sin persistir contraseña en claro)
      await database.query(
        `INSERT INTO accounts (server_id, username, password, created_by_ip, expires_at, api_key_id)
         VALUES (?, ?, '', ?, ?, NULL)`,
        [serverId, username, clientIp, expiresIso]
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
    } finally {
      if (reservedIp) bumpCounter(inFlightPublicByIp, reservedIp, -1);
      if (reservedServerId) bumpCounter(inFlightByServer, reservedServerId, -1);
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

      // Idempotencia atómica (permite reintento solo si el intento previo quedó en FAILED_RETRYABLE)
      const insertRes = await database.query(
        `INSERT OR IGNORE INTO webhook_events (provider, event_id, status, payload_hash)
         VALUES ('chytapay', ?, 'PROCESSING', ?)`,
        [cleanOrderId, payloadHash]
      );

      if (insertRes.changes === 0) {
        const existingRes = await database.query(
          "SELECT status FROM webhook_events WHERE provider = 'chytapay' AND event_id = ? LIMIT 1",
          [cleanOrderId]
        );
        const existingStatus = existingRes.rows[0]?.status;
        if (existingStatus !== 'FAILED_RETRYABLE') {
          return res.status(200).json({
            ok: true,
            ignored: true,
            reason: 'ORDER_ALREADY_PROCESSED'
          });
        }
        const reclaimRes = await database.query(
          `UPDATE webhook_events
           SET status = 'PROCESSING', payload_hash = ?
           WHERE provider = 'chytapay' AND event_id = ? AND status = 'FAILED_RETRYABLE'`,
          [payloadHash, cleanOrderId]
        );
        if (reclaimRes.changes !== 1) {
          return res.status(200).json({
            ok: true,
            ignored: true,
            reason: 'ORDER_ALREADY_PROCESSED'
          });
        }
      }

      const subId = payload.subscription_id || payload.sub_id || '';
      const rawDays = payload.days !== undefined ? Number(payload.days) : 30;
      const days = Number.isInteger(rawDays) && rawDays >= 1 && rawDays <= 3650 ? rawDays : 30;

      if (!subId || !AUSPEX_ENTITY_ID_RE.test(String(subId))) {
        await database.query(
          "UPDATE webhook_events SET status = 'INVALID_SUBSCRIPTION' WHERE provider = 'chytapay' AND event_id = ?",
          [cleanOrderId]
        );
        return res.status(400).json({
          ok: false,
          error: 'El payload debe incluir un subscription_id válido.',
          code: 'FIELD_INVALID',
          fields: { subscription_id: 'Requerido' }
        });
      }

      if (!auspexClient.isConfigured()) {
        await database.query(
          "UPDATE webhook_events SET status = 'FAILED_RETRYABLE' WHERE provider = 'chytapay' AND event_id = ?",
          [cleanOrderId]
        );
        return res.status(503).json({
          ok: false,
          error: 'Auspex Sync no está configurado para procesar renovaciones.',
          code: 'AUSPEX_NOT_CONFIGURED',
          order_id: cleanOrderId
        });
      }

      try {
        const auspexRes = await auspexClient.renewSubscription(String(subId), {
          days,
          order_id: cleanOrderId,
          idempotency_key: cleanOrderId
        });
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
        const retryable = auspexRes.status >= 500 || auspexRes.status === 429;
        await database.query(
          "UPDATE webhook_events SET status = ? WHERE provider = 'chytapay' AND event_id = ?",
          [retryable ? 'FAILED_RETRYABLE' : 'REJECTED_UPSTREAM', cleanOrderId]
        );
        return res.status(retryable ? 503 : 422).json({
          ok: false,
          processed: false,
          order_id: cleanOrderId,
          code: retryable ? 'UPSTREAM_AUSPEX_UNAVAILABLE' : 'UPSTREAM_AUSPEX_REJECTED',
          error: 'No se pudo aplicar la renovación en Auspex Sync.'
        });
      } catch (auspexErr) {
        console.error('[CHYTAPAY_WEBHOOK] Fallo reenviando a Auspex (retryable):', auspexErr.message);
        await database.query(
          "UPDATE webhook_events SET status = 'FAILED_RETRYABLE' WHERE provider = 'chytapay' AND event_id = ?",
          [cleanOrderId]
        );
        return res.status(503).json({
          ok: false,
          processed: false,
          order_id: cleanOrderId,
          code: 'UPSTREAM_AUSPEX_UNAVAILABLE',
          error: 'Auspex Sync no disponible temporalmente; reintenta el webhook.'
        });
      }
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
  // Si CF_ACCESS_* está habilitado, también exige Cf-Access-Jwt-Assertion válido antes de verificar contraseña.
  app.post('/api/admin/login', adminLoginLimiter, async (req, res) => {
    try {
      if (!(await enforceCfAccess(req, res))) return;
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
        const validAfterMs = await getTokensValidAfterMs();
        const now = Math.max(Date.now(), validAfterMs);
        const expiresAt = now + ADMIN_SESSION_TTL_MS;
        const token = signAdminToken({ role: 'admin', iat: now, exp: expiresAt }, jwtSecret);
        return res.json({
          success: true,
          token,
          expires_at: expiresAt,
          expires_in_seconds: Math.floor(ADMIN_SESSION_TTL_MS / 1000)
        });
      }

      recordAdminAuthFailure(clientIp);
      return res.status(401).json({ error: 'Contraseña de administrador incorrecta.' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_LOGIN', err);
    }
  });

  // Renovación limpia de sesión JWT admin (8h frescas)
  app.post('/api/admin/refresh', requireAdmin, async (req, res) => {
    try {
      const jwtSecret = await getJwtSecret();
      const validAfterMs = await getTokensValidAfterMs();
      const now = Math.max(Date.now(), validAfterMs);
      const expiresAt = now + ADMIN_SESSION_TTL_MS;
      const token = signAdminToken({ role: 'admin', iat: now, exp: expiresAt }, jwtSecret);
      return res.json({
        success: true,
        token,
        expires_at: expiresAt,
        expires_in_seconds: Math.floor(ADMIN_SESSION_TTL_MS / 1000)
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_REFRESH', err);
    }
  });

  // Listar todos los servidores (Admin — sin exponer api_secret)
  app.get('/api/admin/servers', requireAdmin, async (req, res) => {
    try {
      const result = await database.query(`
        SELECT s.id, s.name, s.country_code, s.country_name, s.flag,
               s.domain, s.ip, s.ssh_port, s.proxy_port, s.ssl_port, s.udpgw_port,
               s.api_url, (CASE WHEN s.api_secret <> '' THEN 1 ELSE 0 END) as has_api_secret,
               s.payload_template, s.daily_limit, s.is_active, s.created_at,
               COUNT(a.id) as total_accounts,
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

    const urlCheck = validateEdgeApiUrl(api_url, {
      allowInsecureHttp: process.env.ALLOW_INSECURE_EDGE_HTTP === 'true'
    });
    if (!urlCheck.valid) {
      return res.status(400).json({ error: urlCheck.error });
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
          urlCheck.url,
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

    let sanitizedApiUrl = api_url;
    if (api_url !== undefined && api_url !== null && api_url !== '') {
      const urlCheck = validateEdgeApiUrl(api_url, {
        allowInsecureHttp: process.env.ALLOW_INSECURE_EDGE_HTTP === 'true'
      });
      if (!urlCheck.valid) {
        return res.status(400).json({ error: urlCheck.error });
      }
      sanitizedApiUrl = urlCheck.url;
    }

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
          ssh_port, proxy_port, ssl_port, udpgw_port, sanitizedApiUrl, api_secret,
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
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_SERVER_CREATED',
        resource_id: server_id.trim(),
        summary: `Alta de VPS ${server_id.trim()} (${normalizedTier}, cap=${capNum})`,
        result: result.ok ? 'OK' : 'ERROR'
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
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_SERVER_DRAINED',
        resource_id: serverId,
        summary: `Drain programado para VPS ${serverId} en ${hours}h`,
        result: result.ok ? 'OK' : 'ERROR'
      });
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
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_SERVER_DELETED',
        resource_id: serverId,
        summary: `Eliminación de VPS ${serverId} en Auspex`,
        result: result.ok ? 'OK' : 'ERROR'
      });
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

  // 7. Crear cuenta VIP USERPASS, paquete Multi-HWID o VIP_SEAT en Auspex
  app.post('/api/admin/auspex/users', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const fields = {};

      const requestedAuthMode = typeof body.auth_mode === 'string' ? body.auth_mode.trim().toUpperCase() : '';
      const isVipSeat = requestedAuthMode === 'VIP_SEAT';
      const isMultiHwid = !isVipSeat && Array.isArray(body.hwids);

      let activationMode = 'CLAIM_ANY_HWID';
      let cleanSeatHwids = [];
      let seatsCount = 1;

      if (isVipSeat) {
        if (body.activation_mode !== undefined) {
          const normActMode = typeof body.activation_mode === 'string' ? body.activation_mode.trim().toUpperCase() : '';
          if (normActMode !== 'CLAIM_ANY_HWID' && normActMode !== 'PREBOUND_HWID') {
            fields.activation_mode = 'Debe ser CLAIM_ANY_HWID o PREBOUND_HWID.';
          } else {
            activationMode = normActMode;
          }
        }
        if (body.seat_hwids !== undefined) {
          if (
            !Array.isArray(body.seat_hwids) ||
            body.seat_hwids.length === 0 ||
            !body.seat_hwids.every((h) => typeof h === 'string' && h.trim().length >= 4 && h.trim().length <= 128 && !/[\s\r\n\0]/.test(h.trim()))
          ) {
            fields.seat_hwids = 'Debe ser un arreglo no vacío de HWIDs válidos (4-128 caracteres sin espacios).';
          } else {
            cleanSeatHwids = body.seat_hwids.map((h) => h.trim());
          }
        } else if (activationMode === 'PREBOUND_HWID') {
          fields.seat_hwids = 'Requerido cuando activation_mode es PREBOUND_HWID.';
        }

        if (body.seats !== undefined) {
          const s = Number(body.seats);
          if (!Number.isInteger(s) || s < 1 || s > 500) {
            fields.seats = 'Debe ser un entero entre 1 y 500.';
          } else {
            seatsCount = s;
          }
        } else if (cleanSeatHwids.length > 0) {
          seatsCount = cleanSeatHwids.length;
        }

        if (body.max_transfers_per_cycle !== undefined) {
          const mt = Number(body.max_transfers_per_cycle);
          if (!Number.isInteger(mt) || mt < 0 || mt > 50) {
            fields.max_transfers_per_cycle = 'Debe ser un entero entre 0 y 50.';
          }
        }
        if (body.code_length !== undefined) {
          const cl = Number(body.code_length);
          if (!Number.isInteger(cl) || cl < 12 || cl > 16) {
            fields.code_length = 'Debe ser un entero entre 12 y 16.';
          }
        }
        if (body.activation_ttl_hours !== undefined) {
          const ttl = Number(body.activation_ttl_hours);
          if (!Number.isInteger(ttl) || ttl < 1 || ttl > 720) {
            fields.activation_ttl_hours = 'Debe ser un entero entre 1 y 720 horas.';
          }
        }
      } else if (isMultiHwid) {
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
      if (body.quota_bytes !== undefined) {
        const qb = Number(body.quota_bytes);
        if (!Number.isFinite(qb) || qb < 0) {
          fields.quota_bytes = 'Debe ser un número mayor o igual a 0.';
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
      if (body.quota_bytes !== undefined) {
        cleanPayload.quota_bytes = Math.floor(Number(body.quota_bytes));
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

      if (isVipSeat) {
        cleanPayload.auth_mode = 'VIP_SEAT';
        cleanPayload.seats = seatsCount;
        cleanPayload.activation_mode = activationMode;
        if (cleanSeatHwids.length > 0) cleanPayload.seat_hwids = cleanSeatHwids;
        if (body.max_transfers_per_cycle !== undefined) cleanPayload.max_transfers_per_cycle = Number(body.max_transfers_per_cycle);
        if (body.code_length !== undefined) cleanPayload.code_length = Number(body.code_length);
        if (body.activation_ttl_hours !== undefined) cleanPayload.activation_ttl_hours = Number(body.activation_ttl_hours);
      } else if (isMultiHwid) {
        cleanPayload.hwids = body.hwids.map((h) => h.trim());
      } else {
        cleanPayload.username = body.username.trim();
        cleanPayload.password = body.password;
      }
      if (body.max_connections !== undefined) {
        cleanPayload.max_connections = Number(body.max_connections);
      }

      const result = await auspexClient.createUser(cleanPayload);
      // Nunca registrar activation_code, activation_code_raw ni contraseñas en auditLog
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: isVipSeat ? 'AUSPEX_VIP_SEATS_CREATED' : 'AUSPEX_USER_CREATED',
        resource_id: isVipSeat
          ? (result.data?.subscription_id || cleanPayload.subscription_id || `vip-seat(${seatsCount})`)
          : (isMultiHwid
            ? (result.data?.subscription_id || cleanPayload.subscription_id || `multi-hwid(${cleanPayload.hwids.length})`)
            : cleanPayload.username),
        summary: isVipSeat
          ? `Alta VIP_SEAT (${seatsCount} asientos, modo=${activationMode}, días=${cleanPayload.days || 30})`
          : (isMultiHwid
            ? `Creación paquete Multi-HWID (${cleanPayload.hwids.length} dispositivos, tier=${cleanPayload.tier || 'VIP'})`
            : `Creación usuario ${cleanPayload.username} (tier=${cleanPayload.tier || 'VIP'}, días=${cleanPayload.days || 30})`),
        result: result.ok ? 'OK' : 'ERROR'
      });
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
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_USER_BANNED',
        resource_id: userId,
        summary: `Usuario ${userId} baneado en Auspex${payload.reason ? ` (${payload.reason})` : ''}`,
        result: result.ok ? 'OK' : 'ERROR'
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USER_BAN', err);
    }
  });

  // 9b. Resetear Binding de asiento VIP (genera nuevo activation_code una vez)
  app.post('/api/admin/auspex/users/:userId/reset-binding', requireAdmin, async (req, res) => {
    try {
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.', code: 'FIELD_INVALID' });
      }
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      const fields = {};
      const cleanPayload = {};

      if (body.activation_mode !== undefined) {
        const mode = typeof body.activation_mode === 'string' ? body.activation_mode.trim().toUpperCase() : '';
        if (mode !== 'CLAIM_ANY_HWID' && mode !== 'PREBOUND_HWID') {
          fields.activation_mode = 'Debe ser CLAIM_ANY_HWID o PREBOUND_HWID.';
        } else {
          cleanPayload.activation_mode = mode;
        }
      }
      if (body.hwid !== undefined && body.hwid !== null && String(body.hwid).trim() !== '') {
        const hwid = String(body.hwid).trim();
        if (hwid.length < 4 || hwid.length > 128 || /[\s\r\n\0]/.test(hwid)) {
          fields.hwid = 'HWID inválido (4-128 caracteres sin espacios).';
        } else {
          cleanPayload.hwid = hwid;
        }
      }
      if (body.clear_hwid !== undefined) {
        cleanPayload.clear_hwid = Boolean(body.clear_hwid);
      }
      if (body.code_length !== undefined) {
        const cl = Number(body.code_length);
        if (!Number.isInteger(cl) || cl < 12 || cl > 16) {
          fields.code_length = 'Debe ser un entero entre 12 y 16.';
        } else {
          cleanPayload.code_length = cl;
        }
      }
      if (body.activation_ttl_hours !== undefined) {
        const ttl = Number(body.activation_ttl_hours);
        if (!Number.isInteger(ttl) || ttl < 1 || ttl > 720) {
          fields.activation_ttl_hours = 'Debe ser un entero entre 1 y 720 horas.';
        } else {
          cleanPayload.activation_ttl_hours = ttl;
        }
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Parámetros inválidos para reset-binding.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const result = await auspexClient.resetBindingUser(userId, cleanPayload);
      // Nunca loguear activation_code ni activation_code_raw
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_USER_BINDING_RESET',
        resource_id: userId,
        summary: `Reset de binding para usuario ${userId} (binding_version=${result.data?.binding_version ?? '-'})`,
        result: result.ok ? 'OK' : 'ERROR'
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USER_RESET_BINDING', err);
    }
  });

  // 9c. Transferir asiento VIP a otro dispositivo
  app.post('/api/admin/auspex/users/:userId/transfer', requireAdmin, async (req, res) => {
    try {
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.', code: 'FIELD_INVALID' });
      }
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      const fields = {};
      const cleanPayload = {};

      if (body.new_hwid !== undefined && body.new_hwid !== null && String(body.new_hwid).trim() !== '') {
        const nh = String(body.new_hwid).trim();
        if (nh.length < 4 || nh.length > 128 || /[\s\r\n\0]/.test(nh)) {
          fields.new_hwid = 'HWID inválido (4-128 caracteres sin espacios).';
        } else {
          cleanPayload.new_hwid = nh;
        }
      }
      if (body.new_device_token !== undefined && body.new_device_token !== null && String(body.new_device_token).trim() !== '') {
        const ndt = String(body.new_device_token).trim();
        if (ndt.length < 16 || ndt.length > 256 || /[\s\r\n\0]/.test(ndt)) {
          fields.new_device_token = 'device_token inválido (16-256 caracteres sin espacios).';
        } else {
          cleanPayload.new_device_token = ndt;
        }
      }
      if (body.max_transfers_per_cycle !== undefined) {
        const mt = Number(body.max_transfers_per_cycle);
        if (!Number.isInteger(mt) || mt < 0 || mt > 50) {
          fields.max_transfers_per_cycle = 'Debe ser un entero entre 0 y 50.';
        } else {
          cleanPayload.max_transfers_per_cycle = mt;
        }
      }
      if (body.override_limit !== undefined) {
        cleanPayload.override_limit = Boolean(body.override_limit);
      }
      if (body.server_id !== undefined && body.server_id !== null && String(body.server_id).trim() !== '') {
        const sid = String(body.server_id).trim();
        if (!AUSPEX_SERVER_ID_RE.test(sid)) {
          fields.server_id = 'server_id inválido.';
        } else {
          cleanPayload.server_id = sid;
        }
      }
      if (body.code_length !== undefined) {
        const cl = Number(body.code_length);
        if (!Number.isInteger(cl) || cl < 12 || cl > 16) {
          fields.code_length = 'Debe ser un entero entre 12 y 16.';
        } else {
          cleanPayload.code_length = cl;
        }
      }
      if (body.activation_ttl_hours !== undefined) {
        const ttl = Number(body.activation_ttl_hours);
        if (!Number.isInteger(ttl) || ttl < 1 || ttl > 720) {
          fields.activation_ttl_hours = 'Debe ser un entero entre 1 y 720 horas.';
        } else {
          cleanPayload.activation_ttl_hours = ttl;
        }
      }

      if (Object.keys(fields).length > 0) {
        return res.status(400).json({
          ok: false,
          error: 'Parámetros inválidos para transferencia.',
          code: 'FIELD_INVALID',
          fields
        });
      }

      const result = await auspexClient.transferUser(userId, cleanPayload);
      // Nunca loguear activation_code, activation_code_raw ni new_device_token
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_USER_TRANSFERRED',
        resource_id: userId,
        summary: `Transferencia de dispositivo para usuario ${userId} (binding_version=${result.data?.binding_version ?? '-'}, transfers=${result.data?.transfer_count ?? '-'}/${result.data?.max_transfers_per_cycle ?? '-'})`,
        result: result.ok ? 'OK' : 'ERROR'
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_USER_TRANSFER', err);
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
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'AUSPEX_CATALOG_PUBLISHED',
        resource_id: 'catalog',
        summary: result.ok
          ? `Sincronización manual Auspex -> api.joif.net (${result.data?.serversCount ?? 0} nodos)`
          : `Error sincronizando Auspex -> api.joif.net (HTTP ${result.status})`,
        result: result.ok ? 'OK' : 'ERROR'
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'AUSPEX_PUBLISH_CATALOG', err);
    }
  });

  // ==========================================
  // RUTAS ADMIN DE CATÁLOGO UNIFICADO (PROXY HMAC -> api.joif.net) Y AUDITORÍA
  // ==========================================

  // 1. Estado completo del catálogo + latencia real de api.joif.net + sincronía Auspex
  app.get('/api/admin/catalog/state', requireAdmin, async (req, res) => {
    try {
      const [stateSettled, healthSettled, auspexSettled] = await Promise.allSettled([
        catalogClient.getState(),
        catalogClient.checkHealth(),
        auspexClient.isConfigured() ? auspexClient.getOverview() : Promise.resolve(null)
      ]);

      if (stateSettled.status === 'rejected') {
        return handleCatalogError(res, 'CATALOG_STATE', stateSettled.reason);
      }

      const stateResult = stateSettled.value;
      const edgeHealth = healthSettled.status === 'fulfilled'
        ? healthSettled.value
        : { ok: false, status: 0, latency_ms: 0, url: catalogClient.baseUrl, error: 'HEALTH_CHECK_FAILED' };

      if (!stateResult.ok) {
        const errBody = stateResult.data && typeof stateResult.data === 'object' ? { ...stateResult.data } : { ok: false };
        errBody.edge_health = edgeHealth;
        return res.status(stateResult.status).json(errBody);
      }

      const auspexOverview = auspexSettled.status === 'fulfilled'
        ? auspexSettled.value
        : { ok: false, status: 503, data: null };

      const statePayload = stateResult.data && typeof stateResult.data === 'object' ? { ...stateResult.data } : {};
      statePayload.edge_health = edgeHealth;
      statePayload.auspex_sync = buildAuspexSyncSummary(auspexOverview, statePayload);

      return res.status(200).json(statePayload);
    } catch (err) {
      return handleCatalogError(res, 'CATALOG_STATE', err);
    }
  });

  // 2. Guardar borrador con draft_revision (propaga 409 Conflict si hubo edición concurrente)
  app.put('/api/admin/catalog/draft', requireAdmin, async (req, res) => {
    try {
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return res.status(400).json({
          ok: false,
          error: 'El borrador del catálogo debe ser un objeto JSON válido.',
          code: 'FIELD_INVALID',
          fields: { body: 'Se requiere un objeto JSON válido.' }
        });
      }

      const result = await catalogClient.saveDraft(body);
      const rev = result.data?.draft_revision ?? body.draft_revision ?? 'draft';
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'CATALOG_DRAFT_SAVED',
        resource_id: String(rev),
        summary: result.ok
          ? `Borrador de catálogo guardado (revisión ${rev})`
          : result.status === 409
            ? `Conflicto 409 al guardar borrador (revisión enviada: ${body.draft_revision ?? 'N/A'})`
            : `Error guardando borrador de catálogo (HTTP ${result.status})`,
        result: result.ok ? 'OK' : (result.status === 409 ? 'CONFLICT' : 'ERROR')
      });

      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleCatalogError(res, 'CATALOG_DRAFT_PUT', err);
    }
  });

  // 3. Publicación atómica del catálogo en Worker + Audit Log + Alerta Forense Telegram
  app.post('/api/admin/catalog/publish', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      const actor = getAuditActor(req);
      const clientIp = getClientIp(req);

      const result = await catalogClient.publish(body);
      const version = result.data?.version ?? result.data?.catalog_version ?? result.data?.published_version ?? '?';

      auditLog.record({
        actor,
        ip: clientIp,
        action: 'CATALOG_PUBLISHED',
        resource_id: `v${version}`,
        summary: result.ok
          ? `Catálogo v${version} publicado desde panel.joif.net`
          : `Error publicando catálogo (HTTP ${result.status})`,
        result: result.ok ? 'OK' : (result.status === 409 ? 'CONFLICT' : 'ERROR')
      });

      if (result.ok) {
        void auditLog.sendTelegramForensicAlert(
          `📢 Catálogo v${version} publicado desde panel.joif.net\n` +
          `• Actor: ${actor}\n` +
          `• IP: ${clientIp}`
        );
      }

      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleCatalogError(res, 'CATALOG_PUBLISH', err);
    }
  });

  // 4. Listar últimos 10 snapshots de R2
  app.get('/api/admin/catalog/history', requireAdmin, async (req, res) => {
    try {
      let limit;
      if (req.query.limit !== undefined && req.query.limit !== '') {
        const parsed = Number(req.query.limit);
        if (!Number.isInteger(parsed) || parsed < 1 || parsed > 50) {
          return res.status(400).json({
            ok: false,
            error: 'El parámetro limit debe ser un entero entre 1 y 50.',
            code: 'FIELD_INVALID',
            fields: { limit: 'Debe ser un entero entre 1 y 50.' }
          });
        }
        limit = parsed;
      }

      const result = await catalogClient.getHistory(limit);
      if (result.ok && result.data && typeof result.data === 'object' && !Array.isArray(result.data)) {
        const normalized = { ...result.data };
        if (!Array.isArray(normalized.snapshots) && !Array.isArray(normalized.history) && !Array.isArray(normalized.items)) {
          normalized.snapshots = [];
        }
        return res.status(result.status).json(normalized);
      }
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleCatalogError(res, 'CATALOG_HISTORY', err);
    }
  });

  // 5. Rollback en Worker (crea nueva versión vN+1) + Audit Log + Alerta Forense Telegram
  app.post('/api/admin/catalog/rollback', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      let targetVersion = NaN;
      const rawVer = body.target_version ?? body.version;

      if (rawVer !== undefined && rawVer !== null && String(rawVer).trim() !== '') {
        const strVer = String(rawVer).trim();
        if (/^\d+$/.test(strVer)) {
          targetVersion = Number(strVer);
        }
      } else if (typeof body.snapshot_key === 'string' && body.snapshot_key.trim()) {
        const match = body.snapshot_key.trim().match(/^catalog-history\/v(\d+)\.json$/);
        if (match) {
          targetVersion = Number(match[1]);
        }
      }

      if (!Number.isInteger(targetVersion) || targetVersion < 1) {
        return res.status(400).json({
          ok: false,
          error: 'Debes especificar una target_version entera >= 1 o un snapshot_key válido (catalog-history/vN.json).',
          code: 'FIELD_INVALID',
          fields: { target_version: 'Debe ser un entero >= 1 (o snapshot_key catalog-history/vN.json).' }
        });
      }

      const actor = getAuditActor(req);
      const clientIp = getClientIp(req);
      const result = await catalogClient.rollback({ target_version: targetVersion });
      const newVersion = result.data?.version ?? result.data?.new_version ?? result.data?.catalog_version ?? '?';

      auditLog.record({
        actor,
        ip: clientIp,
        action: 'CATALOG_ROLLBACK',
        resource_id: `v${newVersion}`,
        summary: result.ok
          ? `Rollback hacia v${targetVersion} publicado como v${newVersion}`
          : `Error ejecutando rollback hacia v${targetVersion} (HTTP ${result.status})`,
        result: result.ok ? 'OK' : 'ERROR'
      });

      if (result.ok) {
        void auditLog.sendTelegramForensicAlert(
          `⏪ Rollback de catálogo ejecutado desde panel.joif.net (objetivo: v${targetVersion} → v${newVersion})\n` +
          `• Actor: ${actor}\n` +
          `• IP: ${clientIp}`
        );
      }

      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleCatalogError(res, 'CATALOG_ROLLBACK', err);
    }
  });

  // 6. Validador / linter rápido de placeholders de payload SSH/WS
  app.post('/api/admin/catalog/validate-payload', requireAdmin, (req, res) => {
    try {
      const payload = req.body?.payload;
      if (typeof payload !== 'string') {
        return res.status(400).json({
          ok: false,
          error: 'El campo payload es obligatorio y debe ser un string.',
          code: 'FIELD_INVALID',
          fields: { payload: 'Debe ser una cadena de texto.' }
        });
      }
      return res.status(200).json(validateVpnPayload(payload));
    } catch (err) {
      return sendSafeServerError(res, 'CATALOG_VALIDATE_PAYLOAD', err);
    }
  });

  // 7. Últimos 100 eventos críticos de auditoría
  app.get('/api/admin/audit-log', requireAdmin, (req, res) => {
    try {
      const rawLimit = req.query.limit !== undefined ? Number(req.query.limit) : 100;
      const limit = Number.isInteger(rawLimit) && rawLimit >= 1 ? Math.min(100, rawLimit) : 100;
      const events = auditLog.getRecent(limit);
      return res.status(200).json({
        ok: true,
        count: events.length,
        events
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_AUDIT_LOG', err);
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
      let telegramBotTokenConfigured = false;
      configRes.rows.forEach((r) => {
        if (r.key === 'telegram_bot_token') {
          telegramBotTokenConfigured = Boolean(String(r.value || '').trim());
          return;
        }
        if (!SENSITIVE_ADMIN_CONFIG_KEYS.has(r.key)) {
          configs[r.key] = r.value;
        }
      });
      configs.telegram_bot_token_configured = telegramBotTokenConfigured;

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
        if (!ALLOWED_ADMIN_SETTINGS_KEYS.has(key)) continue;
        if (key === 'telegram_bot_token' && !String(value || '').trim()) continue;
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
      await advanceTokensValidAfterMs();

      res.json({ success: true, message: 'Contraseña de administrador actualizada. Todas las sesiones anteriores fueron invalidadas.' });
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
    let reservedKeyId = null;
    let reservedServerId = null;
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

      let durationDays = 30;
      if (expiration_days !== undefined && expiration_days !== null && expiration_days !== '') {
        const parsedDays = Number(expiration_days);
        if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 365) {
          return res.status(400).json({ error: 'expiration_days debe ser un entero entre 1 y 365.' });
        }
        durationDays = parsedDays;
      }

      let connLimit = 1;
      if (connection_limit !== undefined && connection_limit !== null && connection_limit !== '') {
        const parsedConn = Number(connection_limit);
        if (!Number.isInteger(parsedConn) || parsedConn < 1 || parsedConn > 10) {
          return res.status(400).json({ error: 'connection_limit debe ser un entero entre 1 y 10.' });
        }
        connLimit = parsedConn;
      }

      const keyId = req.resellerKey.id;
      const keyDailyLimit = Math.max(1, Number(req.resellerKey.daily_limit) || 500);

      // Reserva atómica de cupo diario por API Key y por servidor
      const reservation = await withQuotaMutex(async () => {
        let srv = null;
        if (vps_id !== undefined && vps_id !== null && vps_id !== '') {
          const srvRes = await database.query('SELECT * FROM servers WHERE (id = ? OR rowid = ?) AND is_active = 1', [String(vps_id), String(vps_id)]);
          srv = srvRes.rows[0];
        }
        if (!srv) {
          const fallback = await database.query('SELECT * FROM servers WHERE is_active = 1 ORDER BY created_at ASC LIMIT 1');
          srv = fallback.rows[0];
        }
        if (!srv) {
          return { errorStatus: 503, error: 'No hay servidores VPS disponibles o activos en el clúster.' };
        }

        const keyTodayRes = await database.query(
          `SELECT COUNT(*) as count
           FROM accounts
           WHERE api_key_id = ? AND date(created_at) = date('now')`,
          [keyId]
        );
        const usedByKey = (Number(keyTodayRes.rows[0]?.count) || 0) + (inFlightByResellerKey.get(keyId) || 0);
        if (usedByKey >= keyDailyLimit) {
          return { errorStatus: 429, error: 'Límite diario de creación de tu API Key alcanzado.' };
        }

        const srvTodayRes = await database.query(
          `SELECT COUNT(*) as count
           FROM accounts
           WHERE server_id = ? AND date(created_at) = date('now')`,
          [srv.id]
        );
        const usedBySrv = (Number(srvTodayRes.rows[0]?.count) || 0) + (inFlightByServer.get(srv.id) || 0);
        if (usedBySrv >= srv.daily_limit) {
          return { errorStatus: 429, error: 'Este servidor alcanzó su cupo máximo diario de cuentas.' };
        }

        bumpCounter(inFlightByResellerKey, keyId, 1);
        bumpCounter(inFlightByServer, srv.id, 1);
        return { ok: true, server: srv };
      });

      if (!reservation.ok) {
        return res.status(reservation.errorStatus).json({ error: reservation.error });
      }
      reservedKeyId = keyId;
      reservedServerId = reservation.server.id;
      const server = reservation.server;

      const expiresDate = new Date(Date.now() + durationDays * 24 * 60 * 60 * 1000);
      const expiresIso = expiresDate.toISOString();

      try {
        await createEdgeAccount({
          apiUrl: server.api_url,
          apiSecret: server.api_secret,
          username,
          password,
          expirationDate: expiresIso,
          maxConnections: connLimit
        });
      } catch (edgeErr) {
        console.error(`[RESELLER API] Error creando cuenta en VPS ${server.name}:`, edgeErr.message);
        return res.status(502).json({ error: `Error al crear cuenta en ${server.name}.` });
      }

      await database.query(
        `INSERT INTO accounts (server_id, username, password, created_by_ip, expires_at, api_key_id)
         VALUES (?, ?, '', ?, ?, ?)`,
        [server.id, username, `RESELLER_KEY_${keyId}`, expiresIso, keyId]
      );

      await database.query(
        `UPDATE api_keys
         SET total_created = total_created + 1, last_used_at = CURRENT_TIMESTAMP
         WHERE id = ?`,
        [keyId]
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
          connection_limit: connLimit,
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
    } finally {
      if (reservedKeyId !== null) bumpCounter(inFlightByResellerKey, reservedKeyId, -1);
      if (reservedServerId !== null) bumpCounter(inFlightByServer, reservedServerId, -1);
    }
  });

  // 2. Info de cuenta específica (GET /api/v1/reseller/ssh/info/:username) — estrictamente aislada por api_key_id
  app.get('/api/v1/reseller/ssh/info/:username', requireResellerAuth, async (req, res) => {
    try {
      const { username } = req.params;
      const accRes = await database.query(
        `SELECT a.id, a.server_id, a.username, a.expires_at, a.created_at,
                s.name as server_name, s.domain, s.ip, s.ssh_port, s.proxy_port, s.udpgw_port
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.username = ? AND a.api_key_id = ?
         ORDER BY a.created_at DESC LIMIT 1`,
        [username, req.resellerKey.id]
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

  // 3. Listar cuentas creadas por este reseller (GET /api/v1/reseller/ssh/list)
  app.get('/api/v1/reseller/ssh/list', requireResellerAuth, async (req, res) => {
    try {
      const result = await database.query(
        `SELECT a.id, a.server_id, s.name as server_name, s.domain, s.ip,
                a.username, a.expires_at, a.created_at,
                CASE WHEN datetime(a.expires_at) > datetime('now') THEN 1 ELSE 0 END as is_active
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.api_key_id = ?
         ORDER BY a.created_at DESC
         LIMIT 200`,
        [req.resellerKey.id]
      );

      return res.json({
        success: true,
        total: result.rowCount,
        accounts: result.rows || []
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_SSH_LIST', err);
    }
  });

  // 4. Eliminar cuenta permanentemente (DELETE /api/v1/reseller/ssh/delete/:username) — estrictamente aislada por api_key_id
  app.delete('/api/v1/reseller/ssh/delete/:username', requireResellerAuth, async (req, res) => {
    try {
      const { username } = req.params;
      const accRes = await database.query(
        `SELECT a.id, a.username, a.server_id, s.api_url, s.api_secret
         FROM accounts a
         JOIN servers s ON a.server_id = s.id
         WHERE a.username = ? AND a.api_key_id = ?
         LIMIT 1`,
        [username, req.resellerKey.id]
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

      await database.query('DELETE FROM accounts WHERE id = ? AND api_key_id = ?', [acc.id, req.resellerKey.id]);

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
      return res.status(413).json({ error: 'Payload demasiado grande (máximo 2mb).', code: 'PAYLOAD_TOO_LARGE' });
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

  return { app, database, antibot, telegramService, auspexClient, catalogClient, auditLog, closeResources };
}

if (require.main === module) {
  const { app, closeResources } = createApp();
  const bindHost = process.env.BIND_HOST ? String(process.env.BIND_HOST).trim() : '0.0.0.0';
  const server = app.listen(PORT, bindHost, () => {
    console.log(`🌐 [PORTAL-HUB] Servidor Central activo en http://${bindHost}:${PORT}`);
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
  verifyAdminToken,
  createCfAccessVerifier,
  validateVpnPayload,
  buildAuspexSyncSummary,
  ADMIN_SESSION_TTL_MS
};
