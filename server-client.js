'use strict';

/**
 * Cliente de comunicación con los nodos Edge VPS de MiVPN / JOIF Cloud
 * Incluye protección SSRF estricta y resolución DNS fijada (anti DNS Rebinding).
 */

const dns = require('node:dns');
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');

const ORIGINAL_GLOBAL_FETCH = typeof global.fetch === 'function' ? global.fetch : null;

function ipv4ToInt(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inIpv4Cidr(ipInt, baseStr, prefix) {
  const baseInt = ipv4ToInt(baseStr);
  if (baseInt === null || ipInt === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
];

function normalizeIpLiteral(raw) {
  const clean = String(raw || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (clean.startsWith('::ffff:')) {
    const tail = clean.slice(7);
    if (net.isIPv4(tail)) return tail;
    const hexMatch = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return clean;
}

function isLoopbackIp(ip) {
  const clean = normalizeIpLiteral(ip);
  if (clean === '::1') return true;
  if (net.isIPv4(clean)) {
    const ipInt = ipv4ToInt(clean);
    return inIpv4Cidr(ipInt, '127.0.0.0', 8);
  }
  return false;
}

function isBlockedPrivateOrInternalIp(ip) {
  const clean = normalizeIpLiteral(ip);
  if (!clean) return true;
  if (net.isIPv4(clean)) {
    const ipInt = ipv4ToInt(clean);
    if (ipInt === null) return true;
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(ipInt, base, prefix));
  }
  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fe80:') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) return true;
    if (clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('ff')) return true;
    return false;
  }
  return true;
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
  const host = normalizeIpLiteral(parsed.hostname);
  const isLoopbackHost = host === 'localhost' || isLoopbackIp(host);

  if (!isLoopbackHost && (host === 'metadata.google.internal' || host.endsWith('.internal') || host.endsWith('.local'))) {
    return { valid: false, error: 'api_url apunta a un dominio interno/metadata prohibido.' };
  }
  if (!isLoopbackHost && (net.isIPv4(host) || net.isIPv6(host)) && isBlockedPrivateOrInternalIp(host)) {
    return { valid: false, error: 'api_url apunta a una dirección privada/interna/metadata prohibida.' };
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost && !allowInsecureHttp) {
    return { valid: false, error: 'api_url remota debe usar https:// (http:// solo está permitido en loopback).' };
  }
  return { valid: true, url: parsed.toString().replace(/\/+$/, ''), parsed, host, isLoopbackHost };
}

async function resolveAndValidateEdgeUrl(rawUrl, { allowInsecureHttp = false, lookupFn = dns.promises.lookup } = {}) {
  const staticCheck = validateEdgeApiUrl(rawUrl, { allowInsecureHttp });
  if (!staticCheck.valid) return staticCheck;

  const { host, isLoopbackHost } = staticCheck;
  if (isLoopbackHost) {
    const addr = host === 'localhost' ? '127.0.0.1' : host;
    const family = net.isIPv6(addr) ? 6 : 4;
    return { ...staticCheck, resolvedAddress: addr, resolvedFamily: family };
  }

  if (net.isIPv4(host) || net.isIPv6(host)) {
    if (isBlockedPrivateOrInternalIp(host)) {
      return { valid: false, error: 'api_url apunta a una IP privada/interna prohibida.' };
    }
    return { ...staticCheck, resolvedAddress: host, resolvedFamily: net.isIPv6(host) ? 6 : 4 };
  }

  let records;
  try {
    records = await lookupFn(host, { all: true, verbatim: true });
  } catch (err) {
    return { valid: false, error: `No se pudo resolver DNS de api_url (${err.code || err.message}).` };
  }
  if (!Array.isArray(records) || records.length === 0) {
    return { valid: false, error: 'api_url no devolvió direcciones IP válidas.' };
  }
  for (const rec of records) {
    if (!rec?.address || isBlockedPrivateOrInternalIp(rec.address)) {
      return {
        valid: false,
        code: 'SSRF_DNS_REBINDING_BLOCKED',
        error: 'api_url resuelve a una IP interna, loopback o privada prohibida (DNS Rebinding bloqueado).'
      };
    }
  }
  const chosen = records[0];
  return {
    ...staticCheck,
    resolvedAddress: normalizeIpLiteral(chosen.address),
    resolvedFamily: chosen.family || (net.isIPv6(chosen.address) ? 6 : 4)
  };
}

function pinnedHttpRequest(targetUrl, resolvedAddress, resolvedFamily, { method = 'GET', headers = {}, body = null, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;
    const reqHeaders = { ...headers };
    if (body !== null && body !== undefined) {
      const len = Buffer.byteLength(body, 'utf8');
      if (!reqHeaders['Content-Length'] && !reqHeaders['content-length']) {
        reqHeaders['Content-Length'] = String(len);
      }
    }

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
        servername: isHttps && !net.isIP(parsed.hostname) ? parsed.hostname : undefined,
        lookup: (_hostname, opts, cb) => {
          if (opts && opts.all) {
            return cb(null, [{ address: resolvedAddress, family: resolvedFamily }]);
          }
          return cb(null, resolvedAddress, resolvedFamily);
        }
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return reject(new Error('Redirección HTTP rechazada por política anti-SSRF.'));
        }
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            text,
            json: async () => JSON.parse(text)
          });
        });
      }
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Timeout (${timeoutMs}ms) conectando con nodo edge.`));
    }, timeoutMs);
    if (timer.unref) timer.unref();

    req.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    req.on('close', () => clearTimeout(timer));

    if (body !== null && body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

async function edgeFetch(fullUrl, { method = 'GET', headers = {}, body = null, timeoutMs = 5000, allowInsecureHttp = true, lookupFn, fetcher } = {}) {
  const checked = await resolveAndValidateEdgeUrl(fullUrl, {
    allowInsecureHttp,
    allowLoopback: true,
    lookupFn
  });
  if (!checked.valid) {
    const err = new Error(checked.error || 'URL bloqueada por política SSRF.');
    err.code = checked.code || 'SSRF_BLOCKED';
    throw err;
  }
  const activeFetcher = typeof fetcher === 'function'
    ? fetcher
    : (typeof global.fetch === 'function' && global.fetch !== ORIGINAL_GLOBAL_FETCH ? global.fetch : null);
  if (activeFetcher) {
    return activeFetcher(fullUrl, {
      method,
      headers,
      ...(body !== null && body !== undefined ? { body } : {}),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs)
    });
  }
  return pinnedHttpRequest(fullUrl, checked.resolvedAddress, checked.resolvedFamily, {
    method,
    headers,
    body,
    timeoutMs
  });
}

async function checkEdgeHealth(apiUrl, apiSecret = '', timeoutMs = 3000, opts = {}) {
  try {
    const cleanUrl = apiUrl.replace(/\/+$/, '');
    const headers = {};
    if (apiSecret) headers['x-api-key'] = apiSecret;

    const res = await edgeFetch(`${cleanUrl}/check`, {
      method: 'GET',
      headers,
      timeoutMs,
      lookupFn: opts.lookupFn,
      allowInsecureHttp: opts.allowInsecureHttp ?? true
    });

    return {
      online: res.ok,
      status: res.status
    };
  } catch (err) {
    return {
      online: false,
      error: err.message,
      code: err.code
    };
  }
}

async function createEdgeAccount({ apiUrl, apiSecret = '', username, password, expirationDate, maxConnections = 1, timeoutMs = 6000, lookupFn, allowInsecureHttp = true }) {
  const cleanUrl = apiUrl.replace(/\/+$/, '');
  const headers = {
    'Content-Type': 'application/json'
  };
  if (apiSecret) headers['x-api-key'] = apiSecret;

  const body = JSON.stringify({
    username,
    password,
    expiration_date: expirationDate,
    max_connections: maxConnections
  });

  const res = await edgeFetch(`${cleanUrl}/api/users`, {
    method: 'POST',
    headers,
    body,
    timeoutMs,
    lookupFn,
    allowInsecureHttp
  });

  const data = await res.json().catch(() => ({}));

  if (!res.ok) {
    throw new Error(data.error || `El servidor edge respondió con estado HTTP ${res.status}`);
  }

  return data;
}

async function deleteEdgeAccount({ apiUrl, apiSecret = '', username, timeoutMs = 5000, lookupFn, allowInsecureHttp = true }) {
  const cleanUrl = apiUrl.replace(/\/+$/, '');
  const headers = {};
  if (apiSecret) headers['x-api-key'] = apiSecret;

  const res = await edgeFetch(`${cleanUrl}/api/users/${encodeURIComponent(username)}`, {
    method: 'DELETE',
    headers,
    timeoutMs,
    lookupFn,
    allowInsecureHttp
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok && res.status !== 404) {
    throw new Error(data.error || `Error eliminando cuenta: HTTP ${res.status}`);
  }

  return data;
}

module.exports = {
  checkEdgeHealth,
  createEdgeAccount,
  deleteEdgeAccount,
  validateEdgeApiUrl,
  resolveAndValidateEdgeUrl,
  isBlockedPrivateOrInternalIp
};
