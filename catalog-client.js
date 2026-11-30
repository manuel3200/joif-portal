'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { Transform } = require('node:stream');

const DEFAULT_CATALOG_API_URL = 'https://api.joif.net';
const DEFAULT_KEY_ID = 'v1';
const DEFAULT_JSON_TIMEOUT_MS = 12000;
const DEFAULT_UPLOAD_TIMEOUT_MS = 120000;
const DEFAULT_HEALTH_TIMEOUT_MS = 5000;
const MAX_APK_BYTES = 60 * 1024 * 1024; // 60 MB estrictos
const MAX_UPSTREAM_JSON_BYTES = 2 * 1024 * 1024; // 2 MB para respuesta del Worker

const ALLOWED_APK_CHANNELS = new Set(['prod', 'beta']);
const VERSION_NAME_RE = /^[a-zA-Z0-9._+-]{1,64}$/;

class CatalogClientError extends Error {
  constructor(message, { status = 503, code = 'CATALOG_ERROR', details = null } = {}) {
    super(message);
    this.name = 'CatalogClientError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data ?? '', 'utf8').digest('hex');
}

function normalizePathWithQuery(pathWithQuery) {
  if (typeof pathWithQuery !== 'string' || !pathWithQuery.trim()) {
    throw new CatalogClientError('Ruta de catálogo inválida.', {
      status: 400,
      code: 'FIELD_INVALID'
    });
  }
  const trimmed = pathWithQuery.trim();
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

/**
 * Firma canónica HMAC-SHA256 (central-portal -> api.joif.net/api/v1/admin/*):
 * Canonical string:
 *   "${METHOD.toUpperCase()}\n${PATH_WITH_QUERY}\n${TIMESTAMP}\n${NONCE}\n${BODY_SHA256}"
 */
function signPortalRequest({
  method,
  pathWithQuery,
  rawBody = '',
  bodySha256,
  secret,
  keyId = DEFAULT_KEY_ID,
  timestamp,
  nonce
}) {
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < 32) {
    throw new CatalogClientError('PORTAL_CATALOG_SECRET no configurado o menor a 32 bytes.', {
      status: 503,
      code: 'CATALOG_NOT_CONFIGURED'
    });
  }

  const upperMethod = String(method || 'GET').trim().toUpperCase();
  const normalizedPath = normalizePathWithQuery(pathWithQuery);
  const ts = timestamp !== undefined && timestamp !== null
    ? String(timestamp)
    : String(Math.floor(Date.now() / 1000));
  const nonceHex = nonce || crypto.randomBytes(16).toString('hex');
  const resolvedBodySha = bodySha256 !== undefined && bodySha256 !== null
    ? String(bodySha256)
    : sha256Hex(rawBody);

  const canonical = `${upperMethod}\n${normalizedPath}\n${ts}\n${nonceHex}\n${resolvedBodySha}`;
  const signature = crypto
    .createHmac('sha256', secret)
    .update(canonical, 'utf8')
    .digest('hex');

  return {
    canonical,
    headers: {
      'X-Portal-Key-Id': String(keyId || DEFAULT_KEY_ID),
      'X-Portal-Timestamp': ts,
      'X-Portal-Nonce': nonceHex,
      'X-Portal-Body-Sha256': resolvedBodySha,
      'X-Portal-Signature': signature
    }
  };
}

function createCatalogClient(options = {}) {
  const rawBaseUrl = options.baseUrl ?? process.env.CATALOG_API_URL ?? DEFAULT_CATALOG_API_URL;
  const cleanBaseUrl = typeof rawBaseUrl === 'string'
    ? rawBaseUrl.trim().replace(/\/+$/, '')
    : DEFAULT_CATALOG_API_URL;
  const secret = typeof (options.secret ?? process.env.PORTAL_CATALOG_SECRET) === 'string'
    ? String(options.secret ?? process.env.PORTAL_CATALOG_SECRET).trim()
    : '';
  const keyId = String(options.keyId ?? process.env.PORTAL_CATALOG_KEY_ID ?? DEFAULT_KEY_ID).trim() || DEFAULT_KEY_ID;
  const jsonTimeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_JSON_TIMEOUT_MS;
  const uploadTimeoutMs = Number(options.uploadTimeoutMs) > 0 ? Number(options.uploadTimeoutMs) : DEFAULT_UPLOAD_TIMEOUT_MS;
  const healthTimeoutMs = Number(options.healthTimeoutMs) > 0 ? Number(options.healthTimeoutMs) : DEFAULT_HEALTH_TIMEOUT_MS;
  const maxApkBytes = Number(options.maxApkBytes) > 0 ? Number(options.maxApkBytes) : MAX_APK_BYTES;
  const fetcher = options.fetcher || null;

  const isConfigured = () => Boolean(cleanBaseUrl && secret && Buffer.byteLength(secret, 'utf8') >= 32);

  const assertConfigured = () => {
    if (!isConfigured()) {
      throw new CatalogClientError(
        'Cliente de catálogo no configurado (requiere CATALOG_API_URL y PORTAL_CATALOG_SECRET >= 32 bytes).',
        { status: 503, code: 'CATALOG_NOT_CONFIGURED' }
      );
    }
  };

  /**
   * Realiza una petición JSON firmada con HMAC-SHA256 canónico (timeout 12s).
   * @returns {Promise<{ ok: boolean, status: number, data: any }>}
   */
  const requestJson = async (method, pathWithQuery, bodyObj) => {
    assertConfigured();

    const upperMethod = String(method || 'GET').trim().toUpperCase();
    const normalizedPath = normalizePathWithQuery(pathWithQuery);
    const hasBody = bodyObj !== undefined && bodyObj !== null && upperMethod !== 'GET' && upperMethod !== 'HEAD';
    const rawBody = hasBody ? JSON.stringify(bodyObj) : '';

    const { headers: signedHeaders } = signPortalRequest({
      method: upperMethod,
      pathWithQuery: normalizedPath,
      rawBody,
      secret,
      keyId
    });

    const headers = {
      Accept: 'application/json',
      ...signedHeaders
    };
    if (hasBody) {
      headers['Content-Type'] = 'application/json';
    }

    const httpFetch = fetcher || global.fetch;
    const url = `${cleanBaseUrl}${normalizedPath}`;

    try {
      const res = await httpFetch(url, {
        method: upperMethod,
        headers,
        ...(hasBody ? { body: rawBody } : {}),
        signal: AbortSignal.timeout(jsonTimeoutMs)
      });

      const contentType = typeof res.headers?.get === 'function' ? (res.headers.get('content-type') || '') : 'application/json';
      let data = {};
      if (contentType.includes('application/json') || typeof res.json === 'function') {
        data = await res.json().catch(() => ({}));
      }

      return {
        ok: Boolean(res.ok),
        status: Number(res.status) || 502,
        data
      };
    } catch (err) {
      if (err instanceof CatalogClientError) throw err;
      const isTimeout = err?.name === 'TimeoutError' || err?.name === 'AbortError' || err?.code === 'UND_ERR_HEADERS_TIMEOUT';
      throw new CatalogClientError(
        isTimeout
          ? 'Tiempo de espera agotado al conectar con api.joif.net.'
          : 'No se pudo conectar con api.joif.net.',
        {
          status: isTimeout ? 504 : 502,
          code: isTimeout ? 'CATALOG_TIMEOUT' : 'CATALOG_UNREACHABLE',
          details: err?.message || null
        }
      );
    }
  };

  /**
   * Hace streaming directo (pipe) de un APK desde el stream Express `req` hacia
   * PUT ${CATALOG_API_URL}/api/v1/admin/apk?channel=...&version_code=...&version_name=...
   * con X-Portal-Body-Sha256: STREAMING, sin cargar el archivo entero en RAM.
   * Corta inmediatamente con 413 si supera 60 MB. Timeout 120s.
   */
  const streamApkUpload = (req, { channel = 'prod', versionCode, versionName, maxBytes } = {}) => {
    return new Promise((resolve, reject) => {
      try {
        assertConfigured();
      } catch (err) {
        return reject(err);
      }

      const rawChannel = channel === undefined || channel === null || String(channel).trim() === ''
        ? 'prod'
        : String(channel).trim().toLowerCase();
      const cleanChannel = rawChannel;
      const codeNum = Number(versionCode);
      const cleanVersionName = String(versionName || '').trim();

      if (!ALLOWED_APK_CHANNELS.has(cleanChannel)) {
        return reject(new CatalogClientError('Canal inválido. Valores permitidos: prod o beta.', { status: 400, code: 'FIELD_INVALID' }));
      }
      if (!Number.isInteger(codeNum) || codeNum < 1 || codeNum > 2147483647) {
        return reject(new CatalogClientError('version_code inválido.', { status: 400, code: 'FIELD_INVALID' }));
      }
      if (!VERSION_NAME_RE.test(cleanVersionName)) {
        return reject(new CatalogClientError('version_name inválido.', { status: 400, code: 'FIELD_INVALID' }));
      }

      const limitBytes = Number(maxBytes) > 0 ? Number(maxBytes) : maxApkBytes;

      // Rechazo inmediato por Content-Length declarado > 60 MB (0 bytes leídos)
      const declaredLength = req.headers?.['content-length'] !== undefined
        ? Number(req.headers['content-length'])
        : NaN;
      if (Number.isFinite(declaredLength) && declaredLength > limitBytes) {
        return reject(
          new CatalogClientError('El archivo APK supera el límite máximo permitido de 60 MB.', {
            status: 413,
            code: 'APK_TOO_LARGE'
          })
        );
      }
      if (Number.isFinite(declaredLength) && declaredLength <= 0) {
        return reject(
          new CatalogClientError('El cuerpo del archivo APK está vacío.', {
            status: 400,
            code: 'APK_EMPTY'
          })
        );
      }

      const pathWithQuery =
        `/api/v1/admin/apk?channel=${encodeURIComponent(cleanChannel)}` +
        `&version_code=${encodeURIComponent(String(codeNum))}` +
        `&version_name=${encodeURIComponent(cleanVersionName)}`;

      const { headers: signedHeaders } = signPortalRequest({
        method: 'PUT',
        pathWithQuery,
        bodySha256: 'STREAMING',
        secret,
        keyId
      });

      const targetUrl = new URL(`${cleanBaseUrl}${pathWithQuery}`);
      const transport = targetUrl.protocol === 'https:' ? https : http;

      const upstreamHeaders = {
        Accept: 'application/json',
        'Content-Type': req.headers?.['content-type'] || 'application/vnd.android.package-archive',
        ...signedHeaders
      };
      if (Number.isFinite(declaredLength) && declaredLength > 0 && declaredLength <= limitBytes) {
        upstreamHeaders['Content-Length'] = String(declaredLength);
      }

      let settled = false;
      let bytesStreamed = 0;

      const finishResolve = (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(overallTimer);
        resolve(val);
      };

      const finishReject = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(overallTimer);
        reject(err);
      };

      const upstreamReq = transport.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
          method: 'PUT',
          path: `${targetUrl.pathname}${targetUrl.search}`,
          headers: upstreamHeaders
        },
        (upstreamRes) => {
          const chunks = [];
          let respBytes = 0;

          upstreamRes.on('data', (chunk) => {
            respBytes += chunk.length;
            if (respBytes <= MAX_UPSTREAM_JSON_BYTES) {
              chunks.push(chunk);
            }
          });

          upstreamRes.on('end', () => {
            const rawText = Buffer.concat(chunks).toString('utf8');
            let data = {};
            if (rawText) {
              try {
                data = JSON.parse(rawText);
              } catch {
                data = { raw: rawText.slice(0, 500) };
              }
            }
            const status = Number(upstreamRes.statusCode) || 502;
            finishResolve({
              ok: status >= 200 && status < 300,
              status,
              data,
              bytes_streamed: bytesStreamed
            });
          });

          upstreamRes.on('error', (err) => {
            finishReject(
              new CatalogClientError('Error recibiendo respuesta de api.joif.net durante subida OTA.', {
                status: 502,
                code: 'CATALOG_UPLOAD_FAILED',
                details: err?.message || null
              })
            );
          });
        }
      );

      const overallTimer = setTimeout(() => {
        req.unpipe(limiter);
        limiter.destroy();
        upstreamReq.destroy();
        finishReject(
          new CatalogClientError('Tiempo de espera agotado (120s) subiendo el archivo APK.', {
            status: 504,
            code: 'CATALOG_UPLOAD_TIMEOUT'
          })
        );
      }, uploadTimeoutMs);
      if (overallTimer.unref) overallTimer.unref();

      // Stream Transform que mide bytes sin almacenar el archivo en RAM y corta al superar 60 MB
      const limiter = new Transform({
        transform(chunk, _encoding, callback) {
          bytesStreamed += chunk.length;
          if (bytesStreamed > limitBytes) {
            const sizeErr = new CatalogClientError(
              'El archivo APK supera el límite máximo permitido de 60 MB.',
              { status: 413, code: 'APK_TOO_LARGE' }
            );
            req.unpipe(limiter);
            upstreamReq.destroy();
            callback(sizeErr);
            return;
          }
          callback(null, chunk);
        }
      });

      limiter.on('error', (err) => {
        upstreamReq.destroy();
        if (err instanceof CatalogClientError) {
          finishReject(err);
        } else {
          finishReject(
            new CatalogClientError('Error durante el streaming del archivo APK.', {
              status: 500,
              code: 'CATALOG_STREAM_ERROR',
              details: err?.message || null
            })
          );
        }
      });

      upstreamReq.on('error', (err) => {
        if (settled) return;
        req.unpipe(limiter);
        limiter.destroy();
        finishReject(
          new CatalogClientError('Error conectando con api.joif.net para subir APK.', {
            status: 502,
            code: 'CATALOG_UNREACHABLE',
            details: err?.message || null
          })
        );
      });

      req.on('aborted', () => {
        req.unpipe(limiter);
        limiter.destroy();
        upstreamReq.destroy();
        finishReject(
          new CatalogClientError('Subida de APK cancelada por el cliente.', {
            status: 499,
            code: 'UPLOAD_ABORTED'
          })
        );
      });

      req.on('error', (err) => {
        req.unpipe(limiter);
        limiter.destroy();
        upstreamReq.destroy();
        finishReject(
          new CatalogClientError('Error leyendo el stream de subida APK.', {
            status: 400,
            code: 'UPLOAD_READ_ERROR',
            details: err?.message || null
          })
        );
      });

      req.pipe(limiter).pipe(upstreamReq);
    });
  };

  /**
   * Mide estado y latencia real en ms de GET ${CATALOG_API_URL}/api/v1/health
   */
  const checkHealth = async () => {
    const startedAt = Date.now();
    const httpFetch = fetcher || global.fetch;
    const url = `${cleanBaseUrl}/api/v1/health`;

    try {
      const res = await httpFetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(healthTimeoutMs)
      });
      const latencyMs = Math.max(0, Date.now() - startedAt);
      const data = await res.json().catch(() => ({}));
      return {
        ok: Boolean(res.ok),
        status: Number(res.status) || 502,
        latency_ms: latencyMs,
        url: cleanBaseUrl,
        data
      };
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        ok: false,
        status: 0,
        latency_ms: latencyMs,
        url: cleanBaseUrl,
        error: err?.name === 'TimeoutError' ? 'TIMEOUT' : 'UNREACHABLE'
      };
    }
  };

  return {
    baseUrl: cleanBaseUrl,
    keyId,
    maxApkBytes,
    isConfigured,
    requestJson,
    streamApkUpload,
    checkHealth,
    getState: () => requestJson('GET', '/api/v1/admin/state'),
    saveDraft: (payload) => requestJson('PUT', '/api/v1/admin/draft', payload),
    publish: (payload = {}) => requestJson('POST', '/api/v1/admin/publish', payload),
    getHistory: (limit) => {
      const q = limit !== undefined && limit !== null ? `?limit=${encodeURIComponent(String(limit))}` : '';
      return requestJson('GET', `/api/v1/admin/history${q}`);
    },
    rollback: (payload) => requestJson('POST', '/api/v1/admin/rollback', payload)
  };
}

module.exports = {
  createCatalogClient,
  signPortalRequest,
  sha256Hex,
  CatalogClientError,
  DEFAULT_CATALOG_API_URL,
  MAX_APK_BYTES
};
