'use strict';

/**
 * Cliente HTTP dedicado hacia Auspex Sync (Primario + Failover automático a Standby)
 */

const SAFE_SERVER_ID_RE = /^(?!\.{1,2}$)(?!.*\.\.)[a-zA-Z0-9._-]{2,64}$/;
const SAFE_ENTITY_ID_RE = /^(?!\.{1,2}$)(?!.*\.\.)[a-zA-Z0-9._:-]{1,128}$/;

class AuspexError extends Error {
  constructor(message, { status = 503, code = 'AUSPEX_ERROR', details = null } = {}) {
    super(message);
    this.name = 'AuspexError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function assertSafeId(value, regex, label) {
  if (typeof value !== 'string' || !regex.test(value)) {
    throw new AuspexError(`${label} inválido.`, {
      status: 400,
      code: 'FIELD_INVALID'
    });
  }
  return value;
}

function createAuspexClient({
  primaryUrl,
  standbyUrl,
  adminSecret,
  fetcher,
  timeoutMs = 8000
} = {}) {
  const cleanPrimary = typeof primaryUrl === 'string' ? primaryUrl.trim().replace(/\/+$/, '') : '';
  const cleanStandby = typeof standbyUrl === 'string' ? standbyUrl.trim().replace(/\/+$/, '') : '';
  const secret = typeof adminSecret === 'string' ? adminSecret.trim() : '';
  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : 8000;

  const isConfigured = () => Boolean(cleanPrimary && secret);

  const buildUrl = (baseUrl, endpointPath, query) => {
    const normalizedPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
    const url = new URL(`${baseUrl}${normalizedPath}`);
    if (query && typeof query === 'object') {
      for (const [key, val] of Object.entries(query)) {
        if (val !== undefined && val !== null && val !== '') {
          url.searchParams.set(key, String(val));
        }
      }
    }
    return url.toString();
  };

  const executeSingle = async (baseUrl, method, endpointPath, { body, query, headers: extraHeaders, cancelOn503 = false } = {}) => {
    const httpFetch = fetcher || global.fetch;
    const headers = {
      Authorization: `Bearer ${secret}`,
      Accept: 'application/json',
      ...(extraHeaders || {})
    };
    const fetchOpts = {
      method,
      headers,
      signal: AbortSignal.timeout(effectiveTimeout)
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      fetchOpts.body = JSON.stringify(body);
    }

    const res = await httpFetch(buildUrl(baseUrl, endpointPath, query), fetchOpts);
    const FAILOVER_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);
    if (FAILOVER_STATUSES.has(res.status) && cancelOn503) {
      await res.body?.cancel?.().catch(() => {});
      return { status: res.status, ok: false, data: {} };
    }
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data };
  };

  const FAILOVER_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);

  const request = async (method, endpointPath, { body, query, headers } = {}) => {
    if (!isConfigured()) {
      throw new AuspexError('Auspex Sync no está configurado (falta primaryUrl o adminSecret).', {
        status: 503,
        code: 'AUSPEX_NOT_CONFIGURED'
      });
    }

    const hasStandby = Boolean(cleanStandby && cleanStandby !== cleanPrimary);
    let primaryErr = null;
    let primaryResult = null;

    try {
      primaryResult = await executeSingle(cleanPrimary, method, endpointPath, {
        body,
        query,
        headers,
        cancelOn503: hasStandby
      });
      if (!FAILOVER_STATUSES.has(primaryResult.status)) {
        return { ...primaryResult, target: 'primary', failover: false };
      }
    } catch (err) {
      primaryErr = err;
    }

    // Failover automático a standbyUrl cuando primario responde 502/503/504/52x/530 o falla por red/timeout
    if (hasStandby) {
      try {
        const standbyResult = await executeSingle(cleanStandby, method, endpointPath, { body, query, headers });
        return { ...standbyResult, target: 'standby', failover: true };
      } catch (standbyErr) {
        throw new AuspexError('No se pudo conectar con Auspex Sync (primario y standby).', {
          status: 503,
          code: 'AUSPEX_UNREACHABLE',
          details: standbyErr.message
        });
      }
    }

    if (primaryResult) {
      return { ...primaryResult, target: 'primary', failover: false };
    }

    throw new AuspexError('No se pudo conectar con Auspex Sync.', {
      status: 503,
      code: 'AUSPEX_UNREACHABLE',
      details: primaryErr ? primaryErr.message : null
    });
  };

  return {
    isConfigured,
    request,
    getOverview: () => request('GET', '/api/v1/admin/overview'),
    createServer: (payload) => request('POST', '/api/v1/admin/servers', { body: payload }),
    drainServer: async (serverId, payload) => {
      const safeId = assertSafeId(serverId, SAFE_SERVER_ID_RE, 'serverId');
      return request('POST', `/api/v1/admin/servers/${encodeURIComponent(safeId)}/drain`, { body: payload });
    },
    updateServer: async (serverId, payload) => {
      const safeId = assertSafeId(serverId, SAFE_SERVER_ID_RE, 'serverId');
      return request('POST', `/api/v1/admin/servers/${encodeURIComponent(safeId)}/update`, { body: payload });
    },
    deleteServer: async (serverId) => {
      const safeId = assertSafeId(serverId, SAFE_SERVER_ID_RE, 'serverId');
      return request('DELETE', `/api/v1/admin/servers/${encodeURIComponent(safeId)}`);
    },
    listUsers: (query = {}) => request('GET', '/api/v1/admin/users', { query }),
    createUser: (payload) => request('POST', '/api/v1/admin/users', { body: payload }),
    renewSubscription: async (subId, payload) => {
      const safeId = assertSafeId(subId, SAFE_ENTITY_ID_RE, 'subId');
      const idemKey = payload?.idempotency_key || payload?.order_id;
      const headers = idemKey ? { 'X-Idempotency-Key': String(idemKey).trim() } : undefined;
      return request('POST', `/api/v1/admin/subscriptions/${encodeURIComponent(safeId)}/renew`, { body: payload, headers });
    },
    banUser: async (userId, payload = {}) => {
      const safeId = assertSafeId(userId, SAFE_ENTITY_ID_RE, 'userId');
      return request('POST', `/api/v1/admin/users/${encodeURIComponent(safeId)}/ban`, { body: payload });
    },
    resetBindingUser: async (userId, payload = {}) => {
      const safeId = assertSafeId(userId, SAFE_ENTITY_ID_RE, 'userId');
      return request('POST', `/api/v1/admin/users/${encodeURIComponent(safeId)}/reset-binding`, { body: payload });
    },
    transferUser: async (userId, payload = {}) => {
      const safeId = assertSafeId(userId, SAFE_ENTITY_ID_RE, 'userId');
      return request('POST', `/api/v1/admin/users/${encodeURIComponent(safeId)}/transfer`, { body: payload });
    },
    updateSettings: (payload) => request('PATCH', '/api/v1/admin/settings', { body: payload }),
    backupNow: (payload = {}) => request('POST', '/api/v1/admin/backup-now', { body: payload })
  };
}

module.exports = {
  createAuspexClient,
  AuspexError
};
