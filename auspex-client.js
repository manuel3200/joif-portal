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

const SAFE_INSTANCE_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;

  const extractHaHeaders = (res) => {
    const rawInstance = res?.headers?.get?.('x-auspex-instance');
    const rawRole = res?.headers?.get?.('x-auspex-role');
    const rawLeader = res?.headers?.get?.('x-auspex-leader');
    const rawEpoch = res?.headers?.get?.('x-auspex-epoch');

    const trimmedInstance = typeof rawInstance === 'string' ? rawInstance.trim() : '';
    const instance_id = SAFE_INSTANCE_ID_RE.test(trimmedInstance) ? trimmedInstance : null;
    const ha_role = typeof rawRole === 'string' && rawRole.trim() ? rawRole.trim() : null;

    let is_leader = null;
    if (typeof rawLeader === 'string') {
      const normalized = rawLeader.trim().toLowerCase();
      if (normalized === 'true' || normalized === '1') is_leader = true;
      else if (normalized === 'false' || normalized === '0') is_leader = false;
    }

    let leader_epoch = null;
    if (rawEpoch !== null && rawEpoch !== undefined && String(rawEpoch).trim() !== '') {
      const parsedEpoch = Number(rawEpoch);
      if (Number.isFinite(parsedEpoch)) {
        leader_epoch = parsedEpoch;
      }
    }

    return { instance_id, ha_role, is_leader, leader_epoch };
  };

  const executeSingle = async (baseUrl, method, endpointPath, { body, query, headers: extraHeaders, cancelOn503 = false, authBearer } = {}) => {
    const httpFetch = fetcher || global.fetch;
    const headers = {
      Authorization: `Bearer ${authBearer || secret}`,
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
    const haMeta = extractHaHeaders(res);
    const FAILOVER_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);
    if (FAILOVER_STATUSES.has(res.status) && cancelOn503) {
      await res.body?.cancel?.().catch(() => {});
      return { status: res.status, ok: false, data: {}, ...haMeta };
    }
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data, ...haMeta };
  };

  const FAILOVER_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);

  const requestWithAuth = async (method, endpointPath, { body, query, headers, authBearer, requireSecret = true } = {}) => {
    if (!cleanPrimary || (requireSecret && !secret)) {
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
        authBearer,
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
        const standbyResult = await executeSingle(cleanStandby, method, endpointPath, { body, query, headers, authBearer });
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

  const request = (method, endpointPath, opts = {}) => requestWithAuth(method, endpointPath, opts);

  const resellerV2Request = (resellerApiKey, method, endpointPath, opts = {}) => {
    const bearer = typeof resellerApiKey === 'string' ? resellerApiKey.trim() : '';
    if (!bearer) {
      throw new AuspexError('Falta credencial de revendedor para Auspex Sync.', {
        status: 503,
        code: 'RESELLER_KEY_MISSING'
      });
    }
    return requestWithAuth(method, endpointPath, { ...opts, authBearer: bearer, requireSecret: false });
  };

  const userRequest = (method, userId, suffix = '', options = {}) => {
    const safeId = assertSafeId(userId, SAFE_ENTITY_ID_RE, 'userId');
    return request(method, `/api/v1/admin/users/${encodeURIComponent(safeId)}${suffix}`, options);
  };

  const probeHealthNode = async (urlLabel, baseUrl) => {
    if (!baseUrl) {
      return {
        node: { url_label: urlLabel, configured: false, ok: false, data: null, error: null },
        haMeta: { instance_id: null, ha_role: null, is_leader: null, leader_epoch: null }
      };
    }
    const httpFetch = fetcher || global.fetch;
    try {
      const res = await httpFetch(buildUrl(baseUrl, '/health'), {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(3000)
      });
      const haMeta = extractHaHeaders(res);
      const data = await res.json().catch(() => null);
      const normalizedData = data && typeof data === 'object' ? data : null;
      if (!res.ok) {
        return {
          node: { url_label: urlLabel, configured: true, ok: false, data: normalizedData, error: `HTTP_${res.status}` },
          haMeta
        };
      }
      return {
        node: { url_label: urlLabel, configured: true, ok: true, data: normalizedData || {}, error: null },
        haMeta
      };
    } catch (err) {
      const safeError = (err?.name === 'TimeoutError' || err?.name === 'AbortError')
        ? 'TIMEOUT'
        : 'NETWORK_ERROR';
      return {
        node: { url_label: urlLabel, configured: true, ok: false, data: null, error: safeError },
        haMeta: { instance_id: null, ha_role: null, is_leader: null, leader_epoch: null }
      };
    }
  };

  const getHaClusterHealth = async () => {
    const standbyTarget = cleanStandby && cleanStandby !== cleanPrimary ? cleanStandby : '';
    const [primaryProbe, standbyProbe] = await Promise.all([
      probeHealthNode('primary', cleanPrimary),
      probeHealthNode('standby', standbyTarget)
    ]);

    const isNodeLeader = (probe) => {
      if (!probe.node.ok) return false;
      if (typeof probe.node.data?.is_leader === 'boolean') return probe.node.data.is_leader;
      return probe.haMeta.is_leader === true;
    };

    const getNodeInstanceId = (probe) => {
      const dataId = typeof probe.node.data?.instance_id === 'string' ? probe.node.data.instance_id.trim() : '';
      if (SAFE_INSTANCE_ID_RE.test(dataId)) return dataId;
      return probe.haMeta.instance_id || probe.node.url_label;
    };

    const leaders = [];
    if (isNodeLeader(primaryProbe)) leaders.push(getNodeInstanceId(primaryProbe));
    if (isNodeLeader(standbyProbe)) leaders.push(getNodeInstanceId(standbyProbe));

    const split_brain_risk = leaders.length > 1;
    const active_leader = leaders.length === 1 ? leaders[0] : null;

    return {
      ok: true,
      primary: primaryProbe.node,
      standby: standbyProbe.node,
      split_brain_risk,
      active_leader
    };
  };

  return {
    isConfigured,
    request,
    getHaClusterHealth,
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
    batchUsers: (payload) => request('POST', '/api/v1/admin/users/batch', { body: payload }),
    getUser: async (userId) => userRequest('GET', userId),
    getUserLive: async (userId) => userRequest('GET', userId, '/live'),
    getUserTimeline: async (userId) => userRequest('GET', userId, '/timeline'),
    patchUser: async (userId, payload = {}) => userRequest('PATCH', userId, '', { body: payload }),
    renewSubscription: async (subId, payload) => {
      const safeId = assertSafeId(subId, SAFE_ENTITY_ID_RE, 'subId');
      const idemKey = payload?.idempotency_key || payload?.order_id;
      const headers = idemKey ? { 'X-Idempotency-Key': String(idemKey).trim() } : undefined;
      return request('POST', `/api/v1/admin/subscriptions/${encodeURIComponent(safeId)}/renew`, { body: payload, headers });
    },
    banUser: async (userId, payload = {}) => userRequest('POST', userId, '/ban', { body: payload }),
    unbanUser: async (userId, payload = {}) => userRequest('POST', userId, '/unban', { body: payload }),
    suspendUser: async (userId, payload = {}) => userRequest('POST', userId, '/suspend', { body: payload }),
    unsuspendUser: async (userId, payload = {}) => userRequest('POST', userId, '/unsuspend', { body: payload }),
    deleteUser: async (userId, { mode = 'soft', confirm_username } = {}) => {
      const body = confirm_username !== undefined ? { confirm_username } : undefined;
      return userRequest('DELETE', userId, '', { query: { mode }, body });
    },
    restoreUser: async (userId, payload = {}) => userRequest('POST', userId, '/restore', { body: payload }),
    resetUserUsage: async (userId, payload = {}) => userRequest('POST', userId, '/reset-usage', { body: payload }),
    kickUser: async (userId, payload = {}) => userRequest('POST', userId, '/kick', { body: payload }),
    changeUserPassword: async (userId, payload = {}) => userRequest('POST', userId, '/change-password', { body: payload }),
    reissueUserCode: async (userId, payload = {}) => userRequest('POST', userId, '/reissue-code', { body: payload }),
    convertUserTier: async (userId, payload = {}) => userRequest('POST', userId, '/convert-tier', { body: payload }),
    resetBindingUser: async (userId, payload = {}) => userRequest('POST', userId, '/reset-binding', { body: payload }),
    transferUser: async (userId, payload = {}) => userRequest('POST', userId, '/transfer', { body: payload }),
    updateSettings: (payload) => request('PATCH', '/api/v1/admin/settings', { body: payload }),
    backupNow: (payload = {}) => request('POST', '/api/v1/admin/backup-now', { body: payload }),
    createReseller: (payload) => request('POST', '/api/v1/admin/resellers', { body: payload }),
    getReseller: async (resellerId) => {
      const safeId = assertSafeId(resellerId, SAFE_ENTITY_ID_RE, 'resellerId');
      return request('GET', `/api/v1/admin/resellers/${encodeURIComponent(safeId)}`);
    },
    topupReseller: async (resellerId, payload = {}) => {
      const safeId = assertSafeId(resellerId, SAFE_ENTITY_ID_RE, 'resellerId');
      const idemKey = payload?.idempotency_key;
      const headers = idemKey ? { 'X-Idempotency-Key': String(idemKey).trim() } : undefined;
      return request('POST', `/api/v1/admin/resellers/${encodeURIComponent(safeId)}/topup`, { body: payload, headers });
    },
    issueResellerApiKey: async (resellerId, payload = {}) => {
      const safeId = assertSafeId(resellerId, SAFE_ENTITY_ID_RE, 'resellerId');
      return request('POST', `/api/v1/admin/resellers/${encodeURIComponent(safeId)}/api-keys`, { body: payload });
    },
    resellerV2Request
  };
}

module.exports = {
  createAuspexClient,
  AuspexError
};
