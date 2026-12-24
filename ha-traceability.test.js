'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const http = require('node:http');

const { createApp } = require('./server');
const { createDatabase } = require('./db');
const { createAuspexClient } = require('./auspex-client');

const TEST_ADMIN_PASS = 'SuperSecureAdmin#2026!';

function makeTestServer(app) {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        server,
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((res) => server.close(res))
      });
    });
  });
}

async function loginAdminWithCookies(baseUrl, password = TEST_ADMIN_PASS) {
  const res = await fetch(`${baseUrl}/api/admin/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password })
  });
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const jar = {};
  for (const sc of setCookies) {
    const nv = sc.split(';')[0];
    const eq = nv.indexOf('=');
    if (eq > 0) jar[nv.slice(0, eq).trim()] = decodeURIComponent(nv.slice(eq + 1).trim());
  }
  const cookieHeader = Object.entries(jar).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('; ');
  const adminHeaders = {
    'Content-Type': 'application/json',
    ...(cookieHeader ? { Cookie: cookieHeader } : {}),
    ...(jar.joif_csrf ? { 'X-CSRF-Token': jar.joif_csrf } : {})
  };
  return { res, cookieHeader, adminHeaders };
}

test('auspex-client lee headers X-Auspex-* y tolera mocks sin headers', async () => {
  const client = createAuspexClient({
    primaryUrl: 'https://primary.auspex.test',
    standbyUrl: 'https://standby.auspex.test',
    adminSecret: 'test-admin-secret-1234567890',
    fetcher: async (url) => {
      if (url.includes('primary.auspex.test/api/v1/admin/overview')) {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'x-auspex-instance': 'auspex-cl-1',
            'x-auspex-role': 'primary',
            'x-auspex-leader': 'true',
            'x-auspex-epoch': '42'
          }
        });
      }
      // Mock sin headers.get para verificar optional chaining
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true })
      };
    }
  });

  const ov = await client.getOverview();
  assert.equal(ov.ok, true);
  assert.equal(ov.target, 'primary');
  assert.equal(ov.failover, false);
  assert.equal(ov.instance_id, 'auspex-cl-1');
  assert.equal(ov.ha_role, 'primary');
  assert.equal(ov.is_leader, true);
  assert.equal(ov.leader_epoch, 42);

  const noHeaders = await client.listUsers();
  assert.equal(noHeaders.ok, true);
  assert.equal(noHeaders.instance_id, null);
  assert.equal(noHeaders.ha_role, null);
  assert.equal(noHeaders.is_leader, null);
  assert.equal(noHeaders.leader_epoch, null);
});

test('SEC B-04: extractHaHeaders sanitiza x-auspex-instance inválido y probeHealthNode no expone err.message crudo', async () => {
  const client = createAuspexClient({
    primaryUrl: 'https://p.auspex.test',
    standbyUrl: 'https://s.auspex.test',
    adminSecret: 'secret-1234567890',
    fetcher: async (url) => {
      if (url.endsWith('/api/v1/admin/overview')) {
        return {
          ok: true,
          status: 200,
          headers: {
            get: (key) => {
              const map = {
                'x-auspex-instance': 'bad\n[INJECTED] instance with spaces!',
                'x-auspex-epoch': '99'
              };
              return map[String(key).toLowerCase()] ?? null;
            }
          },
          json: async () => ({ ok: true })
        };
      }
      if (url.startsWith('https://p.auspex.test/health')) {
        const err = new Error('connect ECONNREFUSED 10.0.0.42:3000 internal-host');
        err.name = 'TimeoutError';
        throw err;
      }
      if (url.startsWith('https://s.auspex.test/health')) {
        throw new Error('sensitive internal dns failure secret.local');
      }
      return new Response('{}', { status: 502 });
    }
  });

  const ov = await client.getOverview();
  assert.equal(ov.instance_id, null);
  assert.equal(ov.leader_epoch, 99);

  const health = await client.getHaClusterHealth();
  assert.equal(health.primary.ok, false);
  assert.equal(health.primary.error, 'TIMEOUT');
  assert.equal(health.standby.ok, false);
  assert.equal(health.standby.error, 'NETWORK_ERROR');

  const httpErrClient = createAuspexClient({
    primaryUrl: 'https://p.auspex.test',
    adminSecret: 'secret-1234567890',
    fetcher: async () => new Response('fail', { status: 503 })
  });
  const httpErrHealth = await httpErrClient.getHaClusterHealth();
  assert.equal(httpErrHealth.primary.error, 'HTTP_503');
});

test('auspex-client propaga X-Auspex-* en failover a standby', async () => {
  const client = createAuspexClient({
    primaryUrl: 'https://primary.auspex.test',
    standbyUrl: 'https://standby.auspex.test',
    adminSecret: 'test-admin-secret-1234567890',
    fetcher: async (url) => {
      if (url.startsWith('https://primary.auspex.test')) {
        return new Response(JSON.stringify({ error: 'down' }), {
          status: 503,
          headers: {
            'Content-Type': 'application/json',
            'x-auspex-instance': 'auspex-cl-1',
            'x-auspex-epoch': '41'
          }
        });
      }
      return new Response(JSON.stringify({ ok: true, id: 'u1' }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'x-auspex-instance': 'auspex-us-2',
          'x-auspex-role': 'standby',
          'x-auspex-leader': 'true',
          'x-auspex-epoch': '43'
        }
      });
    }
  });

  const res = await client.getOverview();
  assert.equal(res.target, 'standby');
  assert.equal(res.failover, true);
  assert.equal(res.instance_id, 'auspex-us-2');
  assert.equal(res.ha_role, 'standby');
  assert.equal(res.is_leader, true);
  assert.equal(res.leader_epoch, 43);
});

test('getHaClusterHealth() consulta /health sin Authorization, tolera fallos y detecta split_brain_risk', async (t) => {
  await t.test('cluster sano con un único líder', async () => {
    const seen = [];
    const client = createAuspexClient({
      primaryUrl: 'https://p.auspex.test',
      standbyUrl: 'https://s.auspex.test',
      adminSecret: 'secret-never-sent-to-health',
      fetcher: async (url, init) => {
        seen.push({ url, headers: init?.headers || {} });
        if (url.startsWith('https://p.auspex.test')) {
          return new Response(JSON.stringify({ ok: true, instance_id: 'node-p', is_leader: true, leader_epoch: 10 }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, instance_id: 'node-s', is_leader: false, leader_epoch: 10 }), { status: 200 });
      }
    });

    const health = await client.getHaClusterHealth();
    assert.equal(health.ok, true);
    assert.equal(health.split_brain_risk, false);
    assert.equal(health.active_leader, 'node-p');
    assert.equal(health.primary.configured, true);
    assert.equal(health.primary.ok, true);
    assert.equal(health.primary.url_label, 'primary');
    assert.equal(health.primary.error, null);
    assert.equal(health.standby.configured, true);
    assert.equal(health.standby.ok, true);
    assert.equal(health.standby.url_label, 'standby');
    assert.equal(seen.length, 2);
    for (const req of seen) {
      assert.ok(req.url.endsWith('/health'));
      assert.equal(req.headers.Authorization, undefined);
      assert.equal(req.headers.authorization, undefined);
    }
  });

  await t.test('split_brain_risk=true cuando ambos nodos reportan is_leader=true', async () => {
    const client = createAuspexClient({
      primaryUrl: 'https://p.auspex.test',
      standbyUrl: 'https://s.auspex.test',
      adminSecret: 'secret',
      fetcher: async (url) => {
        const isPrimary = url.startsWith('https://p.auspex.test');
        return new Response(
          JSON.stringify({ ok: true, instance_id: isPrimary ? 'node-p' : 'node-s', is_leader: true, leader_epoch: isPrimary ? 10 : 11 }),
          { status: 200 }
        );
      }
    });

    const health = await client.getHaClusterHealth();
    assert.equal(health.ok, true);
    assert.equal(health.split_brain_risk, true);
    assert.equal(health.active_leader, null);
    assert.equal(health.primary.ok, true);
    assert.equal(health.standby.ok, true);
  });

  await t.test('tolera fallo individual y standby no configurado', async () => {
    const client = createAuspexClient({
      primaryUrl: 'https://p.auspex.test',
      standbyUrl: 'https://s.auspex.test',
      adminSecret: 'secret',
      fetcher: async (url) => {
        if (url.startsWith('https://p.auspex.test')) {
          throw new Error('ECONNREFUSED');
        }
        return new Response(JSON.stringify({ ok: true, instance_id: 'node-s', is_leader: true, leader_epoch: 12 }), { status: 200 });
      }
    });

    const health = await client.getHaClusterHealth();
    assert.equal(health.ok, true);
    assert.equal(health.primary.ok, false);
    assert.equal(health.primary.data, null);
    assert.ok(health.primary.error);
    assert.equal(health.standby.ok, true);
    assert.equal(health.split_brain_risk, false);
    assert.equal(health.active_leader, 'node-s');

    const single = createAuspexClient({
      primaryUrl: 'https://p.auspex.test',
      adminSecret: 'secret',
      fetcher: async () => new Response(JSON.stringify({ ok: true, instance_id: 'solo', is_leader: true }), { status: 200 })
    });
    const singleHealth = await single.getHaClusterHealth();
    assert.equal(singleHealth.standby.configured, false);
    assert.equal(singleHealth.standby.ok, false);
    assert.equal(singleHealth.standby.data, null);
    assert.equal(singleHealth.active_leader, 'solo');
  });
});

test('server.js: overview HA, /api/admin/auspex/ha-health protegido por requireAdmin y sufijo en auditLog', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-ha-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');
  const database = createDatabase({ dbPath, adminPassword: TEST_ADMIN_PASS });
  await database.ready;

  let shouldFailover = false;
  let throwHaHealth = false;

  const mockAuspexFetcher = async (url) => {
    if (url.endsWith('/health')) {
      if (throwHaHealth) throw new Error('boom');
      if (url.startsWith('https://primary.auspex.test')) {
        return new Response(JSON.stringify({ ok: true, instance_id: 'auspex-a', is_leader: true, leader_epoch: 7 }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true, instance_id: 'auspex-b', is_leader: false, leader_epoch: 7 }), { status: 200 });
    }
    if (shouldFailover && url.startsWith('https://primary.auspex.test')) {
      return new Response(JSON.stringify({ error: 'standby' }), { status: 503 });
    }
    const headers = url.startsWith('https://standby.auspex.test')
      ? { 'Content-Type': 'application/json', 'x-auspex-instance': 'auspex-b', 'x-auspex-role': 'standby', 'x-auspex-leader': 'true', 'x-auspex-epoch': '8' }
      : { 'Content-Type': 'application/json', 'x-auspex-instance': 'auspex-a', 'x-auspex-role': 'primary', 'x-auspex-leader': 'true', 'x-auspex-epoch': '7' };

    return new Response(
      JSON.stringify({
        ok: true,
        subscription_id: 'sub_vip_1',
        binding_version: 2,
        activation_code: 'SECRET-CODE-9999',
        commercial_capacity: { vip_fleet_capacity: 100, vip_safe_sell_limit: 80, vip_sold_slots: 10 }
      }),
      { status: 200, headers }
    );
  };

  const auspexClient = createAuspexClient({
    primaryUrl: 'https://primary.auspex.test',
    standbyUrl: 'https://standby.auspex.test',
    adminSecret: 'admin-secret-for-test-123456',
    fetcher: mockAuspexFetcher
  });

  const appBundle = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient,
    autoStartTelegram: false
  });
  const srv = await makeTestServer(appBundle.app);

  try {
    // 1. ha-health exige requireAdmin
    const unauth = await fetch(`${srv.url}/api/admin/auspex/ha-health`);
    assert.equal(unauth.status, 401);

    const admin = await loginAdminWithCookies(srv.url);
    assert.equal(admin.res.status, 200);

    // 2. ha-health 200 autenticado
    const haRes = await fetch(`${srv.url}/api/admin/auspex/ha-health`, {
      headers: { Cookie: admin.cookieHeader }
    });
    assert.equal(haRes.status, 200);
    const haJson = await haRes.json();
    assert.equal(haJson.ok, true);
    assert.equal(haJson.active_leader, 'auspex-a');
    assert.equal(haJson.split_brain_risk, false);

    // 3. overview incluye auspex_instance y auspex_leader_epoch
    const ovRes = await fetch(`${srv.url}/api/admin/auspex/overview`, {
      headers: { Cookie: admin.cookieHeader }
    });
    assert.equal(ovRes.status, 200);
    const ovJson = await ovRes.json();
    assert.equal(ovJson.auspex_instance, 'auspex-a');
    assert.equal(ovJson.auspex_leader_epoch, 7);
    assert.equal(ovJson.auspex_failover, false);

    // 4. Las 6 mutaciones críticas registran sufijo [nodo=..., ep=...] y [FAILOVER] sin exponer secretos
    const secretPassword = 'UltraSecretPassword#99';

    // AUSPEX_USER_CREATED (primary, ep=7)
    let r = await fetch(`${srv.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ username: 'userha1', password: secretPassword, tier: 'VIP', days: 30 })
    });
    assert.equal(r.status, 200);

    // Activar failover -> standby auspex-b, ep=8
    shouldFailover = true;

    // AUSPEX_VIP_SEATS_CREATED
    r = await fetch(`${srv.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ auth_mode: 'VIP_SEAT', seats_count: 1, tier: 'VIP', days: 30 })
    });
    assert.equal(r.status, 200);

    // AUSPEX_SUBSCRIPTION_RENEW
    r = await fetch(`${srv.url}/api/admin/auspex/subscriptions/sub_vip_1/renew`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ days: 30 })
    });
    assert.equal(r.status, 200);

    // AUSPEX_USER_DELETED
    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1?mode=soft`, {
      method: 'DELETE',
      headers: admin.adminHeaders
    });
    assert.equal(r.status, 200);

    // AUSPEX_USER_BINDING_RESET
    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1/reset-binding`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({})
    });
    assert.equal(r.status, 200);

    // AUSPEX_USER_CODE_REISSUED
    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1/reissue-code`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({})
    });
    assert.equal(r.status, 200);

    // QA #10: resto de mutaciones (proxyUserAction, servers, batch, ban, transfer, publish-catalog)
    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1/kick`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({})
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/servers`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ server_id: 'vps-ha-1', tier: 'VIP', host: 'ha1.joif.net', max_capacity: 100, catalog_cfg: {} })
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/servers/vps-ha-1/drain`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ drain_in_hours: 12 })
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/servers/vps-ha-1`, {
      method: 'DELETE',
      headers: admin.adminHeaders
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/users/batch`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ action: 'kick', user_ids: ['usr_1'] })
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1/ban`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ reason: 'test' })
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/users/usr_1/transfer`, {
      method: 'POST',
      headers: admin.adminHeaders,
      body: JSON.stringify({ new_hwid: 'HWID-NEW-12345' })
    });
    assert.equal(r.status, 200);

    r = await fetch(`${srv.url}/api/admin/auspex/publish-catalog`, {
      method: 'POST',
      headers: admin.adminHeaders
    });
    assert.equal(r.status, 200);

    const entries = appBundle.auditLog.getRecent(50);
    const findAction = (action) => entries.find((e) => e.action === action);

    const created = findAction('AUSPEX_USER_CREATED');
    assert.ok(created && created.summary.includes('[nodo=auspex-a, ep=7]'));
    assert.ok(!created.summary.includes('[FAILOVER]'));
    assert.ok(!created.summary.includes(secretPassword));
    assert.ok(!created.summary.includes('SECRET-CODE-9999'));

    for (const action of [
      'AUSPEX_VIP_SEATS_CREATED',
      'AUSPEX_SUBSCRIPTION_RENEW',
      'AUSPEX_USER_DELETED',
      'AUSPEX_USER_BINDING_RESET',
      'AUSPEX_USER_CODE_REISSUED',
      'AUSPEX_USER_KICKED',
      'AUSPEX_SERVER_CREATED',
      'AUSPEX_SERVER_DRAINED',
      'AUSPEX_SERVER_DELETED',
      'AUSPEX_USERS_BATCH',
      'AUSPEX_USER_BANNED',
      'AUSPEX_USER_TRANSFERRED',
      'AUSPEX_CATALOG_PUBLISHED'
    ]) {
      const entry = findAction(action);
      assert.ok(entry, `Falta entrada de auditoría para ${action}`);
      const suffix = '[nodo=auspex-b, ep=8] [FAILOVER]';
      assert.ok(entry.summary.includes(suffix), `Sufijo inesperado en ${action}: ${entry.summary}`);
      assert.equal(entry.summary.indexOf(suffix), entry.summary.lastIndexOf(suffix), `Sufijo duplicado en ${action}: ${entry.summary}`);
      assert.ok(!entry.summary.includes('SECRET-CODE-9999'));
      assert.ok(!entry.summary.includes(secretPassword));
    }

    // 5. Si getHaClusterHealth lanza, /api/admin/auspex/ha-health delega en handleAuspexError
    const origGetHa = appBundle.auspexClient.getHaClusterHealth;
    appBundle.auspexClient.getHaClusterHealth = async () => {
      throw Object.assign(new Error('nope'), { code: 'AUSPEX_UNREACHABLE', status: 503 });
    };
    const errRes = await fetch(`${srv.url}/api/admin/auspex/ha-health`, {
      headers: { Cookie: admin.cookieHeader }
    });
    assert.equal(errRes.status, 503);
    const errJson = await errRes.json();
    assert.equal(errJson.code, 'AUSPEX_UNREACHABLE');
    appBundle.auspexClient.getHaClusterHealth = origGetHa;
  } finally {
    await appBundle.auditLog.flush();
    appBundle.closeResources();
    await srv.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
