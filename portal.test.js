'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const http = require('node:http');

const { createApp, getClientIpFromRequest, isTrustedProxyIp, computeTrafficLight, buildAuspexSyncSummary, ADMIN_SESSION_TTL_MS } = require('./server');
const { createDatabase } = require('./db');
const { createAuspexClient } = require('./auspex-client');
const { createCatalogClient, signPortalRequest, sha256Hex, MAX_APK_BYTES } = require('./catalog-client');
const { createAuditLog, redactSecrets } = require('./audit-log');
const { resolveAndValidateEdgeUrl, checkEdgeHealth } = require('./server-client');

const TEST_ADMIN_PASS = 'SuperSecureAdmin#2026!';
const TEST_WEBHOOK_SECRET = 'chytapay_whsec_0123456789abcdef0123456789abcdef';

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

function signChytapay(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

async function loginAdminWithCookies(baseUrl, password = TEST_ADMIN_PASS, extraHeaders = {}) {
  const res = await fetch(`${baseUrl}/api/admin/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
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
  const data = await res.json().catch(() => ({}));
  const adminHeaders = {
    'Content-Type': 'application/json',
    ...(cookieHeader ? { Cookie: cookieHeader } : {}),
    ...(jar.joif_csrf ? { 'X-CSRF-Token': jar.joif_csrf } : {})
  };
  return { res, data, jar, setCookies, cookieHeader, adminHeaders };
}

test('Central Portal - Public API, Security Hardening & Reseller Flow', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-test-'));
  const dbPath = path.join(tmpDir, 'test-portal.sqlite');
  const database = createDatabase({ dbPath, adminPassword: TEST_ADMIN_PASS });
  await database.ready;

  await database.query(`
    INSERT INTO servers (
      id, name, country_code, country_name, flag, domain, ip,
      ssh_port, proxy_port, ssl_port, udpgw_port, api_url, api_secret,
      payload_template, daily_limit, is_active
    ) VALUES (
      'usa-01', 'USA Premium #1', 'US', 'Estados Unidos', '🇺🇸',
      'usa.joif.net', '193.122.239.14', 22, 80, 443, 7300,
      'http://193.122.239.14:3000', 'joif2026', '', 50, 1
    )
  `);

  const originalFetch = global.fetch;
  let mockEdgeCreatedAccounts = [];

  global.fetch = async (url, options = {}) => {
    if (
      typeof url === 'string' &&
      (url.includes('193.122.239.14') || url.includes('161.153.217.69') || url.includes('/api/users') || url.endsWith('/check'))
    ) {
      if (url.includes('/api/users')) {
        const body = JSON.parse(options.body || '{}');
        mockEdgeCreatedAccounts.push(body);
        return {
          ok: true,
          status: 201,
          json: async () => ({ message: 'Usuario creado con éxito', id: 99 })
        };
      }
      if (url.includes('/check')) {
        return {
          ok: true,
          status: 200,
          json: async () => ['user1', 'user2']
        };
      }
    }
    return originalFetch(url, options);
  };

  const { app, telegramService, closeResources } = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    trustProxy: true,
    autoStartTelegram: false
  });
  const serverHandle = await makeTestServer(app);

  t.after(async () => {
    global.fetch = originalFetch;
    closeResources();
    await serverHandle.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. GET /health retorna status ok para Portainer y CloudFront', async () => {
    const res = await fetch(`${serverHandle.url}/health`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, 'ok');
    assert.ok(typeof data.uptime === 'number');
  });

  await t.test('2. GET /api/public/servers retorna lista de servidores y headers No-Cache', async () => {
    const res = await fetch(`${serverHandle.url}/api/public/servers`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('cache-control') || '', /no-store/);
    const data = await res.json();
    assert.equal(data.success, true);
    assert.ok(Array.isArray(data.servers));
    const usa = data.servers.find((s) => s.id === 'usa-01');
    assert.ok(usa);
    assert.equal(usa.domain, 'usa.joif.net');
    assert.equal(usa.slots_remaining, 50);
  });

  await t.test('3. GET /api/public/captcha entrega pregunta matemática, challengeId y firma HMAC', async () => {
    const res = await fetch(`${serverHandle.url}/api/public/captcha`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.question.includes('¿Cuánto es'));
    assert.ok(typeof data.challengeId === 'string' && data.challengeId.length === 32);
    assert.ok(typeof data.signature === 'string' && data.signature.length === 64);
  });

  await t.test('4. POST /api/public/create-account rechaza captcha erróneo', async () => {
    const res = await fetch(`${serverHandle.url}/api/public/create-account`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.10' },
      body: JSON.stringify({
        serverId: 'usa-01',
        username: 'juan123',
        password: 'password123',
        captchaAnswer: '999',
        captchaToken: 'invalid_token'
      })
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.match(data.error, /Respuesta de verificación incorrecta/);
  });

  await t.test('5. POST /api/public/create-account crea cuenta por 2 días y bloquea replay en caché', async () => {
    const capRes = await fetch(`${serverHandle.url}/api/public/captcha`);
    const capData = await capRes.json();
    const addMatch = capData.question.match(/(\d+)\s*\+\s*(\d+)/);
    const subMatch = capData.question.match(/(\d+)\s*-\s*(\d+)/);
    const answer = addMatch ? Number(addMatch[1]) + Number(addMatch[2]) : Number(subMatch[1]) - Number(subMatch[2]);

    const res = await fetch(`${serverHandle.url}/api/public/create-account`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '200.50.10.1'
      },
      body: JSON.stringify({
        serverId: 'usa-01',
        username: 'testuser1',
        password: 'mypassword123',
        captchaAnswer: answer,
        challengeId: capData.challengeId,
        expiresAt: capData.expiresAt,
        signature: capData.signature
      })
    });

    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.success, true);
    assert.equal(data.account.username, 'testuser1');
    assert.equal(data.account.duration_days, 2);
    assert.equal(mockEdgeCreatedAccounts.length, 1);

    const replayRes = await fetch(`${serverHandle.url}/api/public/create-account`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '200.50.10.2'
      },
      body: JSON.stringify({
        serverId: 'usa-01',
        username: 'testreplay',
        password: 'password123',
        captchaAnswer: answer,
        challengeId: capData.challengeId,
        expiresAt: capData.expiresAt,
        signature: capData.signature
      })
    });
    assert.equal(replayRes.status, 400);
  });

  await t.test('6. Rate Limiting bloquea más de 2 cuentas por IP al día con Retry-After', async () => {
    const createWithIp = async (ip, user) => {
      const capRes = await fetch(`${serverHandle.url}/api/public/captcha`);
      const capData = await capRes.json();
      const addMatch = capData.question.match(/(\d+)\s*\+\s*(\d+)/);
      const subMatch = capData.question.match(/(\d+)\s*-\s*(\d+)/);
      const answer = addMatch ? Number(addMatch[1]) + Number(addMatch[2]) : Number(subMatch[1]) - Number(subMatch[2]);

      return fetch(`${serverHandle.url}/api/public/create-account`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': ip
        },
        body: JSON.stringify({
          serverId: 'usa-01',
          username: user,
          password: 'password123',
          captchaAnswer: answer,
          challengeId: capData.challengeId,
          expiresAt: capData.expiresAt,
          signature: capData.signature
        })
      });
    };

    const res2 = await createWithIp('200.50.10.1', 'testuser2');
    assert.equal(res2.status, 201);

    const res3 = await createWithIp('200.50.10.1', 'testuser3');
    assert.equal(res3.status, 429);
    assert.ok(res3.headers.get('retry-after'), 'Debe incluir header Retry-After en 429');
    const data3 = await res3.json();
    assert.match(data3.error, /límite máximo de 2 cuentas/);
  });

  await t.test('7. Seguridad Admin: rechaza Admin12345!, valida scrypt, JWT persistente >= 32 bytes y bloquea tokens falsificados', async () => {
    // 1. Contraseña hardcodeada legacy 'Admin12345!' debe ser rechazada
    const legacyRes = await fetch(`${serverHandle.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.50' },
      body: JSON.stringify({ password: 'Admin12345!' })
    });
    assert.equal(legacyRes.status, 401);

    // 2. Verificar que en DB se guardó hash scrypt y JWT_SECRET >= 32 bytes (64 hex chars)
    const hashRow = await database.query("SELECT value FROM admin_config WHERE key = 'admin_password_hash'");
    assert.equal(hashRow.rowCount, 1);
    assert.ok(hashRow.rows[0].value.startsWith('scrypt$'));

    const legacyPassRow = await database.query("SELECT value FROM admin_config WHERE key = 'admin_password'");
    assert.equal(legacyPassRow.rowCount, 0, 'No debe existir admin_password en texto plano');

    const jwtRow = await database.query("SELECT value FROM admin_config WHERE key = 'jwt_secret'");
    assert.equal(jwtRow.rowCount, 1);
    assert.ok(Buffer.byteLength(jwtRow.rows[0].value, 'utf8') >= 32, 'JWT_SECRET debe medir >= 32 bytes');
    assert.equal(jwtRow.rows[0].value.length, 64, 'JWT_SECRET autogenerado debe tener 64 hex chars');

    // 3. Login correcto con contraseña configurada -> emite cookies HttpOnly + CSRF (no expone JWT en JSON)
    const loginSession = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS, { 'CF-Connecting-IP': '198.51.100.51' });
    const loginRes = loginSession.res;
    assert.equal(loginRes.status, 200);
    const loginData = loginSession.data;
    assert.equal(loginData.token, undefined, 'JWT no debe exponerse en body JSON');
    assert.ok(loginSession.jar.joif_admin_session, 'Cookie HttpOnly de sesión admin debe emitirse');
    assert.ok(loginSession.jar.joif_csrf, 'Cookie CSRF debe emitirse');
    const sessionCookieLine = loginSession.setCookies.find((c) => c.startsWith('joif_admin_session='));
    assert.ok(/HttpOnly/i.test(sessionCookieLine) && /SameSite=Strict/i.test(sessionCookieLine));

    // 4. GET /api/admin/settings con cookie válida no filtra admin_password_hash ni jwt_secret
    const settingsRes = await fetch(`${serverHandle.url}/api/admin/settings`, {
      headers: loginSession.adminHeaders
    });
    assert.equal(settingsRes.status, 200);
    const settingsData = await settingsRes.json();
    assert.equal(settingsData.configs.admin_password_hash, undefined);
    assert.equal(settingsData.configs.jwt_secret, undefined);

    // 5. Agregar servidor con cookie HttpOnly + X-CSRF-Token válidos
    const addRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      method: 'POST',
      headers: loginSession.adminHeaders,
      body: JSON.stringify({
        id: 'cl-01',
        name: 'Chile Santiago 01',
        country_code: 'CL',
        country_name: 'Chile',
        flag: '🇨🇱',
        domain: 'chile.juanconnect.online',
        ip: '161.153.217.69',
        ssh_port: 22,
        proxy_port: 80,
        api_url: 'https://chile.juanconnect.online',
        daily_limit: 30
      })
    });
    assert.equal(addRes.status, 201);

    // 6. Token falsificado sin firma o firma alterada -> 401
    const fakeToken = Buffer.from(JSON.stringify({ role: 'admin', exp: Date.now() + 86400000 })).toString('base64url');
    const fakeRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { Authorization: `Bearer ${fakeToken}` }
    });
    assert.equal(fakeRes.status, 401);

    const tamperedToken = `${loginSession.jar.joif_admin_session.split('.')[0]}.firmainvalida123`;
    const tamperedRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { Authorization: `Bearer ${tamperedToken}` }
    });
    assert.equal(tamperedRes.status, 401);

    // 7. Verificar persistencia de JWT tras reinicio de createApp sobre la misma DB
    const secondInstance = createApp({ database, autoStartTelegram: false });
    const secondServer = await makeTestServer(secondInstance.app);
    try {
      const persistedRes = await fetch(`${secondServer.url}/api/admin/servers`, {
        headers: { Cookie: loginSession.cookieHeader }
      });
      assert.equal(persistedRes.status, 200, 'La cookie JWT debe seguir siendo válida tras reiniciar la app');
    } finally {
      secondInstance.closeResources();
      await secondServer.close();
    }
  });

  await t.test('8. Separación estricta requireAdmin vs requireResellerAuth (joif_live_* bloqueado en Admin)', async () => {
    const adminLogin = await loginAdminWithCookies(serverHandle.url);
    const keysRes = await fetch(`${serverHandle.url}/api/admin/api-keys`, {
      headers: adminLogin.adminHeaders
    });
    assert.equal(keysRes.status, 200);
    const keysData = await keysRes.json();
    const resellerToken = keysData.keys[0].key_token;
    assert.ok(resellerToken.startsWith('joif_live_'));

    // Token Reseller en Bearer hacia ruta Admin -> 401
    const blockedBearer = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { Authorization: `Bearer ${resellerToken}` }
    });
    assert.equal(blockedBearer.status, 401, 'Token joif_live_* jamás puede pasar requireAdmin via Bearer');

    // Token Reseller en x-api-key hacia ruta Admin -> 401
    const blockedApiKey = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { 'x-api-key': resellerToken }
    });
    assert.equal(blockedApiKey.status, 401, 'Token joif_live_* jamás puede pasar requireAdmin via x-api-key');

    // Token Reseller en ruta Reseller -> 201 / 200
    const createRes = await fetch(`${serverHandle.url}/api/v1/reseller/ssh/create`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${resellerToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        username: 'botuser99',
        password: 'password123',
        connection_limit: 2,
        expiration_days: 30,
        vps_id: 'usa-01'
      })
    });
    assert.equal(createRes.status, 201);

    const infoRes = await fetch(`${serverHandle.url}/api/v1/reseller/ssh/info/botuser99`, {
      headers: { Authorization: `Bearer ${resellerToken}` }
    });
    assert.equal(infoRes.status, 200);

    const listRes = await fetch(`${serverHandle.url}/api/v1/reseller/ssh/list`, {
      headers: { Authorization: `Bearer ${resellerToken}` }
    });
    assert.equal(listRes.status, 200);

    const delRes = await fetch(`${serverHandle.url}/api/v1/reseller/ssh/delete/botuser99`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${resellerToken}` }
    });
    assert.equal(delRes.status, 200);
  });

  await t.test('9. Cambio de contraseña Admin exige current_password, actualiza hash scrypt y revoca sesiones', async () => {
    const newPass = 'RotatedAdminPass#999';
    const sess1 = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);
    assert.equal(sess1.res.status, 200);

    const changeRes = await fetch(`${serverHandle.url}/api/admin/change-password`, {
      method: 'POST',
      headers: sess1.adminHeaders,
      body: JSON.stringify({ current_password: TEST_ADMIN_PASS, new_password: newPass })
    });
    assert.equal(changeRes.status, 200);

    // Contraseña anterior rechazada en login
    const oldLogin = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);
    assert.equal(oldLogin.res.status, 401);

    // Contraseña nueva aceptada en login
    const sess2 = await loginAdminWithCookies(serverHandle.url, newPass);
    assert.equal(sess2.res.status, 200);

    // Restaurar para tests siguientes
    const restoreRes = await fetch(`${serverHandle.url}/api/admin/change-password`, {
      method: 'POST',
      headers: sess2.adminHeaders,
      body: JSON.stringify({ current_password: newPass, new_password: TEST_ADMIN_PASS })
    });
    assert.equal(restoreRes.status, 200);
  });

  await t.test('10. Verificación por Bot de Telegram y Grupo Oficial', async () => {
    const cfgRes = await fetch(`${serverHandle.url}/api/public/config`);
    assert.equal(cfgRes.status, 200);
    const cfgData = await cfgRes.json();
    assert.equal(cfgData.telegram_verification_enabled, false);

    const adminSess = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);
    const setRes = await fetch(`${serverHandle.url}/api/admin/settings`, {
      method: 'POST',
      headers: adminSess.adminHeaders,
      body: JSON.stringify({
        settings: {
          telegram_verification_enabled: 'true',
          telegram_bot_token: '123456:FAKE_TOKEN_FOR_TEST',
          telegram_group_id: '@comunidad_prueba',
          telegram_group_link: 'https://t.me/comunidad_prueba',
          telegram_bot_username: 'PruebaVpnBot'
        }
      })
    });
    assert.equal(setRes.status, 200);

    const code = await telegramService.generateCode('998877', 'tg_test_user');
    const okRes = await fetch(`${serverHandle.url}/api/public/create-account`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '190.10.20.1'
      },
      body: JSON.stringify({
        serverId: 'usa-01',
        username: 'tguser01',
        password: 'password123',
        telegramCode: code
      })
    });
    assert.equal(okRes.status, 201);

    const reuseRes = await fetch(`${serverHandle.url}/api/public/create-account`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '190.10.20.2'
      },
      body: JSON.stringify({
        serverId: 'usa-01',
        username: 'tguser02',
        password: 'password123',
        telegramCode: code
      })
    });
    assert.equal(reuseRes.status, 400);
  });
});

test('Seguridad: Admin no configurado (503) y getClientIp blindado contra spoofing', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-sec-'));
  const dbPath = path.join(tmpDir, 'unconfigured.sqlite');
  const prevEnvPass = process.env.ADMIN_PASSWORD;
  delete process.env.ADMIN_PASSWORD;

  const database = createDatabase({ dbPath });
  await database.ready;
  const { app, closeResources } = createApp({ database, autoStartTelegram: false });
  const serverHandle = await makeTestServer(app);

  t.after(async () => {
    if (prevEnvPass !== undefined) process.env.ADMIN_PASSWORD = prevEnvPass;
    closeResources();
    await serverHandle.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. Login retorna 503 si no hay admin configurado y x-admin-password queda deshabilitado en requireAdmin', async () => {
    const loginRes = await fetch(`${serverHandle.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'Admin12345!' })
    });
    assert.equal(loginRes.status, 503);

    const headerRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { 'x-admin-password': 'Admin12345!' }
    });
    assert.equal(headerRes.status, 401);
  });

  await t.test('2. getClientIp ignora X-Forwarded-For / cloudfront-viewer-address falsificados y valida proxy confiable', () => {
    // Spoofed X-Forwarded-For con trustProxy = true -> ignorado, retorna remoteAddress
    const spoofedReq = {
      headers: {
        'x-forwarded-for': '8.8.8.8',
        'cloudfront-viewer-address': '1.2.3.4:443'
      },
      socket: { remoteAddress: '127.0.0.1' }
    };
    assert.equal(getClientIpFromRequest(spoofedReq, true), '127.0.0.1');

    // CF-Connecting-IP desde proxy confiable (Docker 172.18.0.5) con trustProxy = true -> aceptado
    const trustedCfReq = {
      headers: {
        'cf-connecting-ip': '203.0.113.42',
        'x-forwarded-for': '9.9.9.9'
      },
      socket: { remoteAddress: '::ffff:172.18.0.5' }
    };
    assert.equal(getClientIpFromRequest(trustedCfReq, true), '203.0.113.42');

    // CF-Connecting-IP con trustProxy = false -> ignorado
    assert.equal(getClientIpFromRequest(trustedCfReq, false), '172.18.0.5');

    // CF-Connecting-IP desde IP pública directa (no proxy privado) -> ignorado incluso con trustProxy = true
    const directPublicReq = {
      headers: { 'cf-connecting-ip': '198.51.100.77' },
      socket: { remoteAddress: '198.51.100.1' }
    };
    assert.equal(getClientIpFromRequest(directPublicReq, true), '198.51.100.1');

    assert.equal(isTrustedProxyIp('127.0.0.1'), true);
    assert.equal(isTrustedProxyIp('::1'), true);
    assert.equal(isTrustedProxyIp('10.0.0.2'), true);
    assert.equal(isTrustedProxyIp('172.16.0.1'), true);
    assert.equal(isTrustedProxyIp('172.31.255.254'), true);
    assert.equal(isTrustedProxyIp('192.168.1.10'), true);
    assert.equal(isTrustedProxyIp('8.8.8.8'), false);
    assert.equal(isTrustedProxyIp('172.32.0.1'), false);
  });
});

test('Auspex Sync Integration, Failover, Traffic Light, ChytaPay Webhook & Reseller Plans CRUD', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-auspex-'));
  const dbPath = path.join(tmpDir, 'auspex-portal.sqlite');
  const database = createDatabase({ dbPath, adminPassword: TEST_ADMIN_PASS });
  await database.ready;

  let primaryMode = 'OK'; // 'OK' | 'STANDBY_503'
  let overviewCapacity = {
    vip_fleet_capacity: 1000,
    vip_safe_sell_limit: 800,
    vip_sold_slots: 400 // 50% -> GREEN
  };
  const auspexCalls = [];

  const mockFetcher = async (url, opts = {}) => {
    const parsed = new URL(url);
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    auspexCalls.push({ url, host: parsed.host, path: parsed.pathname, query: parsed.search, method: opts.method, auth: opts.headers?.Authorization, body });

    if (parsed.host === 'sync.joif.net' && primaryMode === 'STANDBY_503') {
      return {
        ok: false,
        status: 503,
        json: async () => ({ error: 'Node in standby' })
      };
    }

    if (parsed.pathname === '/api/v1/admin/overview') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          commercial_capacity: { ...overviewCapacity },
          nodes: []
        })
      };
    }

    if (parsed.pathname === '/api/v1/admin/servers' && opts.method === 'POST') {
      return {
        ok: true,
        status: 201,
        json: async () => ({
          ok: true,
          server: { ...body, status: 'ACTIVE' },
          onboarding_env: `SERVER_ID=${body.server_id}\nSYNC_TOKEN=tok_abc`
        })
      };
    }

    if (parsed.pathname.endsWith('/drain') || parsed.pathname.endsWith('/update') || opts.method === 'DELETE') {
      return { ok: true, status: 200, json: async () => ({ ok: true, action: parsed.pathname }) };
    }

    if (parsed.pathname === '/api/v1/admin/users' && opts.method === 'GET') {
      return { ok: true, status: 200, json: async () => ({ ok: true, users: [{ id: 'u1', tier: 'VIP' }] }) };
    }

    if (parsed.pathname === '/api/v1/admin/users' && opts.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ ok: true, created: body }) };
    }

    if (parsed.pathname.includes('/subscriptions/') && parsed.pathname.endsWith('/renew')) {
      return { ok: true, status: 200, json: async () => ({ ok: true, renewed_days: body.days }) };
    }

    if (parsed.pathname.endsWith('/ban')) {
      return { ok: true, status: 200, json: async () => ({ ok: true, banned: true }) };
    }

    if (parsed.pathname === '/api/v1/admin/settings' && opts.method === 'PATCH') {
      return { ok: true, status: 200, json: async () => ({ ok: true, settings: body }) };
    }

    if (parsed.pathname === '/api/v1/admin/backup-now') {
      return { ok: true, status: 200, json: async () => ({ ok: true, backup_id: 'bkp_2026' }) };
    }

    if (parsed.pathname === '/api/v1/admin/publish-catalog' && opts.method === 'POST') {
      return { ok: true, status: 200, json: async () => ({ ok: true, published: true, status: 200, serversCount: 2 }) };
    }

    return { ok: false, status: 404, json: async () => ({ error: 'Not found' }) };
  };

  const auspexClient = createAuspexClient({
    primaryUrl: 'https://sync.joif.net',
    standbyUrl: 'https://sync-stb.joif.net',
    adminSecret: 'auspex_secret_super_strong_1234567890',
    fetcher: mockFetcher,
    timeoutMs: 3000
  });

  const { app, closeResources } = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient,
    chytapayEnabled: true,
    chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
    autoStartTelegram: false
  });
  const serverHandle = await makeTestServer(app);

  // Obtener sesión Admin vía cookie HttpOnly + CSRF
  const loginSession = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);
  const adminHeaders = loginSession.adminHeaders;

  t.after(async () => {
    closeResources();
    await serverHandle.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. Semáforo comercial (GREEN / YELLOW / RED) + Failover automático primario 503 -> standby', async () => {
    // GREEN (< 75%)
    const greenRes = await fetch(`${serverHandle.url}/api/admin/auspex/overview`, { headers: adminHeaders });
    assert.equal(greenRes.status, 200);
    const greenData = await greenRes.json();
    assert.equal(greenData.commercial_capacity.traffic_light, 'GREEN');
    assert.equal(greenData.auspex_target, 'primary');
    assert.equal(auspexCalls[auspexCalls.length - 1].auth, 'Bearer auspex_secret_super_strong_1234567890');

    // YELLOW (75% - 95%) + Failover a standby cuando primario retorna 503
    primaryMode = 'STANDBY_503';
    overviewCapacity = { vip_fleet_capacity: 1000, vip_safe_sell_limit: 800, vip_sold_slots: 640 }; // 80%
    const yellowRes = await fetch(`${serverHandle.url}/api/admin/auspex/overview`, { headers: adminHeaders });
    assert.equal(yellowRes.status, 200);
    const yellowData = await yellowRes.json();
    assert.equal(yellowData.commercial_capacity.traffic_light, 'YELLOW');
    assert.equal(yellowData.auspex_target, 'standby');
    assert.equal(yellowData.auspex_failover, true);

    // RED (>= 95%)
    primaryMode = 'OK';
    overviewCapacity = { vip_fleet_capacity: 1000, vip_safe_sell_limit: 800, vip_sold_slots: 760 }; // 95%
    const redRes = await fetch(`${serverHandle.url}/api/admin/auspex/overview`, { headers: adminHeaders });
    assert.equal(redRes.status, 200);
    const redData = await redRes.json();
    assert.equal(redData.commercial_capacity.traffic_light, 'RED');

    // RED cuando vip_fleet_capacity === 0
    assert.equal(computeTrafficLight({ vip_fleet_capacity: 0, vip_safe_sell_limit: 100, vip_sold_slots: 0 }), 'RED');
  });

  await t.test('2. Todos los endpoints /api/admin/auspex/* (servers, users, subscriptions, settings, backup)', async () => {
    // POST /servers validación fallida
    const badSrv = await fetch(`${serverHandle.url}/api/admin/auspex/servers`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ server_id: 'a', tier: 'INVALID' })
    });
    assert.equal(badSrv.status, 400);

    // POST /servers válido
    const createSrv = await fetch(`${serverHandle.url}/api/admin/auspex/servers`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        server_id: 'vip-br-01',
        tier: 'VIP',
        host: 'br1.joif.net',
        max_capacity: 500,
        catalog_cfg: { country: 'BR', flag: '🇧🇷' }
      })
    });
    assert.equal(createSrv.status, 201);
    const createSrvData = await createSrv.json();
    assert.ok(createSrvData.onboarding_env.includes('vip-br-01'));

    // POST /drain
    const drainRes = await fetch(`${serverHandle.url}/api/admin/auspex/servers/vip-br-01/drain`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ drain_in_hours: 12 })
    });
    assert.equal(drainRes.status, 200);

    // POST /update (verifica que solo se reenvían campos permitidos)
    const updRes = await fetch(`${serverHandle.url}/api/admin/auspex/servers/vip-br-01/update`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ target_version: '2.1.0', force: true, evil_injected: 'DROP TABLE' })
    });
    assert.equal(updRes.status, 200);
    const lastUpdCall = auspexCalls[auspexCalls.length - 1];
    assert.deepEqual(lastUpdCall.body, { force: true, target_version: '2.1.0' });

    // DELETE /servers/:id
    const delSrv = await fetch(`${serverHandle.url}/api/admin/auspex/servers/vip-br-01`, {
      method: 'DELETE',
      headers: adminHeaders
    });
    assert.equal(delSrv.status, 200);

    // GET /users?q=juan&tier=VIP
    const listUsers = await fetch(`${serverHandle.url}/api/admin/auspex/users?q=juan&tier=VIP`, {
      headers: adminHeaders
    });
    assert.equal(listUsers.status, 200);
    assert.ok(auspexCalls[auspexCalls.length - 1].query.includes('q=juan'));
    assert.ok(auspexCalls[auspexCalls.length - 1].query.includes('tier=VIP'));

    // POST /users (USERPASS)
    const createUserPass = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ username: 'vipclient1', password: 'secret99', max_connections: 3, days: 30 })
    });
    assert.equal(createUserPass.status, 201);

    // POST /users (Multi-HWID)
    const createMultiHwid = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ hwids: ['HWID-AAA-111', 'HWID-BBB-222'], days: 30 })
    });
    assert.equal(createMultiHwid.status, 201);

    // POST /subscriptions/:subId/renew
    const renewRes = await fetch(`${serverHandle.url}/api/admin/auspex/subscriptions/sub_123/renew`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ days: 30 })
    });
    assert.equal(renewRes.status, 200);
    const renewData = await renewRes.json();
    assert.equal(renewData.renewed_days, 30);

    // POST /users/:userId/ban
    const banRes = await fetch(`${serverHandle.url}/api/admin/auspex/users/usr_456/ban`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ reason: 'Abuso de red' })
    });
    assert.equal(banRes.status, 200);

    // PATCH /settings (switches válidos)
    const patchSettings = await fetch(`${serverHandle.url}/api/admin/auspex/settings`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({
        free_gb_limit_enabled: true,
        free_ad_reward_minutes: 60,
        announcement: 'Mantenimiento programado'
      })
    });
    assert.equal(patchSettings.status, 200);

    // PATCH /settings rechaza campo desconocido
    const badPatch = await fetch(`${serverHandle.url}/api/admin/auspex/settings`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({ unknown_switch: true })
    });
    assert.equal(badPatch.status, 400);

    // POST /backup-now
    const bkpRes = await fetch(`${serverHandle.url}/api/admin/auspex/backup-now`, {
      method: 'POST',
      headers: adminHeaders
    });
    assert.equal(bkpRes.status, 200);
    const bkpData = await bkpRes.json();
    assert.equal(bkpData.backup_id, 'bkp_2026');

    // POST /publish-catalog
    const pubRes = await fetch(`${serverHandle.url}/api/admin/auspex/publish-catalog`, {
      method: 'POST',
      headers: adminHeaders
    });
    assert.equal(pubRes.status, 200);
    const pubData = await pubRes.json();
    assert.equal(pubData.ok, true);
    assert.equal(pubData.published, true);
    assert.equal(pubData.serversCount, 2);
  });

  await t.test('3. Webhook ChytaPay: firma válida, inválida (401), replay (401), orden verificada e idempotencia', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    await database.query(
      `INSERT INTO payment_orders (order_id, subscription_id, days, expected_amount_cents, currency, status, created_at_ms)
       VALUES (?, ?, ?, ?, ?, 'PENDING', ?)`,
      ['ord_chyta_001', 'sub_777', 30, 500, 'USD', Date.now()]
    );
    const payloadObj = {
      order_id: 'ord_chyta_001',
      subscription_id: 'sub_777',
      status: 'PAID',
      event_type: 'PAYMENT_PAID',
      amount: 5,
      currency: 'USD',
      days: 30
    };
    const rawBody = JSON.stringify(payloadObj);
    const validSig = signChytapay(TEST_WEBHOOK_SECRET, String(nowSec), rawBody);

    // 1. Firma inválida -> 401
    const badSigRes = await fetch(`${serverHandle.url}/api/webhooks/chytapay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Chytapay-Timestamp': String(nowSec),
        'X-Chytapay-Signature': 'deadbeef'.repeat(8)
      },
      body: rawBody
    });
    assert.equal(badSigRes.status, 401);

    // 2. Timestamp expirado (replay > 300s) -> 401
    const oldTs = String(nowSec - 600);
    const oldSig = signChytapay(TEST_WEBHOOK_SECRET, oldTs, rawBody);
    const replayRes = await fetch(`${serverHandle.url}/api/webhooks/chytapay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Chytapay-Timestamp': oldTs,
        'X-Chytapay-Signature': oldSig
      },
      body: rawBody
    });
    assert.equal(replayRes.status, 401);

    // 3. Firma válida -> 200 y reenvía renovación a Auspex
    const okRes = await fetch(`${serverHandle.url}/api/webhooks/chytapay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Chytapay-Timestamp': String(nowSec),
        'X-Chytapay-Signature': validSig
      },
      body: rawBody
    });
    assert.equal(okRes.status, 200);
    const okData = await okRes.json();
    assert.equal(okData.ok, true);
    assert.equal(okData.processed, true);
    assert.equal(okData.auspex.renewed_days, 30);

    // 4. Reenvío del mismo order_id -> Idempotencia (200 ORDER_ALREADY_PROCESSED)
    const dupRes = await fetch(`${serverHandle.url}/api/webhooks/chytapay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Chytapay-Timestamp': String(nowSec),
        'X-Chytapay-Signature': validSig
      },
      body: rawBody
    });
    assert.equal(dupRes.status, 200);
    const dupData = await dupRes.json();
    assert.equal(dupData.ok, true);
    assert.equal(dupData.ignored, true);
    assert.equal(dupData.reason, 'ORDER_ALREADY_PROCESSED');
  });

  await t.test('4. CRUD de Planes Reseller protegido con requireAdmin', async () => {
    // Sin auth -> 401
    const unauth = await fetch(`${serverHandle.url}/api/admin/reseller-plans`);
    assert.equal(unauth.status, 401);

    // POST crear plan
    const createRes = await fetch(`${serverHandle.url}/api/admin/reseller-plans`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        name: 'Pack Reseller Bronce',
        tier: 'VIP',
        max_slots: 25,
        duration_days: 30,
        price_ars: 25000,
        price_usd: 20,
        is_active: 1
      })
    });
    assert.equal(createRes.status, 201);
    const createData = await createRes.json();
    assert.equal(createData.plan.name, 'Pack Reseller Bronce');
    const planId = createData.plan.id;

    // GET listar planes
    const listRes = await fetch(`${serverHandle.url}/api/admin/reseller-plans`, { headers: adminHeaders });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.ok(listData.plans.some((p) => p.id === planId));

    // PUT actualizar plan
    const updateRes = await fetch(`${serverHandle.url}/api/admin/reseller-plans/${planId}`, {
      method: 'PUT',
      headers: adminHeaders,
      body: JSON.stringify({ name: 'Pack Reseller Plata', max_slots: 50, price_usd: 35 })
    });
    assert.equal(updateRes.status, 200);
    const updateData = await updateRes.json();
    assert.equal(updateData.plan.name, 'Pack Reseller Plata');
    assert.equal(updateData.plan.max_slots, 50);

    // DELETE eliminar plan
    const delRes = await fetch(`${serverHandle.url}/api/admin/reseller-plans/${planId}`, {
      method: 'DELETE',
      headers: adminHeaders
    });
    assert.equal(delRes.status, 200);

    // DELETE inexistente -> 404
    const delMissing = await fetch(`${serverHandle.url}/api/admin/reseller-plans/${planId}`, {
      method: 'DELETE',
      headers: adminHeaders
    });
    assert.equal(delMissing.status, 404);
  });

  await t.test('5. Auspex no configurado devuelve 503 AUSPEX_NOT_CONFIGURED', async () => {
    const uncfgClient = createAuspexClient({ primaryUrl: '', adminSecret: '' });
    const uncfgApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      auspexClient: uncfgClient,
      autoStartTelegram: false
    });
    const uncfgServer = await makeTestServer(uncfgApp.app);
    try {
      const res = await fetch(`${uncfgServer.url}/api/admin/auspex/overview`, { headers: adminHeaders });
      assert.equal(res.status, 503);
      const data = await res.json();
      assert.equal(data.code, 'AUSPEX_NOT_CONFIGURED');
    } finally {
      uncfgApp.closeResources();
      await uncfgServer.close();
    }
  });

  await t.test('6. Regresión QA Bug #1: Path Traversal (%2e%2e / .. / .) rechazado con 400 en server.js y auspex-client.js', async () => {
    const serverUrl = new URL(serverHandle.url);
    const sendRawPath = (method, rawPath, bodyObj) =>
      new Promise((resolve, reject) => {
        const bodyStr = bodyObj ? JSON.stringify(bodyObj) : '';
        const req = http.request(
          {
            hostname: serverUrl.hostname,
            port: serverUrl.port,
            method,
            path: rawPath,
            headers: {
              ...adminHeaders,
              ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {})
            }
          },
          (res) => {
            let data = '';
            res.on('data', (chunk) => {
              data += chunk;
            });
            res.on('end', () => resolve({ status: res.statusCode, body: data }));
          }
        );
        req.on('error', reject);
        if (bodyStr) req.write(bodyStr);
        req.end();
      });

    const traversalEndpoints = [
      { method: 'POST', path: '/api/admin/auspex/servers/%2e%2e/drain', body: { drain_in_hours: 1 } },
      { method: 'POST', path: '/api/admin/auspex/servers/%2e%2e/update', body: {} },
      { method: 'DELETE', path: '/api/admin/auspex/servers/%2e%2e' },
      { method: 'DELETE', path: '/api/admin/auspex/servers/srv..evil' },
      { method: 'POST', path: '/api/admin/auspex/subscriptions/%2e%2e/renew', body: { days: 30 } },
      { method: 'POST', path: '/api/admin/auspex/users/%2e%2e/ban', body: {} },
      { method: 'POST', path: '/api/admin/auspex/users/%2e/ban', body: {} }
    ];

    for (const ep of traversalEndpoints) {
      const res = await sendRawPath(ep.method, ep.path, ep.body);
      assert.equal(res.status, 400, `${ep.method} ${ep.path} debe ser rechazado con 400`);
    }

    // Validación directa en auspex-client.js (defense in depth)
    await assert.rejects(
      () => auspexClient.deleteServer('..'),
      (err) => err.status === 400 && err.code === 'FIELD_INVALID'
    );
    await assert.rejects(
      () => auspexClient.banUser('usr..1'),
      (err) => err.status === 400 && err.code === 'FIELD_INVALID'
    );
  });

  await t.test('7. Regresión QA Bug #4: Fuerza bruta en /api/admin/login bloquea con 429 + Retry-After', async () => {
    const bfApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      trustProxy: true,
      autoStartTelegram: false
    });
    const bfServer = await makeTestServer(bfApp.app);
    try {
      const attackerIp = '203.0.113.99';
      for (let i = 0; i < 5; i += 1) {
        const res = await fetch(`${bfServer.url}/api/admin/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': attackerIp
          },
          body: JSON.stringify({ password: `WrongPass#${i}` })
        });
        assert.equal(res.status, 401);
      }

      // 6to intento debe devolver 429 + Retry-After incluso si intenta con la clave real
      const lockedRes = await fetch(`${bfServer.url}/api/admin/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': attackerIp
        },
        body: JSON.stringify({ password: TEST_ADMIN_PASS })
      });
      assert.equal(lockedRes.status, 429);
      assert.ok(Number(lockedRes.headers.get('retry-after')) > 0);
    } finally {
      bfApp.closeResources();
      await bfServer.close();
    }
  });

  await t.test('8. Regresión QA Bug #5: auspex-client cancela body.cancel() en 503 antes de failover sin llamar json()', async () => {
    let cancelCalled = false;
    let jsonCalledOn503 = false;

    const cancelClient = createAuspexClient({
      primaryUrl: 'https://sync.joif.net',
      standbyUrl: 'https://sync-stb.joif.net',
      adminSecret: 'secret_1234567890',
      fetcher: async (url) => {
        if (url.startsWith('https://sync.joif.net')) {
          return {
            ok: false,
            status: 503,
            body: {
              cancel: async () => {
                cancelCalled = true;
              }
            },
            json: async () => {
              jsonCalledOn503 = true;
              return { error: 'should not be read' };
            }
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ ok: true, from: 'standby' })
        };
      }
    });

    const result = await cancelClient.getOverview();
    assert.equal(result.ok, true);
    assert.equal(result.target, 'standby');
    assert.equal(result.failover, true);
    assert.equal(cancelCalled, true, 'Debe llamar res.body.cancel() en 503 antes de failover');
    assert.equal(jsonCalledOn503, false, 'No debe leer res.json() cuando hay failover tras 503');
  });

  await t.test('9. Regresión QA Bug #7 & #9: Rate-limit en GET públicos y filtrado estricto de campos en POST /auspex/users', async () => {
    // Bug #9: Campos desconocidos filtrados en POST /api/admin/auspex/users
    const createRes = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        username: 'cleanuser1',
        password: 'password123',
        tier: 'VIP',
        days: 30,
        max_connections: 2,
        is_superadmin: true,
        __proto_pollute: 'evil'
      })
    });
    assert.equal(createRes.status, 201);
    const lastUserCall = auspexCalls[auspexCalls.length - 1];
    assert.deepEqual(lastUserCall.body, {
      tier: 'VIP',
      days: 30,
      username: 'cleanuser1',
      password: 'password123',
      max_connections: 2
    });
    assert.equal(lastUserCall.body.is_superadmin, undefined);

    // Bug #7: Rate-limit en GET /api/public/servers y GET /api/public/config
    const rlApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      rateLimits: { publicReadMax: 2, publicReadWindowMs: 60000 },
      autoStartTelegram: false
    });
    const rlServer = await makeTestServer(rlApp.app);
    try {
      assert.equal((await fetch(`${rlServer.url}/api/public/servers`)).status, 200);
      assert.equal((await fetch(`${rlServer.url}/api/public/config`)).status, 200);
      const limitedRes = await fetch(`${rlServer.url}/api/public/servers`);
      assert.equal(limitedRes.status, 429);
      assert.ok(Number(limitedRes.headers.get('retry-after')) > 0);
    } finally {
      rlApp.closeResources();
      await rlServer.close();
    }
  });
});

test('Etapa 1B: Catálogo HMAC-SHA256, Proxy /api/admin/catalog/*, 409 Conflict, Audit Log, Streaming APK & CF Access', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-catalog-'));
  const dbPath = path.join(tmpDir, 'catalog-portal.sqlite');
  const auditPath = path.join(tmpDir, 'audit-log.json');
  const database = createDatabase({ dbPath, adminPassword: TEST_ADMIN_PASS });
  await database.ready;

  const CATALOG_SECRET = 'portal_catalog_hmac_secret_2026_super_strong_key_32bytes_plus';
  const telegramAlerts = [];
  const workerReceivedCalls = [];
  let draftRevision = 3;
  let publishedVersion = 12;
  let lastUploadedApk = null;

  // Servidor HTTP real que simula api.joif.net (verifica HMAC canónico y recibe streaming PUT /api/v1/admin/apk)
  const verifyWorkerHmac = (req, rawBodyOrMode) => {
    const keyId = req.headers['x-portal-key-id'];
    const ts = req.headers['x-portal-timestamp'];
    const nonce = req.headers['x-portal-nonce'];
    const bodySha = req.headers['x-portal-body-sha256'];
    const sig = req.headers['x-portal-signature'];

    if (!keyId || !ts || !nonce || !bodySha || !sig) {
      return { ok: false, reason: 'MISSING_HMAC_HEADERS' };
    }
    if (rawBodyOrMode === 'STREAMING') {
      if (bodySha !== 'STREAMING') return { ok: false, reason: 'EXPECTED_STREAMING_SHA' };
    } else {
      const expectedSha = sha256Hex(rawBodyOrMode);
      if (bodySha !== expectedSha) return { ok: false, reason: 'BODY_SHA_MISMATCH' };
    }
    const canonical = `${req.method.toUpperCase()}\n${req.url}\n${ts}\n${nonce}\n${bodySha}`;
    const expectedSig = crypto.createHmac('sha256', CATALOG_SECRET).update(canonical, 'utf8').digest('hex');
    if (sig !== expectedSig) return { ok: false, reason: 'INVALID_HMAC_SIGNATURE' };
    return { ok: true, keyId, ts, nonce, bodySha, sig };
  };

  const mockWorkerServer = http.createServer((req, res) => {
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && parsedUrl.pathname === '/api/v1/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'joif-vpn-panel', edge: 'test' }));
      return;
    }

    if (req.method === 'PUT' && parsedUrl.pathname === '/api/v1/admin/apk') {
      const hmacCheck = verifyWorkerHmac(req, 'STREAMING');
      if (!hmacCheck.ok) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: hmacCheck.reason }));
        return;
      }

      const hash = crypto.createHash('sha256');
      let totalBytes = 0;
      req.on('data', (chunk) => {
        totalBytes += chunk.length;
        hash.update(chunk);
      });
      req.on('end', () => {
        lastUploadedApk = {
          channel: parsedUrl.searchParams.get('channel'),
          version_code: Number(parsedUrl.searchParams.get('version_code')),
          version_name: parsedUrl.searchParams.get('version_name'),
          bytes: totalBytes,
          sha256: hash.digest('hex'),
          hmac: hmacCheck
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, uploaded: lastUploadedApk }));
      });
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const hmacCheck = verifyWorkerHmac(req, rawBody);
      if (!hmacCheck.ok) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: hmacCheck.reason }));
        return;
      }

      const body = rawBody ? JSON.parse(rawBody) : null;
      workerReceivedCalls.push({ method: req.method, url: req.url, hmac: hmacCheck, body });

      if (req.method === 'GET' && parsedUrl.pathname === '/api/v1/admin/state') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          version: publishedVersion,
          draft_revision: draftRevision,
          published: {
            version: publishedVersion,
            node_regions: [
              {
                id: 'latam',
                servers: [
                  {
                    id: 'node-br-catalog',
                    source: 'AUSPEX',
                    name: 'Brasil VIP 1',
                    host: 'br1.joif.net',
                    checkuser_url: 'http://br1.joif.net:5454/checkUser'
                  },
                  {
                    id: 'manual-cl-01',
                    source: 'MANUAL',
                    name: 'Chile Manual',
                    host: 'cl-manual.joif.net'
                  }
                ]
              }
            ]
          },
          live_status: {
            servers: [
              { id: 'vip-br-01', host: 'br1.joif.net', online_count: 18, saturated: false }
            ]
          },
          draft: { version: publishedVersion + 1, node_regions: [] }
        }));
        return;
      }

      if (req.method === 'PUT' && parsedUrl.pathname === '/api/v1/admin/draft') {
        if (body.draft_revision !== draftRevision) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            ok: false,
            code: 'DRAFT_CONFLICT',
            error: 'Conflicto de edición concurrente.',
            current_revision: draftRevision
          }));
          return;
        }
        draftRevision += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, draft_revision: draftRevision }));
        return;
      }

      if (req.method === 'POST' && parsedUrl.pathname === '/api/v1/admin/publish') {
        publishedVersion += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, version: publishedVersion, published_at: new Date().toISOString() }));
        return;
      }

      if (req.method === 'GET' && parsedUrl.pathname === '/api/v1/admin/history') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          snapshots: [
            { version: publishedVersion, key: `catalog-v${publishedVersion}.json` },
            { version: publishedVersion - 1, key: `catalog-v${publishedVersion - 1}.json` }
          ]
        }));
        return;
      }

      if (req.method === 'POST' && parsedUrl.pathname === '/api/v1/admin/rollback') {
        if (!Number.isInteger(body?.target_version) || body.target_version < 1) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'target_version entero >= 1 requerido' }));
          return;
        }
        publishedVersion += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          rolled_back_to: body.target_version,
          version: publishedVersion
        }));
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Not found' }));
    });
  });

  await new Promise((resolve) => mockWorkerServer.listen(0, '127.0.0.1', resolve));
  const workerPort = mockWorkerServer.address().port;
  const workerBaseUrl = `http://127.0.0.1:${workerPort}`;

  const auspexMock = createAuspexClient({
    primaryUrl: 'https://sync.joif.net',
    adminSecret: 'auspex_secret_super_strong_1234567890',
    fetcher: async (url, opts = {}) => {
      const parsed = new URL(url);
      if (parsed.pathname === '/api/v1/admin/overview') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            servers: [
              { server_id: 'vip-br-01', status: 'ONLINE', tier: 'VIP', host: 'br1.joif.net' },
              { server_id: 'vip-ar-02', status: 'DRAINING', tier: 'VIP', host: 'ar2.joif.net' }
            ]
          })
        };
      }
      if (parsed.pathname === '/api/v1/admin/servers' && opts.method === 'POST') {
        return { ok: true, status: 201, json: async () => ({ ok: true }) };
      }
      if (parsed.pathname.endsWith('/drain') || opts.method === 'DELETE' || parsed.pathname.endsWith('/ban')) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (parsed.pathname === '/api/v1/admin/users' && opts.method === 'POST') {
        return { ok: true, status: 201, json: async () => ({ ok: true, subscription_id: 'sub_audit_1' }) };
      }
      if (parsed.pathname === '/api/v1/admin/publish-catalog') {
        return { ok: true, status: 200, json: async () => ({ ok: true, published: true, serversCount: 2 }) };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'Not found' }) };
    }
  });

  const auditLog = createAuditLog({
    filePath: auditPath,
    telegramBotToken: '123456789:TEST_BOT_TOKEN_FOR_AUDIT_ALERTS_XYZ',
    telegramChatId: '-1001234567890',
    fetcher: async (_url, opts) => {
      telegramAlerts.push(JSON.parse(opts.body));
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
  });

  const catalogClient = createCatalogClient({
    baseUrl: workerBaseUrl,
    secret: CATALOG_SECRET,
    keyId: 'v1'
  });

  const { app, closeResources } = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient: auspexMock,
    catalogClient,
    auditLog,
    autoStartTelegram: false
  });
  const serverHandle = await makeTestServer(app);

  // Login admin y validar TTL exacto de 8h vía cookie HttpOnly + CSRF
  const loginBefore = Date.now();
  const loginSession = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);
  const loginRes = loginSession.res;
  assert.equal(loginRes.status, 200);
  const loginData = loginSession.data;
  assert.equal(loginData.expires_in_seconds, 8 * 3600);
  const decodedPayload = JSON.parse(Buffer.from(loginSession.jar.joif_admin_session.split('.')[0], 'base64url').toString('utf8'));
  const ttlDelta = decodedPayload.exp - loginBefore;
  assert.ok(ttlDelta >= ADMIN_SESSION_TTL_MS - 5000 && ttlDelta <= ADMIN_SESSION_TTL_MS + 5000, 'JWT admin debe durar exactamente 8h');

  const adminHeaders = loginSession.adminHeaders;

  t.after(async () => {
    await auditLog.flush();
    closeResources();
    await serverHandle.close();
    await new Promise((resolve) => mockWorkerServer.close(resolve));
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. Firma canónica HMAC-SHA256 en catalog-client.js cumple el contrato exacto', () => {
    const rawBody = JSON.stringify({ hello: 'world' });
    const signed = signPortalRequest({
      method: 'put',
      pathWithQuery: '/api/v1/admin/draft?foo=bar',
      rawBody,
      secret: CATALOG_SECRET,
      keyId: 'v1',
      timestamp: '1700000000',
      nonce: '0123456789abcdef0123456789abcdef'
    });
    assert.equal(signed.headers['X-Portal-Key-Id'], 'v1');
    assert.equal(signed.headers['X-Portal-Timestamp'], '1700000000');
    assert.equal(signed.headers['X-Portal-Nonce'], '0123456789abcdef0123456789abcdef');
    assert.equal(signed.headers['X-Portal-Body-Sha256'], sha256Hex(rawBody));
    const expectedCanonical = `PUT\n/api/v1/admin/draft?foo=bar\n1700000000\n0123456789abcdef0123456789abcdef\n${sha256Hex(rawBody)}`;
    const expectedSig = crypto.createHmac('sha256', CATALOG_SECRET).update(expectedCanonical, 'utf8').digest('hex');
    assert.equal(signed.headers['X-Portal-Signature'], expectedSig);

    // Secreto menor a 32 bytes rechazado
    assert.throws(
      () => signPortalRequest({ method: 'GET', pathWithQuery: '/api/v1/admin/state', secret: 'short_secret' }),
      (err) => err.status === 503 && err.code === 'CATALOG_NOT_CONFIGURED'
    );
  });

  await t.test('2. POST /api/admin/refresh renueva sesión JWT 8h limpiamente vía cookie', async () => {
    const refreshRes = await fetch(`${serverHandle.url}/api/admin/refresh`, {
      method: 'POST',
      headers: adminHeaders
    });
    assert.equal(refreshRes.status, 200);
    const refreshData = await refreshRes.json();
    assert.equal(refreshData.success, true);
    assert.equal(refreshData.token, undefined);
    assert.ok(refreshData.csrf_token);
    assert.equal(refreshData.expires_in_seconds, 8 * 3600);
  });

  await t.test('3. GET /api/admin/catalog/state devuelve estado + edge_health + auspex_sync (node_regions + live_status + match por host/checkuser_url)', async () => {
    const res = await fetch(`${serverHandle.url}/api/admin/catalog/state`, { headers: adminHeaders });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.version, 12);
    assert.equal(data.edge_health.ok, true);
    assert.equal(typeof data.edge_health.latency_ms, 'number');
    assert.equal(data.auspex_sync.configured, true);
    assert.equal(data.auspex_sync.reachable, true);
    assert.equal(data.auspex_sync.auspex_online_count, 1);
    assert.equal(data.auspex_sync.auspex_draining_count, 1);
    assert.equal(data.auspex_sync.catalog_auspex_count, 1);
    assert.deepEqual(data.auspex_sync.missing_in_catalog, ['vip-ar-02']);
    assert.deepEqual(data.auspex_sync.extra_in_catalog, []);
    assert.equal(data.auspex_sync.in_sync, false);

    // Regresión QA Bug #1: match 100% sincronizado usando published.regions[].servers + checkuser_url y sin falsos positivos
    const synced = buildAuspexSyncSummary(
      {
        ok: true,
        target: 'primary',
        failover: false,
        data: {
          servers: [
            { server_id: 'vip-br-01', status: 'ONLINE', host: 'br1.joif.net' },
            { server_id: 'vip-ar-02', status: 'DRAINING', host: 'ar2.joif.net' }
          ]
        }
      },
      {
        published: {
          regions: [
            {
              servers: [
                { id: 'cat-br', source: 'AUSPEX', checkuser_url: 'https://br1.joif.net/check' },
                { id: 'cat-ar', source: 'AUSPEX', host: 'ar2.joif.net' },
                { id: 'manual-1', source: 'MANUAL', host: 'manual.joif.net' }
              ]
            }
          ]
        },
        live_status: {
          servers: [
            { id: 'vip-br-01', host: 'br1.joif.net' },
            { id: 'vip-ar-02', host: 'ar2.joif.net' }
          ]
        }
      }
    );
    assert.equal(synced.in_sync, true);
    assert.deepEqual(synced.missing_in_catalog, []);
    assert.deepEqual(synced.extra_in_catalog, []);
    assert.equal(synced.catalog_auspex_count, 2);
  });

  await t.test('4. PUT /api/admin/catalog/draft propaga 409 Conflict y guarda borrador válido', async () => {
    // 1. Edición concurrente con draft_revision obsoleta -> 409 Conflict
    const conflictRes = await fetch(`${serverHandle.url}/api/admin/catalog/draft`, {
      method: 'PUT',
      headers: adminHeaders,
      body: JSON.stringify({ draft_revision: 1, servers: [] })
    });
    assert.equal(conflictRes.status, 409);
    const conflictData = await conflictRes.json();
    assert.equal(conflictData.code, 'DRAFT_CONFLICT');
    assert.equal(conflictData.current_revision, 3);

    // 2. Edición con draft_revision vigente -> 200 OK
    const okRes = await fetch(`${serverHandle.url}/api/admin/catalog/draft`, {
      method: 'PUT',
      headers: adminHeaders,
      body: JSON.stringify({ draft_revision: 3, servers: [{ id: 'manual-cl-01' }] })
    });
    assert.equal(okRes.status, 200);
    const okData = await okRes.json();
    assert.equal(okData.draft_revision, 4);
  });

  await t.test('5. POST /publish, GET /history, POST /rollback y alertas forenses Telegram', async () => {
    const pubRes = await fetch(`${serverHandle.url}/api/admin/catalog/publish`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ notes: 'Release semanal' })
    });
    assert.equal(pubRes.status, 200);
    const pubData = await pubRes.json();
    assert.equal(pubData.version, 13);

    const histRes = await fetch(`${serverHandle.url}/api/admin/catalog/history`, { headers: adminHeaders });
    assert.equal(histRes.status, 200);
    const histData = await histRes.json();
    assert.ok(Array.isArray(histData.snapshots) && histData.snapshots.length === 2);

    // Rollback inválido (vacío, 0, no numérico, snapshot_key malformado) -> 400 FIELD_INVALID
    for (const invalidPayload of [{}, { version: 0 }, { target_version: 'abc' }, { snapshot_key: 'bad-key.json' }]) {
      const badRb = await fetch(`${serverHandle.url}/api/admin/catalog/rollback`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify(invalidPayload)
      });
      assert.equal(badRb.status, 400);
    }

    // Rollback normalizado desde { version: 12 } -> envía { target_version: 12 } al Worker
    const rbRes = await fetch(`${serverHandle.url}/api/admin/catalog/rollback`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ version: 12 })
    });
    assert.equal(rbRes.status, 200);
    const rbData = await rbRes.json();
    assert.equal(rbData.version, 14);
    assert.equal(rbData.rolled_back_to, 12);
    assert.deepEqual(workerReceivedCalls[workerReceivedCalls.length - 1].body, { target_version: 12 });

    // Rollback normalizado desde { snapshot_key: 'catalog-history/v12.json' } -> envía { target_version: 12 }
    const rbSnapRes = await fetch(`${serverHandle.url}/api/admin/catalog/rollback`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ snapshot_key: 'catalog-history/v12.json' })
    });
    assert.equal(rbSnapRes.status, 200);
    const rbSnapData = await rbSnapRes.json();
    assert.equal(rbSnapData.version, 15);
    assert.equal(rbSnapData.rolled_back_to, 12);
    assert.deepEqual(workerReceivedCalls[workerReceivedCalls.length - 1].body, { target_version: 12 });

    // Esperar microtask de alertas no bloqueantes
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(telegramAlerts.some((a) => a.text.includes('Catálogo v13 publicado desde panel.joif.net')));
    assert.ok(telegramAlerts.some((a) => a.text.includes('Rollback de catálogo') && a.text.includes('v14')));
    assert.ok(telegramAlerts.every((a) => Object.hasOwn(a, 'message_thread_id') === false));

    // Validar soporte de message_thread_id cuando TELEGRAM_AUDIT_THREAD_ID > 0
    const topicAlerts = [];
    const topicAudit = createAuditLog({
      filePath: path.join(path.dirname(auditPath), 'audit-topic.json'),
      telegramBotToken: '123456789:TEST_BOT_TOKEN_FOR_AUDIT_ALERTS_XYZ',
      telegramChatId: '-1005952285623',
      telegramThreadId: '4',
      fetcher: async (_url, opts) => {
        topicAlerts.push(JSON.parse(opts.body));
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
    });
    const topicRes = await topicAudit.sendTelegramForensicAlert('Alerta auditoría en Topic 4');
    assert.equal(topicRes.ok, true);
    assert.equal(topicAlerts.length, 1);
    assert.equal(topicAlerts[0].chat_id, '-1005952285623');
    assert.equal(topicAlerts[0].message_thread_id, 4);
  });

  await t.test('6. POST /api/admin/catalog/validate-payload detecta placeholders, errores y advertencias', async () => {
    const goodRes = await fetch(`${serverHandle.url}/api/admin/catalog/validate-payload`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        payload: 'GET / HTTP/1.1[crlf]Host: [host]:[port][crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]'
      })
    });
    assert.equal(goodRes.status, 200);
    const goodData = await goodRes.json();
    assert.equal(goodData.valid, true);
    assert.equal(goodData.errors.length, 0);
    assert.equal(goodData.warnings.length, 0);
    assert.equal(goodData.stats.has_host, true);
    assert.equal(goodData.stats.has_port, true);
    assert.equal(goodData.stats.has_ua, true);

    const badRes = await fetch(`${serverHandle.url}/api/admin/catalog/validate-payload`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ payload: 'GET / HTTP/1.1[crlf[desconocido][split]' })
    });
    assert.equal(badRes.status, 200);
    const badData = await badRes.json();
    assert.equal(badData.valid, false);
    assert.ok(badData.errors.length > 0);
    assert.ok(badData.warnings.length > 0);
  });

  await t.test('7. PUT /api/admin/catalog/apk exige whitelist prod|beta (default prod), hace streaming (HMAC STREAMING) y rechaza >60MB con 413', async () => {
    const fakeApkBuf = crypto.randomBytes(256 * 1024); // 256 KB
    const expectedSha = crypto.createHash('sha256').update(fakeApkBuf).digest('hex');

    // Regresión QA Bug #5: rechaza canal fuera de whitelist ('stable', typos) con 400 FIELD_INVALID
    for (const invalidChannel of ['stable', 'alpha', 'prod2']) {
      const badChanRes = await fetch(
        `${serverHandle.url}/api/admin/catalog/apk?channel=${invalidChannel}&version_code=42&version_name=2.4.0`,
        {
          method: 'PUT',
          headers: {
            Cookie: loginSession.cookieHeader,
            'X-CSRF-Token': loginSession.jar.joif_csrf,
            'Content-Type': 'application/vnd.android.package-archive'
          },
          body: Buffer.from('tiny')
        }
      );
      assert.equal(badChanRes.status, 400);
      const badChanData = await badChanRes.json();
      assert.equal(badChanData.code, 'FIELD_INVALID');
      assert.ok(badChanData.fields?.channel);
    }

    // Sin parámetro channel -> default 'prod'
    const upRes = await fetch(
      `${serverHandle.url}/api/admin/catalog/apk?version_code=42&version_name=2.4.0`,
      {
        method: 'PUT',
        headers: {
          Cookie: loginSession.cookieHeader,
          'X-CSRF-Token': loginSession.jar.joif_csrf,
          'Content-Type': 'application/vnd.android.package-archive',
          'Content-Length': String(fakeApkBuf.length)
        },
        body: fakeApkBuf
      }
    );
    assert.equal(upRes.status, 200);
    const upData = await upRes.json();
    assert.equal(upData.ok, true);
    assert.equal(lastUploadedApk.channel, 'prod');
    assert.equal(lastUploadedApk.version_code, 42);
    assert.equal(lastUploadedApk.version_name, '2.4.0');
    assert.equal(lastUploadedApk.bytes, fakeApkBuf.length);
    assert.equal(lastUploadedApk.sha256, expectedSha);
    assert.equal(lastUploadedApk.hmac.bodySha, 'STREAMING');

    // Rechazo inmediato 413 cuando Content-Length excede 60 MB (sin subir el archivo)
    const oversizedReq = await new Promise((resolve, reject) => {
      const parsed = new URL(`${serverHandle.url}/api/admin/catalog/apk?channel=prod&version_code=43&version_name=2.4.1`);
      const req = http.request(
        {
          hostname: parsed.hostname,
          port: parsed.port,
          method: 'PUT',
          path: `${parsed.pathname}${parsed.search}`,
          headers: {
            Cookie: loginSession.cookieHeader,
            'X-CSRF-Token': loginSession.jar.joif_csrf,
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(MAX_APK_BYTES + 1024)
          }
        },
        (res) => {
          let body = '';
          res.on('data', (c) => { body += c; });
          res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(body || '{}') }));
        }
      );
      req.on('error', reject);
      // Enviamos un chunk pequeño y esperamos el corte inmediato 413
      req.write(Buffer.alloc(1024));
    });
    assert.equal(oversizedReq.status, 413);
    assert.equal(oversizedReq.body.code, 'APK_TOO_LARGE');

    // Rechazo en streaming chunked real (sin Content-Length) cuando supera el límite configurado
    const smallLimitClient = createCatalogClient({
      baseUrl: workerBaseUrl,
      secret: CATALOG_SECRET,
      maxApkBytes: 32 * 1024 // 32 KB para probar corte mid-stream rápido
    });
    const smallApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      catalogClient: smallLimitClient,
      auditLog,
      autoStartTelegram: false
    });
    const smallSrv = await makeTestServer(smallApp.app);
    try {
      const chunkedRes = await new Promise((resolve, reject) => {
        const parsed = new URL(`${smallSrv.url}/api/admin/catalog/apk?channel=beta&version_code=44&version_name=2.5.0-beta`);
        const req = http.request(
          {
            hostname: parsed.hostname,
            port: parsed.port,
            method: 'PUT',
            path: `${parsed.pathname}${parsed.search}`,
            headers: {
              Cookie: loginSession.cookieHeader,
              'X-CSRF-Token': loginSession.jar.joif_csrf,
              'Content-Type': 'application/octet-stream',
              'Transfer-Encoding': 'chunked'
            }
          },
          (res) => {
            let body = '';
            res.on('data', (c) => { body += c; });
            res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(body || '{}') }));
          }
        );
        req.on('error', (err) => {
          // Si el socket se cierra después de recibir respuesta, ignorar ECONNRESET al escribir de más
          if (err.code !== 'ECONNRESET' && err.code !== 'EPIPE') reject(err);
        });
        req.write(Buffer.alloc(20 * 1024, 0x41));
        req.write(Buffer.alloc(20 * 1024, 0x42)); // supera 32 KB -> debe cortar con 413
        req.end();
      });
      assert.equal(chunkedRes.status, 413);
      assert.equal(chunkedRes.body.code, 'APK_TOO_LARGE');
    } finally {
      smallApp.closeResources();
      await smallSrv.close();
    }
  });

  await t.test('8. Audit Log persiste en disco, registra acciones críticas de Auspex y redacta secretos', async () => {
    // Ejecutar acciones críticas de Auspex
    await fetch(`${serverHandle.url}/api/admin/auspex/servers`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        server_id: 'vip-audit-01',
        tier: 'VIP',
        host: 'audit1.joif.net',
        max_capacity: 200,
        catalog_cfg: { country_code: 'BR' }
      })
    });
    await fetch(`${serverHandle.url}/api/admin/auspex/servers/vip-audit-01/drain`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ drain_in_hours: 6 })
    });
    await fetch(`${serverHandle.url}/api/admin/auspex/servers/vip-audit-01`, {
      method: 'DELETE',
      headers: adminHeaders
    });
    await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ username: 'auditvip1', password: 'SuperSecretPassword999', days: 30 })
    });
    await fetch(`${serverHandle.url}/api/admin/auspex/users/usr_audit/ban`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ reason: 'Token leaked joif_live_abcdef1234567890' })
    });
    await fetch(`${serverHandle.url}/api/admin/auspex/publish-catalog`, {
      method: 'POST',
      headers: adminHeaders
    });

    await auditLog.flush();

    const logRes = await fetch(`${serverHandle.url}/api/admin/audit-log`, { headers: adminHeaders });
    assert.equal(logRes.status, 200);
    const logData = await logRes.json();
    assert.equal(logData.ok, true);
    assert.ok(Array.isArray(logData.events));
    const actions = new Set(logData.events.map((e) => e.action));
    assert.ok(actions.has('CATALOG_DRAFT_SAVED'));
    assert.ok(actions.has('CATALOG_PUBLISHED'));
    assert.ok(actions.has('CATALOG_ROLLBACK'));
    assert.ok(actions.has('CATALOG_APK_UPLOADED'));
    assert.ok(actions.has('AUSPEX_SERVER_CREATED'));
    assert.ok(actions.has('AUSPEX_SERVER_DRAINED'));
    assert.ok(actions.has('AUSPEX_SERVER_DELETED'));
    assert.ok(actions.has('AUSPEX_USER_CREATED'));
    assert.ok(actions.has('AUSPEX_USER_BANNED'));
    assert.ok(actions.has('AUSPEX_CATALOG_PUBLISHED'));

    // Ningún secreto ni contraseña en texto plano en la respuesta ni en el archivo en disco
    const serialized = JSON.stringify(logData.events);
    assert.equal(serialized.includes('SuperSecretPassword999'), false);
    assert.equal(serialized.includes('joif_live_abcdef1234567890'), false);
    assert.ok(fs.existsSync(auditPath));
    const diskJson = JSON.parse(fs.readFileSync(auditPath, 'utf8'));
    assert.ok(Array.isArray(diskJson) && diskJson.length === logData.events.length);

    // Verificar redactSecrets directamente
    assert.ok(redactSecrets('Bearer tok_secret_1234567890').includes('[REDACTED]'));
  });

  await t.test('9. Cloudflare Access JWT (Cf-Access-Jwt-Assertion) validado contra JWKS con caché TTL 1h', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubJwk = publicKey.export({ format: 'jwk' });
    pubJwk.kid = 'cf-kid-01';
    pubJwk.use = 'sig';
    pubJwk.alg = 'RS256';

    let jwksFetches = 0;
    const cfApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      cfAccessTeamDomain: 'joif.cloudflareaccess.com',
      cfAccessAud: 'aud_joif_panel_2026_exact',
      cfAccessFetcher: async (url) => {
        assert.equal(url, 'https://joif.cloudflareaccess.com/cdn-cgi/access/certs');
        jwksFetches += 1;
        return { ok: true, status: 200, json: async () => ({ keys: [pubJwk] }) };
      },
      auditLog,
      autoStartTelegram: false
    });
    const cfServer = await makeTestServer(cfApp.app);

    const signCfJwt = (payloadOverrides = {}) => {
      const header = { alg: 'RS256', kid: 'cf-kid-01', typ: 'JWT' };
      const nowSec = Math.floor(Date.now() / 1000);
      const payload = {
        aud: ['aud_joif_panel_2026_exact'],
        email: 'owner@joif.net',
        exp: nowSec + 600,
        iat: nowSec,
        iss: 'https://joif.cloudflareaccess.com',
        sub: 'sub-owner-1',
        ...payloadOverrides
      };
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const sig = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`, 'utf8'), privateKey).toString('base64url');
      return `${h}.${p}.${sig}`;
    };

    try {
      // Sin header Cf-Access-Jwt-Assertion -> 401 CF_ACCESS_INVALID
      const missingRes = await fetch(`${cfServer.url}/api/admin/audit-log`, { headers: adminHeaders });
      assert.equal(missingRes.status, 401);
      const missingData = await missingRes.json();
      assert.equal(missingData.code, 'CF_ACCESS_INVALID');

      // Audiencia incorrecta -> 401
      const wrongAudRes = await fetch(`${cfServer.url}/api/admin/audit-log`, {
        headers: { ...adminHeaders, 'Cf-Access-Jwt-Assertion': signCfJwt({ aud: ['wrong_aud'] }) }
      });
      assert.equal(wrongAudRes.status, 401);

      // Token CF Access válido -> 200 y caché JWKS reutilizada (1 solo fetch en 2 llamadas)
      const validJwt = signCfJwt();
      const ok1 = await fetch(`${cfServer.url}/api/admin/audit-log`, {
        headers: { ...adminHeaders, 'Cf-Access-Jwt-Assertion': validJwt }
      });
      assert.equal(ok1.status, 200);
      const ok2 = await fetch(`${cfServer.url}/api/admin/audit-log`, {
        headers: { ...adminHeaders, 'Cf-Access-Jwt-Assertion': validJwt }
      });
      assert.equal(ok2.status, 200);
      assert.equal(jwksFetches, 1, 'JWKS debe quedar cacheado con TTL 1h');
    } finally {
      cfApp.closeResources();
      await cfServer.close();
    }
  });
});

test('Fase 4: VIP_SEAT (CLAIM_ANY_HWID & PREBOUND_HWID), reset-binding, transfer, redacción de activation_code y UI', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-portal-f4-'));
  const dbPath = path.join(tmpDir, 'portal.sqlite');
  const auditPath = path.join(tmpDir, 'audit.json');
  const database = createDatabase({ dbPath });
  const auditLog = createAuditLog({ filePath: auditPath, maxEntries: 100 });

  const capturedCalls = [];
  const fakeAuspexClient = createAuspexClient({
    primaryUrl: 'https://sync.test.local',
    adminSecret: 'auspex_admin_test_secret_123456',
    fetcher: async (url, init) => {
      const u = new URL(url);
      const body = init.body ? JSON.parse(init.body) : null;
      capturedCalls.push({ method: init.method, pathname: u.pathname, body });

      if (init.method === 'POST' && u.pathname === '/api/v1/admin/users' && body?.auth_mode === 'VIP_SEAT') {
        const seats = Array.from({ length: body.seats || 1 }, (_, i) => ({
          user_id: `vip:seat_f400${i + 1}`,
          seat_id: `seat_f400${i + 1}`,
          username: `v_${String(i + 1).padStart(24, '0')}`,
          hwid: Array.isArray(body.seat_hwids) ? (body.seat_hwids[i] || null) : null,
          status: 'PENDING_ACTIVATION',
          activation_mode: body.activation_mode || 'CLAIM_ANY_HWID',
          activation_code: `JFVPN-SECRET-CODE-${i + 1}`,
          activation_code_raw: `JFVPNSECRETCODE${i + 1}`,
          binding_version: 1
        }));
        return new Response(JSON.stringify({ ok: true, subscription_id: 'sub_vip_f4', expires_at: '2027-01-01T00:00:00.000Z', seats }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' }
        });
      }

      if (init.method === 'POST' && u.pathname.endsWith('/reset-binding')) {
        return new Response(JSON.stringify({
          ok: true,
          user_id: 'vip:seat_f4001',
          seat_id: 'seat_f4001',
          username: 'v_000000000000000000000001',
          status: 'PENDING_ACTIVATION',
          binding_version: 2,
          activation_code: 'RESET-CODE-9999',
          activation_code_raw: 'RESETCODE9999'
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }

      if (init.method === 'POST' && u.pathname.endsWith('/transfer')) {
        if (!body?.override_limit && u.pathname.includes('limit')) {
          return new Response(JSON.stringify({ ok: false, code: 'TRANSFER_LIMIT_REACHED', error: 'Límite alcanzado' }), {
            status: 409,
            headers: { 'Content-Type': 'application/json' }
          });
        }
        return new Response(JSON.stringify({
          ok: true,
          user_id: 'vip:seat_f4001',
          seat_id: 'seat_f4001',
          username: 'v_000000000000000000000001',
          status: 'ACTIVE',
          hwid: body?.new_hwid || 'NEW_HWID_1234',
          binding_version: 3,
          transfer_count: 1,
          max_transfers_per_cycle: 2,
          activation_code: 'TRF-CODE-8888'
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }

      return new Response(JSON.stringify({ ok: true, users: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
  });

  const portalApp = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient: fakeAuspexClient,
    auditLog,
    autoStartTelegram: false
  });
  const serverHandle = await makeTestServer(portalApp.app);
  const { adminHeaders } = await loginAdminWithCookies(serverHandle.url, TEST_ADMIN_PASS);

  try {
    await t.test('1. Alta VIP_SEAT CLAIM_ANY_HWID y PREBOUND_HWID con validaciones estrictas', async () => {
      // Rechaza PREBOUND_HWID sin seat_hwids
      const badPre = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ auth_mode: 'VIP_SEAT', activation_mode: 'PREBOUND_HWID', days: 30 })
      });
      assert.equal(badPre.status, 400);
      assert.ok((await badPre.json()).fields.seat_hwids);

      // CLAIM_ANY_HWID (sin HWID)
      const okClaim = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          auth_mode: 'VIP_SEAT',
          seats: 2,
          activation_mode: 'CLAIM_ANY_HWID',
          days: 30,
          quota_bytes: 53687091200,
          alias: 'VIP Familia',
          reseller_id: 'res_01',
          max_transfers_per_cycle: 3
        })
      });
      assert.equal(okClaim.status, 201);
      const dClaim = await okClaim.json();
      assert.equal(dClaim.seats.length, 2);
      assert.equal(dClaim.seats[0].activation_code, 'JFVPN-SECRET-CODE-1');

      // PREBOUND_HWID con lista de HWIDs
      const okPre = await fetch(`${serverHandle.url}/api/admin/auspex/users`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          auth_mode: 'VIP_SEAT',
          activation_mode: 'PREBOUND_HWID',
          seat_hwids: ['HWID_PRE_0001', 'HWID_PRE_0002'],
          days: 60
        })
      });
      assert.equal(okPre.status, 201);
      assert.equal(capturedCalls[capturedCalls.length - 1].body.seats, 2);
      assert.deepEqual(capturedCalls[capturedCalls.length - 1].body.seat_hwids, ['HWID_PRE_0001', 'HWID_PRE_0002']);
    });

    await t.test('2. Reset-binding, transfer (y path traversal 400)', async () => {
      const rReset = await fetch(`${serverHandle.url}/api/admin/auspex/users/vip%3Aseat_f4001/reset-binding`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ activation_mode: 'CLAIM_ANY_HWID', clear_hwid: true })
      });
      assert.equal(rReset.status, 200);
      assert.equal((await rReset.json()).activation_code, 'RESET-CODE-9999');

      const rTrfLimit = await fetch(`${serverHandle.url}/api/admin/auspex/users/vip%3Aseat_limit/transfer`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ new_hwid: 'NEW_HWID_1234' })
      });
      assert.equal(rTrfLimit.status, 409);

      const rTrfForce = await fetch(`${serverHandle.url}/api/admin/auspex/users/vip%3Aseat_limit/transfer`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ new_hwid: 'NEW_HWID_1234', new_device_token: 'tok_super_secret_123456', override_limit: true })
      });
      assert.equal(rTrfForce.status, 200);
      assert.equal((await rTrfForce.json()).activation_code, 'TRF-CODE-8888');

      // Path traversal bloqueado en rutas Express y en auspex-client.js
      for (const p of ['/api/admin/auspex/users/usr..evil/reset-binding', '/api/admin/auspex/users/usr..evil/transfer']) {
        const trav = await fetch(`${serverHandle.url}${p}`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({})
        });
        assert.equal(trav.status, 400);
      }
      await assert.rejects(() => fakeAuspexClient.resetBindingUser('..'), (err) => err.status === 400 && err.code === 'FIELD_INVALID');
      await assert.rejects(() => fakeAuspexClient.transferUser('..'), (err) => err.status === 400 && err.code === 'FIELD_INVALID');
    });

    await t.test('3. Audit log NUNCA guarda activation_code / tokens y redactSecrets los enmascara', async () => {
      const logRes = await fetch(`${serverHandle.url}/api/admin/audit-log?limit=20`, { headers: adminHeaders });
      assert.equal(logRes.status, 200);
      const serialized = JSON.stringify(await logRes.json());
      assert.equal(serialized.includes('JFVPN-SECRET-CODE-1'), false);
      assert.equal(serialized.includes('RESET-CODE-9999'), false);
      assert.equal(serialized.includes('TRF-CODE-8888'), false);
      assert.equal(serialized.includes('tok_super_secret_123456'), false);

      assert.equal(redactSecrets('activation_code=ABCD-1234'), 'activation_code=[REDACTED]');
      assert.equal(redactSecrets('{"activation_code": "SECRET123", "ssh_pass": "PASS99"}').includes('SECRET123'), false);
    });

    await t.test('4. public/index.html + public/users-ui.js exponen UI VIP Seat, Resetear Binding, Cambiar Dispositivo y aviso canal/firma', () => {
      const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
      const usersUi = fs.readFileSync(path.join(__dirname, 'public', 'users-ui.js'), 'utf8');
      assert.ok(html.includes('btnModeVipSeatClaim'));
      assert.ok(html.includes('btnModeVipSeatPrebound'));
      assert.ok(html.includes('auspexSeatCodesGrid'));
      assert.ok(usersUi.includes("action: 'reset-binding'") && usersUi.includes('Resetear Binding'));
      assert.ok(usersUi.includes("action: 'transfer'") && usersUi.includes('Transferir Dispositivo'));
      assert.ok(html.includes('OTA') && html.includes('Amazon Appstore') && html.includes('Play App Signing'));
    });
  } finally {
    await new Promise((r) => setTimeout(r, 50));
    portalApp.closeResources();
    await serverHandle.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Regresión CLOUD-12 / CLOUD-21 / catalog-ui.js: failover 502/530, Cache-Control sin immutable y sintaxis JS', async (t) => {
  await t.test('1. CLOUD-12: auspex-client hace failover al standby ante 502 y 530', async () => {
    for (const statusCode of [502, 530]) {
      const calledUrls = [];
      const client = createAuspexClient({
        primaryUrl: 'https://primary.auspex.test',
        standbyUrl: 'https://standby.auspex.test',
        adminSecret: 'auspex_admin_test_secret_123456',
        fetcher: async (url) => {
          calledUrls.push(url);
          if (url.startsWith('https://primary.auspex.test')) {
            return new Response('Bad Gateway', { status: statusCode });
          }
          return new Response(JSON.stringify({ ok: true, servers: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          });
        }
      });

      const res = await client.getOverview();
      assert.equal(res.ok, true);
      assert.equal(res.target, 'standby');
      assert.equal(res.failover, true);
      assert.equal(calledUrls.length, 2);
      assert.ok(calledUrls[0].startsWith('https://primary.auspex.test'));
      assert.ok(calledUrls[1].startsWith('https://standby.auspex.test'));
    }
  });

  await t.test('2. CLOUD-21: /catalog-ui.js responde Cache-Control sin immutable (no-cache)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-portal-c21-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite') });
    const portalApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      autoStartTelegram: false
    });
    const serverHandle = await makeTestServer(portalApp.app);
    try {
      const res = await fetch(`${serverHandle.url}/catalog-ui.js`);
      assert.equal(res.status, 200);
      const cc = String(res.headers.get('cache-control') || '').toLowerCase();
      assert.equal(cc.includes('immutable'), false, `Cache-Control no debe contener immutable: ${cc}`);
      assert.ok(cc.includes('no-cache') || cc.includes('must-revalidate'), `Cache-Control debe revalidar: ${cc}`);
    } finally {
      portalApp.closeResources();
      await serverHandle.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('3. Validación sintáctica JS (node --check) de public/catalog-ui.js', () => {
    const { execFileSync } = require('node:child_process');
    const catalogUiPath = path.join(__dirname, 'public', 'catalog-ui.js');
    execFileSync(process.execPath, ['--check', catalogUiPath], { stdio: 'pipe' });
  });
});

test('Auditoría run-1 (P0-P3): CF Access fail-closed, Reseller IDOR/límites, TOCTOU/Telegram, JWT revocación, ChytaPay y SSRF', async (t) => {
  await t.test('1. P0: CF Access falla cerrado ante configuración parcial y exige assertion en POST /api/admin/login', async () => {
    assert.throws(
      () => createApp({ cfAccessTeamDomain: 'joif.cloudflareaccess.com', cfAccessAud: '', autoStartTelegram: false }),
      /Configuración parcial de Cloudflare Access/i
    );
    assert.throws(
      () => createApp({ requireCfAccess: true, cfAccessTeamDomain: '', cfAccessAud: '', autoStartTelegram: false }),
      /REQUIRE_CF_ACCESS=true/i
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-p0-cf-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const appBundle = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      autoStartTelegram: false,
      cfAccessVerifier: {
        enabled: true,
        verify: async (tok) => (tok === 'valid-cf-jwt' ? { valid: true, email: 'owner@joif.net', sub: 'u1' } : { valid: false, reason: 'BAD' })
      }
    });
    const srv = await makeTestServer(appBundle.app);
    try {
      const noHeader = await fetch(`${srv.url}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: TEST_ADMIN_PASS })
      });
      assert.equal(noHeader.status, 401);
      assert.equal((await noHeader.json()).code, 'CF_ACCESS_INVALID');

      const withHeader = await fetch(`${srv.url}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'cf-access-jwt-assertion': 'valid-cf-jwt' },
        body: JSON.stringify({ password: TEST_ADMIN_PASS })
      });
      assert.equal(withHeader.status, 200);
      const cfBody = await withHeader.json();
      assert.equal(cfBody.token, undefined);
      assert.ok(cfBody.csrf_token);
      assert.ok(withHeader.headers.getSetCookie().some((c) => c.startsWith('joif_admin_session=')));
    } finally {
      appBundle.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('2. P0: TRUSTED_PROXY_CIDRS acota qué proxies pueden inyectar CF-Connecting-IP', () => {
    const reqFromDocker = {
      socket: { remoteAddress: '172.17.0.1' },
      headers: { 'cf-connecting-ip': '198.51.100.77' }
    };
    assert.equal(getClientIpFromRequest(reqFromDocker, true, ['127.0.0.1', '::1']), '172.17.0.1');
    assert.equal(getClientIpFromRequest(reqFromDocker, true, ['172.16.0.0/12']), '198.51.100.77');
  });

  await t.test('3. P1: Reseller IDOR aislado por api_key_id y cumplimiento estricto de daily_limit y cotas', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-p1-reseller-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    await database.ready;

    // Mock Edge local para aceptar altas y bajas SSH
    const edgeDeleted = [];
    const mockEdge = http.createServer((req, res) => {
      if (req.method === 'DELETE') edgeDeleted.push(req.url);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise((r) => mockEdge.listen(0, '127.0.0.1', r));
    const edgePort = mockEdge.address().port;

    await database.query(
      `INSERT INTO servers (id, name, country_code, country_name, flag, domain, ip, api_url, api_secret, daily_limit, is_active)
       VALUES ('srv-r1', 'Node R1', 'US', 'USA', '🇺🇸', 'us1.joif.net', '1.2.3.4', ?, 'sec', 5, 1)`,
      [`http://127.0.0.1:${edgePort}`]
    );
    await database.query(
      `INSERT INTO accounts (server_id, username, password, created_by_ip, expires_at, api_key_id)
       VALUES ('srv-r1', 'pubuser1', '', '203.0.113.10', datetime('now', '+2 days'), NULL)`
    );

    const keyA = 'joif_live_' + 'a'.repeat(48);
    const keyB = 'joif_live_' + 'b'.repeat(48);
    await database.query("INSERT INTO api_keys (key_token, name, daily_limit) VALUES (?, 'Reseller A', 1)", [keyA]);
    await database.query("INSERT INTO api_keys (key_token, name, daily_limit) VALUES (?, 'Reseller B', 5)", [keyB]);

    const appBundle = createApp({ database, adminPassword: TEST_ADMIN_PASS, autoStartTelegram: false });
    const srv = await makeTestServer(appBundle.app);

    try {
      // Rechaza expiration_days > 365 y connection_limit > 10
      const badDays = await fetch(`${srv.url}/api/v1/reseller/ssh/create`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${keyA}` },
        body: JSON.stringify({ username: 'resuser1', password: 'pass1234', expiration_days: 9999 })
      });
      assert.equal(badDays.status, 400);

      // Reseller A crea 1 cuenta (su límite diario es 1)
      const createA1 = await fetch(`${srv.url}/api/v1/reseller/ssh/create`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${keyA}` },
        body: JSON.stringify({ username: 'resuser1', password: 'pass1234', expiration_days: 30, connection_limit: 2, vps_id: 'srv-r1' })
      });
      assert.equal(createA1.status, 201);

      // Reseller A intenta una 2da cuenta el mismo día -> bloqueado 429 por api_keys.daily_limit
      const createA2 = await fetch(`${srv.url}/api/v1/reseller/ssh/create`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${keyA}` },
        body: JSON.stringify({ username: 'resuser2', password: 'pass1234', expiration_days: 30, vps_id: 'srv-r1' })
      });
      assert.equal(createA2.status, 429);

      // Reseller B NO ve la cuenta de Reseller A ni la pública en /list, /info ni puede /delete
      const listB = await fetch(`${srv.url}/api/v1/reseller/ssh/list`, {
        headers: { Authorization: `Bearer ${keyB}` }
      });
      assert.equal(listB.status, 200);
      assert.equal((await listB.json()).accounts.length, 0);

      const infoAFromB = await fetch(`${srv.url}/api/v1/reseller/ssh/info/resuser1`, {
        headers: { Authorization: `Bearer ${keyB}` }
      });
      assert.equal(infoAFromB.status, 404);

      const delAFromB = await fetch(`${srv.url}/api/v1/reseller/ssh/delete/resuser1`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${keyB}` }
      });
      assert.equal(delAFromB.status, 404);

      const delPubFromB = await fetch(`${srv.url}/api/v1/reseller/ssh/delete/pubuser1`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${keyB}` }
      });
      assert.equal(delPubFromB.status, 404);
      assert.equal(edgeDeleted.length, 0);

      // Reseller A sí puede borrar su propia cuenta
      const delOwn = await fetch(`${srv.url}/api/v1/reseller/ssh/delete/resuser1`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${keyA}` }
      });
      assert.equal(delOwn.status, 200);
      assert.equal(edgeDeleted.length, 1);
    } finally {
      appBundle.closeResources();
      await srv.close();
      await new Promise((r) => mockEdge.close(r));
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('4. P1: TOCTOU concurrente bloqueado en /api/public/create-account y código Telegram atómico', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-p1-toctou-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    await database.ready;

    // Mock Edge con retardo de 80ms para forzar interleaving concurrente
    const mockEdge = http.createServer((req, res) => {
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      }, 80);
    });
    await new Promise((r) => mockEdge.listen(0, '127.0.0.1', r));
    const edgePort = mockEdge.address().port;

    await database.query(
      `INSERT INTO servers (id, name, country_code, country_name, flag, domain, ip, api_url, api_secret, daily_limit, is_active)
       VALUES ('srv-pub', 'Node Pub', 'US', 'USA', '🇺🇸', 'pub.joif.net', '1.2.3.5', ?, 'sec', 10, 1)`,
      [`http://127.0.0.1:${edgePort}`]
    );
    await database.query("UPDATE admin_config SET value = 'true' WHERE key = 'telegram_verification_enabled'");

    const appBundle = createApp({ database, adminPassword: TEST_ADMIN_PASS, autoStartTelegram: false });
    const srv = await makeTestServer(appBundle.app);

    try {
      // Un error de formato NO debe consumir el código de Telegram
      const code1 = await appBundle.telegramService.generateCode('tg-user-1', 'tester');
      const badPassRes = await fetch(`${srv.url}/api/public/create-account`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ serverId: 'srv-pub', username: 'usrvalid1', password: '12', telegramCode: code1 })
      });
      assert.equal(badPassRes.status, 400);

      // 3 solicitudes concurrentes con el mismo código Telegram: SOLO 1 debe tener éxito (201)
      const raceSameCode = await Promise.all([1, 2, 3].map((idx) =>
        fetch(`${srv.url}/api/public/create-account`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ serverId: 'srv-pub', username: `usrrace${idx}`, password: 'pass1234', telegramCode: code1 })
        })
      ));
      const createdWithOneCode = raceSameCode.filter((r) => r.status === 201).length;
      assert.equal(createdWithOneCode, 1, 'Un código Telegram de uso único solo puede consumirse 1 vez en concurrencia');

      // Ahora con 3 códigos distintos en paralelo desde la misma IP (ya hay 1 creada): solo 1 más puede crearse (máx 2/24h por IP)
      const c2 = await appBundle.telegramService.generateCode('tg-user-2', 'u2');
      const c3 = await appBundle.telegramService.generateCode('tg-user-3', 'u3');
      const c4 = await appBundle.telegramService.generateCode('tg-user-4', 'u4');
      const raceIpCap = await Promise.all([c2, c3, c4].map((code, i) =>
        fetch(`${srv.url}/api/public/create-account`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ serverId: 'srv-pub', username: `usrcap${i}`, password: 'pass1234', telegramCode: code })
        })
      ));
      const createdInSecondWave = raceIpCap.filter((r) => r.status === 201).length;
      assert.equal(createdInSecondWave, 1, 'La reserva atómica de cuota IP debe permitir máximo 2 cuentas totales por IP');
    } finally {
      appBundle.closeResources();
      await srv.close();
      await new Promise((r) => mockEdge.close(r));
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('5. P2: Cambio de contraseña revoca JWT previo (incluso con JWT_SECRET externo) y bloquea /refresh', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-p2-jwt-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const fixedExternalSecret = 'external_env_jwt_secret_minimum_32_bytes_length_123456';
    const appBundle = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      jwtSecret: fixedExternalSecret,
      autoStartTelegram: false
    });
    const srv = await makeTestServer(appBundle.app);

    try {
      const sess1 = await loginAdminWithCookies(srv.url, TEST_ADMIN_PASS);

      const rotRes = await fetch(`${srv.url}/api/admin/change-password`, {
        method: 'POST',
        headers: sess1.adminHeaders,
        body: JSON.stringify({ current_password: TEST_ADMIN_PASS, new_password: 'NewRotatedAdmin#2026!' })
      });
      assert.equal(rotRes.status, 200);

      // Cookie previa debe fallar tanto en rutas admin como en /refresh
      const staleSettings = await fetch(`${srv.url}/api/admin/settings`, {
        headers: { Cookie: sess1.cookieHeader }
      });
      assert.equal(staleSettings.status, 401);

      const staleRefresh = await fetch(`${srv.url}/api/admin/refresh`, {
        method: 'POST',
        headers: sess1.adminHeaders
      });
      assert.equal(staleRefresh.status, 401);

      // Nuevo login con la nueva contraseña sí funciona
      const sess2 = await loginAdminWithCookies(srv.url, 'NewRotatedAdmin#2026!');
      assert.equal(sess2.res.status, 200);
      const okSettings = await fetch(`${srv.url}/api/admin/settings`, {
        headers: sess2.adminHeaders
      });
      assert.equal(okSettings.status, 200);
    } finally {
      appBundle.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('6. P2/P3: ChytaPay propaga X-Idempotency-Key y devuelve 503 retryable si Auspex falla; SSRF y settings allowlist', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-p2-chytapay-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    let auspexAttempts = 0;
    let capturedIdemHeader = null;
    const mockAuspex = createAuspexClient({
      primaryUrl: 'https://sync.test.local',
      standbyUrl: '',
      adminSecret: 'auspex_secret_12345678901234567890',
      fetcher: async (url, init) => {
        auspexAttempts += 1;
        capturedIdemHeader = init.headers['X-Idempotency-Key'];
        if (auspexAttempts === 1) {
          return new Response(JSON.stringify({ error: 'down' }), { status: 503, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(JSON.stringify({ ok: true, renewed_count: 1 }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
    });

    const appBundle = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      auspexClient: mockAuspex,
      chytapayEnabled: true,
      chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
      autoStartTelegram: false
    });
    const srv = await makeTestServer(appBundle.app);

    try {
      await database.query(
        `INSERT INTO payment_orders (order_id, subscription_id, days, expected_amount_cents, currency, status, created_at_ms)
         VALUES (?, ?, ?, ?, ?, 'PENDING', ?)`,
        ['ord-retry-001', 'sub_123', 30, 500, 'USD', Date.now()]
      );
      const nowSec = Math.floor(Date.now() / 1000);
      const rawBody = JSON.stringify({
        order_id: 'ord-retry-001',
        subscription_id: 'sub_123',
        status: 'PAID',
        event_type: 'PAYMENT_PAID',
        amount: 5,
        currency: 'USD',
        days: 30
      });
      const sig = signChytapay(TEST_WEBHOOK_SECRET, String(nowSec), rawBody);

      // 1er intento: Auspex responde 503 -> Portal responde 503 (NO 200 varado)
      const res1 = await fetch(`${srv.url}/api/webhooks/chytapay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Chytapay-Timestamp': String(nowSec), 'X-Chytapay-Signature': sig },
        body: rawBody
      });
      assert.equal(res1.status, 503);
      assert.equal(capturedIdemHeader, 'ord-retry-001');

      // 2do intento (reintento de ChytaPay con mismo order_id): Auspex responde 200 -> Portal procesa OK
      const res2 = await fetch(`${srv.url}/api/webhooks/chytapay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Chytapay-Timestamp': String(nowSec), 'X-Chytapay-Signature': sig },
        body: rawBody
      });
      assert.equal(res2.status, 200);
      assert.equal((await res2.json()).processed, true);

      // SSRF / HTTP remoto bloqueado en POST /api/admin/servers + headers defensivos + settings allowlist
      const adminSess = await loginAdminWithCookies(srv.url, TEST_ADMIN_PASS);
      const adminHeaders = adminSess.adminHeaders;
      const badMeta = await fetch(`${srv.url}/api/admin/servers`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ id: 'imds', name: 'IMDS', domain: 'x.joif.net', ip: '169.254.169.254', api_url: 'http://169.254.169.254/opc/v2/instance/' })
      });
      assert.equal(badMeta.status, 400);
      assert.equal(badMeta.headers.get('x-frame-options'), 'DENY');

      const badHttp = await fetch(`${srv.url}/api/admin/servers`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ id: 'plain', name: 'Plain', domain: 'x.joif.net', ip: '1.2.3.4', api_url: 'http://1.2.3.4:3000' })
      });
      assert.equal(badHttp.status, 400);

      // GET /api/admin/settings redacta telegram_bot_token y POST /api/admin/settings rechaza claves desconocidas
      await fetch(`${srv.url}/api/admin/settings`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ settings: { telegram_bot_token: '999:SECRET_TG', arbitrary_injected_key: 'bad' } })
      });
      const getSettings = await fetch(`${srv.url}/api/admin/settings`, { headers: adminHeaders });
      const sBody = await getSettings.json();
      assert.equal(sBody.configs.telegram_bot_token, undefined);
      assert.equal(sBody.configs.telegram_bot_token_configured, true);
      assert.equal(sBody.configs.arbitrary_injected_key, undefined);
    } finally {
      appBundle.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

test('Fase 0 Security Hardening: Cookie/CSRF, CSP sin CDN, scrypt async, ChytaPay fraude, SSRF DNS Rebinding, LRU y Hash-Chain', async (t) => {
  await t.test('1. Auth Admin: x-admin-password bloqueado fuera de /login, Cookie HttpOnly+CSRF, /session, /logout y change-password con current_password + Telegram', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f0-auth-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const tgAlerts = [];
    const auditLog = createAuditLog({
      dataDir: tmpDir,
      telegramBotToken: '999999:FAKE_TOKEN_FOR_AUDIT_TEST_123456',
      telegramChatId: '-100123456',
      fetcher: async (_url, init) => {
        tgAlerts.push(JSON.parse(init.body));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
    });

    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    let appBundle;
    let srv;
    try {
      // NODE_ENV=production sin REQUIRE_CF_ACCESS debe fallar cerrado (throw)
      assert.throws(
        () => createApp({ database, adminPassword: TEST_ADMIN_PASS, autoStartTelegram: false }),
        /REQUIRE_CF_ACCESS=true exige configurar CF_ACCESS_TEAM_DOMAIN/
      );

      appBundle = createApp({
        database,
        adminPassword: TEST_ADMIN_PASS,
        requireCfAccess: false,
        trustProxy: true,
        auditLog,
        autoStartTelegram: false
      });
      srv = await makeTestServer(appBundle.app);

      // x-admin-password rechazado en rutas admin
      const hdrBlocked = await fetch(`${srv.url}/api/admin/settings`, {
        headers: { 'x-admin-password': TEST_ADMIN_PASS }
      });
      assert.equal(hdrBlocked.status, 401);
      assert.equal((await hdrBlocked.json()).code, 'ADMIN_HEADER_PASSWORD_DISABLED');

      // Login tras proxy HTTPS emite cookies HttpOnly + Secure + SameSite=Strict + CSRF
      const loginSess = await loginAdminWithCookies(srv.url, TEST_ADMIN_PASS, { 'X-Forwarded-Proto': 'https' });
      assert.equal(loginSess.res.status, 200);
      const cookieLine = loginSess.setCookies.find((c) => c.startsWith('joif_admin_session='));
      assert.ok(/HttpOnly/i.test(cookieLine) && /SameSite=Strict/i.test(cookieLine) && /;\s*Secure\b/i.test(cookieLine));

      // GET /api/admin/session devuelve estado autenticado
      const sessRes = await fetch(`${srv.url}/api/admin/session`, {
        headers: { Cookie: loginSess.cookieHeader }
      });
      assert.equal(sessRes.status, 200);
      assert.equal((await sessRes.json()).authenticated, true);

      // Mutación con cookie SIN X-CSRF-Token -> 403 CSRF_INVALID
      const noCsrfRes = await fetch(`${srv.url}/api/admin/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: loginSess.cookieHeader },
        body: JSON.stringify({ settings: { site_title: 'Hijacked' } })
      });
      assert.equal(noCsrfRes.status, 403);
      assert.equal((await noCsrfRes.json()).code, 'CSRF_INVALID');

      // change-password sin current_password -> 400
      const missingCurRes = await fetch(`${srv.url}/api/admin/change-password`, {
        method: 'POST',
        headers: loginSess.adminHeaders,
        body: JSON.stringify({ new_password: 'NewPassValid#123' })
      });
      assert.equal(missingCurRes.status, 400);
      assert.equal((await missingCurRes.json()).code, 'CURRENT_PASSWORD_REQUIRED');

      // change-password con current_password errónea -> 401
      const wrongCurRes = await fetch(`${srv.url}/api/admin/change-password`, {
        method: 'POST',
        headers: loginSess.adminHeaders,
        body: JSON.stringify({ current_password: 'WrongPassword!', new_password: 'NewPassValid#123' })
      });
      assert.equal(wrongCurRes.status, 401);

      // change-password válido -> 200, auditLog, alerta Telegram, limpia cookie e invalida sesión previa
      const okChangeRes = await fetch(`${srv.url}/api/admin/change-password`, {
        method: 'POST',
        headers: loginSess.adminHeaders,
        body: JSON.stringify({ current_password: TEST_ADMIN_PASS, new_password: 'NewPassValid#123' })
      });
      assert.equal(okChangeRes.status, 200);
      await auditLog.flush();
      assert.ok(tgAlerts.some((m) => String(m.text).includes('Contraseña Admin modificada')));
      assert.ok(auditLog.getRecent(10).some((e) => e.action === 'ADMIN_PASSWORD_CHANGED'));

      // Logout limpia cookies limpiamente en nueva sesión
      const sess2 = await loginAdminWithCookies(srv.url, 'NewPassValid#123');
      assert.equal(sess2.res.status, 200);
      const logoutRes = await fetch(`${srv.url}/api/admin/logout`, {
        method: 'POST',
        headers: sess2.adminHeaders
      });
      assert.equal(logoutRes.status, 200);
      const logoutCookies = logoutRes.headers.getSetCookie();
      assert.ok(logoutCookies.some((c) => c.startsWith('joif_admin_session=;') || c.includes('Max-Age=0')));
      await auditLog.flush();
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
      if (appBundle) appBundle.closeResources();
      if (srv) await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('2. CSP estricta, CSS/JS locales sin CDNs externos ni localStorage de token y sintaxis JS válida', async () => {
    const { execFileSync } = require('node:child_process');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f0-csp-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const appBundle = createApp({ database, adminPassword: TEST_ADMIN_PASS, autoStartTelegram: false });
    const srv = await makeTestServer(appBundle.app);

    try {
      const indexHtml = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
      const appJs = fs.readFileSync(path.join(__dirname, 'public', 'app.js'), 'utf8');
      const catalogJs = fs.readFileSync(path.join(__dirname, 'public', 'catalog-ui.js'), 'utf8');
      const themeJs = fs.readFileSync(path.join(__dirname, 'public', 'theme-init.js'), 'utf8');
      assert.equal(fs.existsSync(path.join(__dirname, 'public', 'styles.css')), true);
      assert.equal(fs.existsSync(path.join(__dirname, 'public', 'vendor', 'fontawesome', 'css', 'all.min.css')), true);

      // Sin CDNs ni handlers inline ni localStorage admin token
      assert.equal(indexHtml.includes('cdn.tailwindcss.com'), false);
      assert.equal(indexHtml.includes('cdnjs.cloudflare.com/ajax'), false);
      assert.equal(indexHtml.includes('fonts.googleapis.com'), false);
      assert.equal(/\son(?:click|change|input|submit|keydown|keyup)=/i.test(indexHtml), false);
      assert.equal(indexHtml.includes('mivpn_admin_token'), false);
      assert.equal(appJs.includes('mivpn_admin_token'), false);
      assert.equal(catalogJs.includes('mivpn_admin_token'), false);

      // Validación sintáctica JS de todos los scripts del frontend
      for (const rel of ['public/theme-init.js', 'public/app.js', 'public/catalog-ui.js']) {
        execFileSync(process.execPath, ['--check', path.join(__dirname, rel)], { stdio: 'pipe' });
      }
      assert.ok(themeJs.includes('admin-domain-mode'));

      const homeRes = await fetch(`${srv.url}/`);
      assert.equal(homeRes.status, 200);
      const csp = String(homeRes.headers.get('content-security-policy') || '');
      assert.ok(csp.includes("default-src 'self'"));
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("object-src 'none'"));
      assert.ok(csp.includes("frame-ancestors 'none'"));
    } finally {
      appBundle.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('3. ChytaPay deshabilitado por defecto (503) y validación antifraude (status, days, amount/currency, stale PROCESSING >120s)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f0-chyta-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const auditLog = createAuditLog({ dataDir: tmpDir });
    let auspexCalls = 0;
    const mockAuspex = createAuspexClient({
      primaryUrl: 'https://sync.test.local',
      adminSecret: 'auspex_secret_12345678901234567890',
      fetcher: async () => {
        auspexCalls += 1;
        return new Response(JSON.stringify({ ok: true, renewed_days: 30 }), { status: 200 });
      }
    });

    // A: Deshabilitado por defecto aun si CHYTAPAY_WEBHOOK_SECRET estuviera presente
    const disabledApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
      autoStartTelegram: false
    });
    const disabledSrv = await makeTestServer(disabledApp.app);
    try {
      const disRes = await fetch(`${disabledSrv.url}/api/webhooks/chytapay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      assert.equal(disRes.status, 503);
      assert.equal((await disRes.json()).code, 'WEBHOOK_DISABLED');
    } finally {
      disabledApp.closeResources();
      await disabledSrv.close();
    }

    // B: Habilitado con validaciones estrictas
    const enabledApp = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      auspexClient: mockAuspex,
      auditLog,
      chytapayEnabled: true,
      chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
      autoStartTelegram: false
    });
    const srv = await makeTestServer(enabledApp.app);

    const postSigned = (obj) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const raw = JSON.stringify(obj);
      const sig = signChytapay(TEST_WEBHOOK_SECRET, ts, raw);
      return fetch(`${srv.url}/api/webhooks/chytapay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Chytapay-Timestamp': ts, 'X-Chytapay-Signature': sig },
        body: raw
      });
    };

    try {
      await database.query(
        `INSERT INTO payment_orders (order_id, subscription_id, days, expected_amount_cents, currency, status, created_at_ms)
         VALUES ('ord_f0_1', 'sub_f0_1', 30, 1000, 'USD', 'PENDING', ?)`,
        [Date.now()]
      );

      // Pending no renueva y NO bloquea la orden para el futuro PAID
      const pendRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'pending', amount: 10, currency: 'USD', days: 30 });
      assert.equal(pendRes.status, 200);
      assert.equal((await pendRes.json()).reason, 'PAYMENT_PENDING');
      assert.equal(auspexCalls, 0);

      // Refunded rechazado sin renovar y auditado
      const refRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'refunded', amount: 10, currency: 'USD', days: 30 });
      assert.equal(refRes.status, 200);
      assert.equal((await refRes.json()).reason, 'PAYMENT_NOT_APPROVED');
      assert.equal(auspexCalls, 0);

      // Days inválido -> 400 FIELD_INVALID (sin fallback silencioso a 30)
      const badDaysRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'PAID', amount: 10, currency: 'USD', days: 'abc' });
      assert.equal(badDaysRes.status, 400);
      assert.equal((await badDaysRes.json()).code, 'FIELD_INVALID');

      // Monto menor o moneda distinta -> 422 ORDER_MISMATCH
      const badAmtRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'PAID', amount: 1, currency: 'USD', days: 30 });
      assert.equal(badAmtRes.status, 422);
      assert.equal((await badAmtRes.json()).code, 'ORDER_MISMATCH');

      const badCurRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'PAID', amount: 10, currency: 'ARS', days: 30 });
      assert.equal(badCurRes.status, 422);
      assert.equal((await badCurRes.json()).code, 'ORDER_MISMATCH');

      // Simular PROCESSING huérfano (> 120s atrás) -> debe reclamarse y procesarse
      await database.query(
        `INSERT INTO webhook_events (provider, event_id, status, payload_hash, updated_at_ms)
         VALUES ('chytapay', 'ord_f0_1', 'PROCESSING', 'stalehash', ?)`,
        [Date.now() - 180000]
      );
      const okPaidRes = await postSigned({ order_id: 'ord_f0_1', subscription_id: 'sub_f0_1', status: 'PAID', amount: 10, currency: 'USD', days: 30 });
      assert.equal(okPaidRes.status, 200);
      assert.equal((await okPaidRes.json()).processed, true);
      assert.equal(auspexCalls, 1);

      await auditLog.flush();
      assert.ok(auditLog.getRecent(20).some((e) => e.action === 'CHYTAPAY_RENEWAL_PROCESSED'));
    } finally {
      enabledApp.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('4. SSRF DNS Rebinding bloqueado, auditLog en renewSubscription, LRU rate-limit y Hash-Chain en audit-log.history.jsonl', async () => {
    // A: DNS Rebinding rechazado en resolveAndValidateEdgeUrl y checkEdgeHealth
    const dnsLocalRebind = await resolveAndValidateEdgeUrl('https://evil-rebind.example.com:3000', {
      lookupFn: async () => [{ address: '127.0.0.1', family: 4 }]
    });
    assert.equal(dnsLocalRebind.valid, false);
    assert.equal(dnsLocalRebind.code, 'SSRF_DNS_REBINDING_BLOCKED');

    const dnsRfc1918Rebind = await resolveAndValidateEdgeUrl('https://internal-vps.example.com', {
      lookupFn: async () => [{ address: '10.0.5.12', family: 4 }]
    });
    assert.equal(dnsRfc1918Rebind.valid, false);
    assert.equal(dnsRfc1918Rebind.code, 'SSRF_DNS_REBINDING_BLOCKED');

    const healthBlocked = await checkEdgeHealth('https://evil-imds.example.com', 'sec', 2000, {
      lookupFn: async () => [{ address: '169.254.169.254', family: 4 }]
    });
    assert.equal(healthBlocked.online, false);
    assert.equal(healthBlocked.code, 'SSRF_DNS_REBINDING_BLOCKED');

    // A2: LRU acotado en rate-limiter y AntibotChallengeCache (maxEntries = 3)
    const { createRateLimiter, AntibotChallengeCache } = require('./server');
    const tinyLimiter = createRateLimiter({ windowMs: 60000, max: 10, maxEntries: 3, getKey: (r) => r.ip });
    for (const ip of ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4', '5.5.5.5']) {
      tinyLimiter({ ip }, { setHeader() {}, status() { return { json() {} }; } }, () => {});
    }
    assert.equal(tinyLimiter.size(), 3);
    tinyLimiter.close();

    const tinyAntibot = new AntibotChallengeCache({ maxEntries: 2 });
    tinyAntibot.recordFailure('9.9.9.1');
    tinyAntibot.recordFailure('9.9.9.2');
    tinyAntibot.recordFailure('9.9.9.3');
    assert.equal(tinyAntibot.failedAttempts.size, 2);
    tinyAntibot.close();

    // B: auditLog en renewSubscription + verificación de Hash-Chain en audit-log.history.jsonl
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f0-chain-'));
    const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
    const auditLog = createAuditLog({ dataDir: tmpDir });
    const mockAuspex = createAuspexClient({
      primaryUrl: 'https://sync.test.local',
      adminSecret: 'auspex_secret_12345678901234567890',
      fetcher: async () => new Response(JSON.stringify({ ok: true, sub_id: 'sub_chain' }), { status: 200 })
    });
    const appBundle = createApp({
      database,
      adminPassword: TEST_ADMIN_PASS,
      auspexClient: mockAuspex,
      auditLog,
      autoStartTelegram: false
    });
    const srv = await makeTestServer(appBundle.app);

    try {
      const adminSess = await loginAdminWithCookies(srv.url, TEST_ADMIN_PASS);
      const renewRes = await fetch(`${srv.url}/api/admin/auspex/subscriptions/sub_chain/renew`, {
        method: 'POST',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ days: 15 })
      });
      assert.equal(renewRes.status, 200);
      await auditLog.flush();

      assert.ok(auditLog.getRecent(10).some((e) => e.action === 'AUSPEX_SUBSCRIPTION_RENEW' && e.resource_id === 'sub_chain'));
      const chainOk = auditLog.verifyHistoryChain();
      assert.equal(chainOk.valid, true);
      assert.ok(chainOk.count >= 2);

      // Detectar adulteración en audit-log.history.jsonl
      const histRaw = fs.readFileSync(auditLog.historyPath, 'utf8').trim().split('\n');
      const tamperedFirst = JSON.parse(histRaw[0]);
      tamperedFirst.summary = 'ALTERED_SUMMARY';
      histRaw[0] = JSON.stringify(tamperedFirst);
      fs.writeFileSync(auditLog.historyPath, histRaw.join('\n') + '\n', 'utf8');
      const chainBroken = auditLog.verifyHistoryChain();
      assert.equal(chainBroken.valid, false);
      assert.equal(chainBroken.reason, 'HASH_ALTERADO');
    } finally {
      appBundle.closeResources();
      await srv.close();
      await database.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

test('Fase 1 - Usuarios BFF hacia Auspex, Export CSV seguro y UI modular', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f1-users-'));
  const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
  await database.ready;
  const auditLog = createAuditLog({ dataDir: tmpDir });

  const auspexCalls = [];
  const sampleUsers = [
    {
      user_id: 'usr_formula_1',
      username: 'vip_cliente01',
      alias: '=cmd|\'/C calc\'!A0',
      tier: 'VIP',
      auth_mode: 'VIP_SEAT',
      status: 'ACTIVE',
      hwid: 'hwid_01',
      seat_id: 'seat_01',
      subscription_id: 'sub_01',
      reseller_id: '+res_evil',
      max_connections: 2,
      expires_at: Date.now() + 10 * 86400000,
      total_bytes_used: 536870912,
      quota_bytes: 5368709120,
      online_sessions_count: 1,
      tags: ['@vip', '-promo'],
      whatsapp: '+5491122334455',
      ban_category: null,
      created_at: Date.now() - 86400000,
      ssh_pass: 'SECRET_SHOULD_NOT_EXPORT',
      activation_code: 'ACT-SECRET-999',
      device_token_hash: 'hash_secret_123'
    }
  ];

  const mockAuspex = createAuspexClient({
    primaryUrl: 'https://sync.test.local',
    adminSecret: 'auspex_secret_12345678901234567890',
    fetcher: async (url, opts = {}) => {
      const parsed = new URL(url);
      const body = opts.body ? JSON.parse(opts.body) : null;
      auspexCalls.push({ method: opts.method, pathname: parsed.pathname, search: Object.fromEntries(parsed.searchParams), body });

      if (opts.method === 'GET' && parsed.pathname === '/api/v1/admin/users') {
        return new Response(JSON.stringify({
          ok: true,
          total: sampleUsers.length,
          page: Number(parsed.searchParams.get('page') || 1),
          limit: Number(parsed.searchParams.get('limit') || 25),
          total_pages: 1,
          facets: { by_status: { ACTIVE: 1, BANNED: 0, SUSPENDED: 0, PENDING_ACTIVATION: 0, DELETED_SOFT: 0 }, online_count: 1 },
          users: sampleUsers
        }), { status: 200 });
      }
      if (parsed.pathname === '/api/v1/admin/users/usr_formula_1/unban' && body?.confirm_abuse !== true) {
        return new Response(JSON.stringify({ ok: false, code: 'ABUSE_CONFIRMATION_REQUIRED', error: 'Requiere confirm_abuse' }), { status: 409 });
      }
      if (parsed.pathname === '/api/v1/admin/users/batch') {
        return new Response(JSON.stringify({ ok: true, action: body.action, total: body.user_ids.length, succeeded: body.user_ids, failed: [] }), { status: 200 });
      }
      if (parsed.pathname.endsWith('/change-password')) {
        return new Response(JSON.stringify({ ok: true, user_id: 'usr_formula_1', username: 'vip_cliente01', ssh_pass: 'Rotado#999', binding_version: 3 }), { status: 200 });
      }
      if (parsed.pathname.endsWith('/reissue-code')) {
        return new Response(JSON.stringify({ ok: true, user_id: 'usr_formula_1', seat_id: 'seat_01', activation_code: 'NEWCODE-1234', binding_version: 4 }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true, user: sampleUsers[0], events: [], sessions: [], notified_nodes: 1 }), { status: 200 });
    }
  });

  const appBundle = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient: mockAuspex,
    auditLog,
    autoStartTelegram: false
  });
  const srv = await makeTestServer(appBundle.app);

  try {
    const adminSess = await loginAdminWithCookies(srv.url, TEST_ADMIN_PASS);

    await t.test('1. Filtros avanzados y paginación en GET /api/admin/auspex/users', async () => {
      const badRes = await fetch(`${srv.url}/api/admin/auspex/users?status=NO_EXISTE`, {
        headers: { Cookie: adminSess.cookieHeader }
      });
      assert.equal(badRes.status, 400);

      const okRes = await fetch(`${srv.url}/api/admin/auspex/users?q=vip&tier=VIP&status=ACTIVE&auth_mode=VIP_SEAT&reseller_id=r1&tag=soporte&online_only=1&expiring_in_days=3&view=active&page=2&limit=50`, {
        headers: { Cookie: adminSess.cookieHeader }
      });
      assert.equal(okRes.status, 200);
      const lastCall = auspexCalls[auspexCalls.length - 1];
      assert.equal(lastCall.search.status, 'ACTIVE');
      assert.equal(lastCall.search.auth_mode, 'VIP_SEAT');
      assert.equal(lastCall.search.online_only, '1');
      assert.equal(lastCall.search.expiring_in_days, '3');
      assert.equal(lastCall.search.view, 'active');
      assert.equal(lastCall.search.page, '2');
      assert.equal(lastCall.search.limit, '50');
    });

    await t.test('2. Exportación CSV segura contra Formula Injection y sin secretos', async () => {
      const csvRes = await fetch(`${srv.url}/api/admin/auspex/users/export.csv?tier=VIP`, {
        headers: { Cookie: adminSess.cookieHeader }
      });
      assert.equal(csvRes.status, 200);
      assert.match(csvRes.headers.get('content-type') || '', /text\/csv/i);
      assert.equal(csvRes.headers.get('x-content-type-options'), 'nosniff');
      const csvText = await csvRes.text();

      // Celdas que inician por =, +, -, @ deben ir prefijadas con apóstrofe '
      assert.ok(csvText.includes('"\'=cmd|'), 'Debe neutralizar celda con =');
      assert.ok(csvText.includes('"\'+res_evil"'), 'Debe neutralizar celda con +');
      assert.ok(csvText.includes('"\'@vip|-promo"'), 'Debe neutralizar celda con @');
      // Nunca exponer secretos
      assert.ok(!csvText.includes('SECRET_SHOULD_NOT_EXPORT'));
      assert.ok(!csvText.includes('ACT-SECRET-999'));
      assert.ok(!csvText.includes('hash_secret_123'));
    });

    await t.test('3. Todas las operaciones BFF de Fase 1 + validaciones y lote <= 100', async () => {
      // GET detalle, live, timeline
      for (const suffix of ['', '/live', '/timeline']) {
        const r = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1${suffix}`, {
          headers: { Cookie: adminSess.cookieHeader }
        });
        assert.equal(r.status, 200);
      }

      // PATCH CRM / cuota / max_connections
      const badWa = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1`, {
        method: 'PATCH',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ whatsapp: '112233' })
      });
      assert.equal(badWa.status, 400);

      const okPatch = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1`, {
        method: 'PATCH',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ delta_days: 15, max_connections: 3, whatsapp: '+5491122334455', tags: ['vip'] })
      });
      assert.equal(okPatch.status, 200);

      // Unban propaga 409 ABUSE_CONFIRMATION_REQUIRED y acepta confirm_abuse: true
      const unban409 = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1/unban`, {
        method: 'POST',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ reason: 'Check' })
      });
      assert.equal(unban409.status, 409);

      const unbanOk = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1/unban`, {
        method: 'POST',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ reason: 'Verificado', confirm_abuse: true })
      });
      assert.equal(unbanOk.status, 200);

      // Suspend, unsuspend, restore, reset-usage, kick, change-password, reissue-code, convert-tier
      for (const [ep, payload] of [
        ['/suspend', { freeze_expiration: true, reason: 'Pausa' }],
        ['/unsuspend', {}],
        ['/restore', {}],
        ['/reset-usage', {}],
        ['/kick', { server_id: 'usa-01', pid: 1234, reason: 'ADMIN_KICK' }],
        ['/change-password', {}],
        ['/reissue-code', { code_length: 12, activation_ttl_hours: 48 }],
        ['/convert-tier', { target_tier: 'FREE' }]
      ]) {
        const res = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1${ep}`, {
          method: 'POST',
          headers: adminSess.adminHeaders,
          body: JSON.stringify(payload)
        });
        assert.equal(res.status, 200, `Falló endpoint ${ep}`);
      }

      // DELETE soft vs hard (exige confirm_username)
      const softDel = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1?mode=soft`, {
        method: 'DELETE',
        headers: adminSess.adminHeaders
      });
      assert.equal(softDel.status, 200);

      const hardNoConfirm = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1?mode=hard`, {
        method: 'DELETE',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({})
      });
      assert.equal(hardNoConfirm.status, 400);

      const hardOk = await fetch(`${srv.url}/api/admin/auspex/users/usr_formula_1?mode=hard`, {
        method: 'DELETE',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ confirm_username: 'vip_cliente01' })
      });
      assert.equal(hardOk.status, 200);

      // Batch > 100 rechazado; <= 100 aceptado
      const tooManyIds = Array.from({ length: 101 }, (_, i) => `usr_${i}`);
      const batchTooMany = await fetch(`${srv.url}/api/admin/auspex/users/batch`, {
        method: 'POST',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ action: 'suspend', user_ids: tooManyIds })
      });
      assert.equal(batchTooMany.status, 400);

      const batchOk = await fetch(`${srv.url}/api/admin/auspex/users/batch`, {
        method: 'POST',
        headers: adminSess.adminHeaders,
        body: JSON.stringify({ action: 'suspend', user_ids: ['usr_formula_1'], params: { freeze_expiration: true } })
      });
      assert.equal(batchOk.status, 200);

      // Auditoría jamás guarda ssh_pass ni activation_code generados
      await auditLog.flush();
      const histRaw = fs.readFileSync(auditLog.historyPath, 'utf8');
      assert.ok(!histRaw.includes('Rotado#999'));
      assert.ok(!histRaw.includes('NEWCODE-1234'));
    });

    await t.test('4. UI modular public/users-ui.js sin diálogos nativos ni inline JS', () => {
      const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
      const usersUi = fs.readFileSync(path.join(__dirname, 'public', 'users-ui.js'), 'utf8');
      const appJs = fs.readFileSync(path.join(__dirname, 'public', 'app.js'), 'utf8');

      assert.ok(html.includes('<script src="/users-ui.js"></script>'));
      assert.ok(!/\son[a-z]+\s*=/i.test(html), 'index.html no debe contener inline handlers');
      assert.ok(!/\b(alert|confirm|prompt)\s*\(/.test(usersUi), 'users-ui.js no debe usar alert/confirm/prompt');
      assert.ok(!appJs.includes('banAuspexUser(') && !appJs.includes('renewAuspexSubscription('));
    });
  } finally {
    appBundle.closeResources();
    await srv.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fase 2 - Portal Multi-Rol Revendedores JCr, Recarga Manual, API Keys v2 SHA-256 y Deprecación v1', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-f2-reseller-'));
  const database = createDatabase({ dbPath: path.join(tmpDir, 'portal.sqlite'), adminPassword: TEST_ADMIN_PASS });
  await database.ready;
  const auditLog = createAuditLog({ dataDir: tmpDir });

  const auspexTopups = [];
  const auspexV2Calls = [];
  const seededUsers = [
    { user_id: 'vip:seat_a1', username: 'cli_alfa', tier: 'VIP', auth_mode: 'VIP_SEAT', status: 'PENDING_ACTIVATION', reseller_id: 'res_alfa', max_connections: 1, expires_at: Date.now() + 86400000, created_at: Date.now() - 3600000 },
    { user_id: 'vip:seat_b1', username: 'cli_beta', tier: 'VIP', auth_mode: 'VIP_SEAT', status: 'ACTIVE', reseller_id: 'res_beta', max_connections: 1, expires_at: Date.now() + 86400000, created_at: Date.now() - 3600000 }
  ];
  let createdResellerSeq = 0;

  const mockAuspex = createAuspexClient({
    primaryUrl: 'https://sync.test.local',
    adminSecret: 'auspex_secret_12345678901234567890',
    fetcher: async (url, opts = {}) => {
      const parsed = new URL(url);
      const body = opts.body ? JSON.parse(opts.body) : null;

      if (opts.method === 'POST' && parsed.pathname === '/api/v1/admin/resellers') {
        createdResellerSeq += 1;
        const rid = createdResellerSeq === 1 ? 'res_alfa' : 'res_beta';
        return new Response(JSON.stringify({
          ok: true,
          reseller: { reseller_id: rid, name: body.name, level: body.parent_reseller_id ? 2 : 1, balance_milles: 5000, max_active_seats: body.max_active_seats || 50, tier_level: 'BRONCE' }
        }), { status: 201 });
      }
      if (opts.method === 'POST' && parsed.pathname.endsWith('/api-keys')) {
        const rid = parsed.pathname.split('/')[5];
        return new Response(JSON.stringify({ ok: true, key_id: `rk_${rid}`, reseller_id: rid, api_key: `joif_res_delegate_${rid}_secret` }), { status: 201 });
      }
      if (opts.method === 'GET' && parsed.pathname.startsWith('/api/v1/admin/resellers/')) {
        const rid = parsed.pathname.split('/').pop();
        return new Response(JSON.stringify({
          ok: true,
          reseller: { reseller_id: rid, name: rid, balance_milles: 5000, max_active_seats: 50, tier_level: 'BRONCE' },
          ledger: [],
          traffic_light: { level: 'GREEN', vip_sellable_slots_available: 40 }
        }), { status: 200 });
      }
      if (opts.method === 'POST' && parsed.pathname.endsWith('/topup')) {
        const rid = parsed.pathname.split('/')[5];
        auspexTopups.push({ rid, body });
        return new Response(JSON.stringify({ ok: true, topup_id: `top_${rid}_1`, balance_milles: 5000 + Number(body.amount_milles || 0) }), { status: 200 });
      }
      if (opts.method === 'GET' && parsed.pathname === '/api/v1/admin/users') {
        return new Response(JSON.stringify({ ok: true, total: seededUsers.length, users: seededUsers }), { status: 200 });
      }
      if (parsed.pathname.startsWith('/api/v2/reseller/')) {
        auspexV2Calls.push({ method: opts.method, pathname: parsed.pathname, auth: opts.headers?.Authorization, body });
        if (parsed.pathname === '/api/v2/reseller/users' && opts.method === 'POST') {
          return new Response(JSON.stringify({ ok: true, user_id: 'vip:seat_new_1', username: 'vs_new_1', activation_code: 'ACTV-NEW1-2222', price_milles: 1000, balance_milles: 4000 }), { status: 201 });
        }
        if (parsed.pathname === '/api/v2/reseller/sub-resellers' && opts.method === 'POST') {
          return new Response(JSON.stringify({ ok: true, reseller: { reseller_id: 'res_sub_1', level: 2 } }), { status: 201 });
        }
        return new Response(JSON.stringify({ ok: true, balance_milles: 4000, refunded_milles: 1000 }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
  });

  const appBundle = createApp({
    database,
    adminPassword: TEST_ADMIN_PASS,
    auspexClient: mockAuspex,
    auditLog,
    chytapayEnabled: true,
    chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
    autoStartTelegram: false
  });
  const srv = await makeTestServer(appBundle.app);

  async function loginRole(username, password) {
    const res = await fetch(`${srv.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...(username ? { username } : {}), password })
    });
    const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    const jar = {};
    for (const sc of setCookies) {
      const nv = sc.split(';')[0];
      const eq = nv.indexOf('=');
      if (eq > 0) jar[nv.slice(0, eq).trim()] = decodeURIComponent(nv.slice(eq + 1).trim());
    }
    const cookieHeader = Object.entries(jar).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('; ');
    const data = await res.json().catch(() => ({}));
    return {
      res,
      data,
      cookieHeader,
      headers: {
        'Content-Type': 'application/json',
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        ...(jar.joif_csrf ? { 'X-CSRF-Token': jar.joif_csrf } : {})
      }
    };
  }

  try {
    const adminSess = await loginRole('', TEST_ADMIN_PASS);
    assert.equal(adminSess.res.status, 200);
    assert.equal(adminSess.data.role, 'admin');

    // Admin crea cuenta web Reseller (res_alfa) y Master (res_beta)
    const cr1 = await fetch(`${srv.url}/api/admin/resellers`, {
      method: 'POST',
      headers: adminSess.headers,
      body: JSON.stringify({ username: 'res_alfa_user', display_name: 'Alfa VPN', password: 'ResAlfaPass#2026', role: 'reseller' })
    });
    assert.equal(cr1.status, 201);

    const cr2 = await fetch(`${srv.url}/api/admin/resellers`, {
      method: 'POST',
      headers: adminSess.headers,
      body: JSON.stringify({ username: 'master_beta_user', display_name: 'Master Beta', password: 'MasterBetaPass#2026', role: 'master' })
    });
    assert.equal(cr2.status, 201);

    await t.test('1. RBAC Multi-Rol, aislamiento por reseller_id y revocación JWT en change-password', async () => {
      const resSess = await loginRole('res_alfa_user', 'ResAlfaPass#2026');
      assert.equal(resSess.res.status, 200);
      assert.equal(resSess.data.role, 'reseller');
      assert.equal(resSess.data.reseller_id, 'res_alfa');

      // Reseller NO puede entrar a rutas de Admin ni de Master
      const blockedAdmin = await fetch(`${srv.url}/api/admin/resellers`, { headers: { Cookie: resSess.cookieHeader } });
      assert.equal(blockedAdmin.status, 401);

      const blockedMaster = await fetch(`${srv.url}/api/reseller/sub-resellers`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ name: 'Sub No Permitido' })
      });
      assert.equal(blockedMaster.status, 401);

      // Dashboard scoped filtra estrictamente a res_alfa (jamás expone cli_beta de res_beta)
      const dashRes = await fetch(`${srv.url}/api/reseller/dashboard?reseller_id=res_beta`, {
        headers: { Cookie: resSess.cookieHeader }
      });
      assert.equal(dashRes.status, 200);
      const dash = await dashRes.json();
      assert.equal(dash.reseller.reseller_id, 'res_alfa');
      assert.equal(dash.users.length, 1);
      assert.equal(dash.users[0].username, 'cli_alfa');

      // Crear VIP_SEAT, renovar y reembolso <24h usan su propio delegateKey de Auspex
      const seatCreate = await fetch(`${srv.url}/api/reseller/users`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ auth_mode: 'VIP_SEAT', days: 30, max_connections: 2 })
      });
      assert.equal(seatCreate.status, 201);
      assert.equal(auspexV2Calls[auspexV2Calls.length - 1].auth, 'Bearer joif_res_delegate_res_alfa_secret');

      const renewRes = await fetch(`${srv.url}/api/reseller/users/vip:seat_a1/renew`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ days: 30 })
      });
      assert.equal(renewRes.status, 200);

      const refundRes = await fetch(`${srv.url}/api/reseller/users/vip:seat_a1/refund`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({})
      });
      assert.equal(refundRes.status, 200);

      // Master sí puede crear sub-revendedores
      const masterSess = await loginRole('master_beta_user', 'MasterBetaPass#2026');
      assert.equal(masterSess.data.role, 'master');
      const subOk = await fetch(`${srv.url}/api/reseller/sub-resellers`, {
        method: 'POST',
        headers: masterSess.headers,
        body: JSON.stringify({ name: 'Sub Beta 1' })
      });
      assert.equal(subOk.status, 201);

      // Cambiar contraseña revoca token previo inmediatamente
      const chg = await fetch(`${srv.url}/api/auth/change-password`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ current_password: 'ResAlfaPass#2026', new_password: 'ResAlfaNew#2026' })
      });
      assert.equal(chg.status, 200);
      const staleDash = await fetch(`${srv.url}/api/reseller/dashboard`, { headers: { Cookie: resSess.cookieHeader } });
      assert.equal(staleDash.status, 401);
    });

    await t.test('2. Recarga Manual UNIQUE, doble confirmación >$100 USD y Checkout ChytaPay', async () => {
      const resSess = await loginRole('res_alfa_user', 'ResAlfaNew#2026');
      assert.equal(resSess.res.status, 200);

      const req1 = await fetch(`${srv.url}/api/reseller/topup-requests`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ amount_usd: 150, provider: 'BINANCE', external_receipt_ref: 'TX-HIGH-150' })
      });
      assert.equal(req1.status, 201);
      const requestId = (await req1.json()).request.request_id;

      // Comprobante duplicado rechazado con 409 DUPLICATE_RECEIPT
      const dupReq = await fetch(`${srv.url}/api/reseller/topup-requests`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ amount_usd: 20, provider: 'BINANCE', external_receipt_ref: 'TX-HIGH-150' })
      });
      assert.equal(dupReq.status, 409);

      // Aprobar >$100 USD exige confirm_high_amount: true
      const needConfirm = await fetch(`${srv.url}/api/admin/resellers/topup-requests/${requestId}/approve`, {
        method: 'POST',
        headers: adminSess.headers,
        body: JSON.stringify({})
      });
      assert.equal(needConfirm.status, 409);
      assert.equal((await needConfirm.json()).code, 'HIGH_AMOUNT_CONFIRMATION_REQUIRED');

      const approved = await fetch(`${srv.url}/api/admin/resellers/topup-requests/${requestId}/approve`, {
        method: 'POST',
        headers: adminSess.headers,
        body: JSON.stringify({ confirm_high_amount: true })
      });
      assert.equal(approved.status, 200);
      assert.equal(auspexTopups[0].rid, 'res_alfa');
      assert.equal(auspexTopups[0].body.amount_milles, 150000);

      // Orden ChytaPay + Webhook PAID acredita JCr automáticamente
      const chyOrder = await fetch(`${srv.url}/api/reseller/topup-chytapay`, {
        method: 'POST',
        headers: resSess.headers,
        body: JSON.stringify({ amount_usd: 25 })
      });
      assert.equal(chyOrder.status, 201);
      const orderJson = await chyOrder.json();
      assert.equal(orderJson.subscription_id, 'reseller_topup:res_alfa');

      const ts = Math.floor(Date.now() / 1000).toString();
      const whPayload = JSON.stringify({
        order_id: orderJson.order_id,
        subscription_id: orderJson.subscription_id,
        days: 1,
        amount_cents: 2500,
        currency: 'USD',
        status: 'PAID',
        event_type: 'PAYMENT.SUCCEEDED'
      });
      const whRes = await fetch(`${srv.url}/api/webhooks/chytapay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-chytapay-timestamp': ts,
          'x-chytapay-signature': signChytapay(TEST_WEBHOOK_SECRET, ts, whPayload)
        },
        body: whPayload
      });
      assert.equal(whRes.status, 200);
      assert.equal(auspexTopups[1].body.amount_milles, 25000);
    });

    await t.test('3. API Keys v2 (SHA-256 sin secreto en DB) y deprecación controlada de /api/v1/reseller/ssh/*', async () => {
      const kRes = await fetch(`${srv.url}/api/admin/api-keys-v2`, {
        method: 'POST',
        headers: adminSess.headers,
        body: JSON.stringify({ name: 'Bot v2 Alfa', auspex_reseller_id: 'res_alfa' })
      });
      assert.equal(kRes.status, 201);
      const kJson = await kRes.json();
      assert.ok(kJson.api_key.startsWith('joif_res2_'));

      // Listado nunca expone el token completo ni el key_hash
      const listRes = await fetch(`${srv.url}/api/admin/api-keys-v2`, { headers: { Cookie: adminSess.cookieHeader } });
      const listJson = await listRes.json();
      assert.equal(listJson.keys[0].api_key, undefined);
      assert.equal(listJson.keys[0].key_hash, undefined);
      assert.ok(listJson.keys[0].key_prefix.startsWith('joif_res2_'));

      // joif_res2_* bloqueado en /api/admin/* pero permitido en /api/v2/reseller/*
      const blockedAdmin = await fetch(`${srv.url}/api/admin/servers`, { headers: { Authorization: `Bearer ${kJson.api_key}` } });
      assert.equal(blockedAdmin.status, 401);

      const v2Me = await fetch(`${srv.url}/api/v2/reseller/me`, { headers: { Authorization: `Bearer ${kJson.api_key}` } });
      assert.equal(v2Me.status, 200);

      // Revocar Key v2 bloquea acceso inmediato
      await fetch(`${srv.url}/api/admin/api-keys-v2/${kJson.key.key_id}/toggle`, { method: 'POST', headers: adminSess.headers });
      const revokedMe = await fetch(`${srv.url}/api/v2/reseller/me`, { headers: { Authorization: `Bearer ${kJson.api_key}` } });
      assert.equal(revokedMe.status, 401);

      // Legacy v1 emite cabeceras Deprecation/Sunset y se apaga con legacy_reseller_v1_enabled=false
      const legKeyRes = await fetch(`${srv.url}/api/admin/api-keys`, { headers: { Cookie: adminSess.cookieHeader } });
      const legToken = (await legKeyRes.json()).keys[0].key_token;
      const legList = await fetch(`${srv.url}/api/v1/reseller/ssh/list`, { headers: { Authorization: `Bearer ${legToken}` } });
      assert.equal(legList.status, 200);
      assert.equal(legList.headers.get('deprecation'), 'true');
      assert.ok((legList.headers.get('link') || '').includes('/api/v2/reseller'));

      await fetch(`${srv.url}/api/admin/settings`, {
        method: 'POST',
        headers: adminSess.headers,
        body: JSON.stringify({ settings: { legacy_reseller_v1_enabled: 'false' } })
      });
      const disabledLegacy = await fetch(`${srv.url}/api/v1/reseller/ssh/list`, { headers: { Authorization: `Bearer ${legToken}` } });
      assert.equal(disabledLegacy.status, 410);
    });

    await t.test('4. UI modular public/reseller-ui.js sin diálogos nativos ni inline JS', () => {
      const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
      const resUi = fs.readFileSync(path.join(__dirname, 'public', 'reseller-ui.js'), 'utf8');
      assert.ok(html.includes('<script src="/reseller-ui.js"></script>'));
      assert.ok(!/\son[a-z]+\s*=/i.test(html));
      assert.ok(!/\b(alert|confirm|prompt)\s*\(/.test(resUi));
    });
  } finally {
    appBundle.closeResources();
    await srv.close();
    await database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
