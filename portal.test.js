'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const http = require('node:http');

const { createApp, getClientIpFromRequest, isTrustedProxyIp, computeTrafficLight } = require('./server');
const { createDatabase } = require('./db');
const { createAuspexClient } = require('./auspex-client');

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

    // 3. Login correcto con contraseña configurada
    const loginRes = await fetch(`${serverHandle.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.51' },
      body: JSON.stringify({ password: TEST_ADMIN_PASS })
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    assert.ok(loginData.token);

    // 4. GET /api/admin/settings no debe filtrar admin_password_hash ni jwt_secret
    const settingsRes = await fetch(`${serverHandle.url}/api/admin/settings`, {
      headers: { Authorization: `Bearer ${loginData.token}` }
    });
    assert.equal(settingsRes.status, 200);
    const settingsData = await settingsRes.json();
    assert.equal(settingsData.configs.admin_password_hash, undefined);
    assert.equal(settingsData.configs.jwt_secret, undefined);

    // 5. Agregar servidor con JWT válido
    const addRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.token}`
      },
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
        api_url: 'http://161.153.217.69:3000',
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

    const tamperedToken = `${loginData.token.split('.')[0]}.firmainvalida123`;
    const tamperedRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { Authorization: `Bearer ${tamperedToken}` }
    });
    assert.equal(tamperedRes.status, 401);

    // 7. Verificar persistencia de JWT tras reinicio de createApp sobre la misma DB
    const secondInstance = createApp({ database, autoStartTelegram: false });
    const secondServer = await makeTestServer(secondInstance.app);
    try {
      const persistedRes = await fetch(`${secondServer.url}/api/admin/servers`, {
        headers: { Authorization: `Bearer ${loginData.token}` }
      });
      assert.equal(persistedRes.status, 200, 'El JWT debe seguir siendo válido tras reiniciar la app');
    } finally {
      secondInstance.closeResources();
      await secondServer.close();
    }
  });

  await t.test('8. Separación estricta requireAdmin vs requireResellerAuth (joif_live_* bloqueado en Admin)', async () => {
    const keysRes = await fetch(`${serverHandle.url}/api/admin/api-keys`, {
      headers: { 'x-admin-password': TEST_ADMIN_PASS }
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

  await t.test('9. Cambio de contraseña Admin actualiza hash scrypt y borra legacy', async () => {
    const newPass = 'RotatedAdminPass#999';
    const changeRes = await fetch(`${serverHandle.url}/api/admin/change-password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-password': TEST_ADMIN_PASS
      },
      body: JSON.stringify({ new_password: newPass })
    });
    assert.equal(changeRes.status, 200);

    // Contraseña anterior rechazada
    const oldRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { 'x-admin-password': TEST_ADMIN_PASS }
    });
    assert.equal(oldRes.status, 401);

    // Contraseña nueva aceptada
    const newRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { 'x-admin-password': newPass }
    });
    assert.equal(newRes.status, 200);

    // Restaurar para tests siguientes
    await fetch(`${serverHandle.url}/api/admin/change-password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-password': newPass
      },
      body: JSON.stringify({ new_password: TEST_ADMIN_PASS })
    });
  });

  await t.test('10. Verificación por Bot de Telegram y Grupo Oficial', async () => {
    const cfgRes = await fetch(`${serverHandle.url}/api/public/config`);
    assert.equal(cfgRes.status, 200);
    const cfgData = await cfgRes.json();
    assert.equal(cfgData.telegram_verification_enabled, false);

    const setRes = await fetch(`${serverHandle.url}/api/admin/settings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-password': TEST_ADMIN_PASS
      },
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

  await t.test('1. Login y x-admin-password retornan 503 si no hay admin configurado', async () => {
    const loginRes = await fetch(`${serverHandle.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'Admin12345!' })
    });
    assert.equal(loginRes.status, 503);

    const headerRes = await fetch(`${serverHandle.url}/api/admin/servers`, {
      headers: { 'x-admin-password': 'Admin12345!' }
    });
    assert.equal(headerRes.status, 503);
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
    chytapayWebhookSecret: TEST_WEBHOOK_SECRET,
    autoStartTelegram: false
  });
  const serverHandle = await makeTestServer(app);

  // Obtener JWT Admin
  const loginRes = await fetch(`${serverHandle.url}/api/admin/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: TEST_ADMIN_PASS })
  });
  const { token: adminToken } = await loginRes.json();
  const adminHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${adminToken}`
  };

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

  await t.test('3. Webhook ChytaPay: firma válida, inválida (401), replay (401) e idempotencia', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const payloadObj = { order_id: 'ord_chyta_001', subscription_id: 'sub_777', days: 30 };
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

  await t.test('7. Regresión QA Bug #4: Fuerza bruta en header x-admin-password bloquea con 429 + Retry-After', async () => {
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
        const res = await fetch(`${bfServer.url}/api/admin/servers`, {
          headers: {
            'x-admin-password': `WrongPass#${i}`,
            'CF-Connecting-IP': attackerIp
          }
        });
        assert.equal(res.status, 401);
      }

      // 6to intento debe devolver 429 + Retry-After incluso si intenta con la clave real
      const lockedRes = await fetch(`${bfServer.url}/api/admin/servers`, {
        headers: {
          'x-admin-password': TEST_ADMIN_PASS,
          'CF-Connecting-IP': attackerIp
        }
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
