'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { createApp } = require('./server');
const { hashAdminPassword, createDatabase } = require('./db');
const { createFxService } = require('./fx-service');
const { sanitizeBannerHtml, validateUiTheme } = require('./v3-routes');
const crypto = require('node:crypto');
const sharp = require('sharp');

function requestJson(baseUrl, method, urlPath, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlPath, baseUrl);
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const req = http.request(
      url,
      {
        method,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...headers
        }
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => {
          let parsed = null;
          try { parsed = JSON.parse(data); } catch { parsed = data; }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Fase V3: FX ARS/USDT, Tiers TYRO..PRAETOR, Overrides, Cupones, Marca Blanca & /app/:slug', () => {
  let tmpDir;
  let server;
  let baseUrl;
  let closeResources;
  let dbRef;
  let adminCookie;
  let adminCsrf;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-v3-'));
    const dbPath = path.join(tmpDir, 'portal.sqlite');
    const appBundle = createApp({
      dbPath,
      adminPassword: 'AdminStrongPassword123!',
      disableFxScheduler: true,
      auspexClient: { request: async () => ({ ok: true, status: 200 }) },
      fxFetch: async () => ({
        ok: true,
        json: async () => ({ totalAsk: 1250, totalBid: 1230 })
      })
    });
    closeResources = appBundle.closeResources;
    dbRef = appBundle.database;
    await appBundle.database.ready;
    await dbRef.query(
      "INSERT INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('amigo1', 'Amigo', 'x', 'reseller', 'res_amigo_1', 1, 1)"
    );
    server = appBundle.app.listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const loginRes = await requestJson(baseUrl, 'POST', '/api/admin/login', {
      password: 'AdminStrongPassword123!'
    });
    assert.equal(loginRes.status, 200);
    const setCookies = loginRes.headers['set-cookie'] || [];
    adminCookie = setCookies.map((c) => c.split(';')[0]).join('; ');
    const csrfCookie = setCookies.find((c) => c.startsWith('joif_csrf='));
    adminCsrf = csrfCookie ? csrfCookie.split(';')[0].split('=')[1] : (loginRes.body.csrfToken || '');
  });

  after(async () => {
    if (closeResources) closeResources();
    if (server) await new Promise((resolve) => server.close(resolve));
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  });

  it('1. FX ARS/USDT: refresh Binance + override manual + spread', async () => {
    const r1 = await requestJson(baseUrl, 'POST', '/api/admin/fx/refresh', {}, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.body.rate_ars_per_usdt, 1240);

    const r2 = await requestJson(baseUrl, 'PUT', '/api/admin/fx/override', {
      manual_override_ars: 1300,
      spread_pct: 0
    }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.body.rate_ars_per_usdt, 1300);
    assert.equal(r2.body.is_manual, true);
  });

  it('2. Planes TYRO..PRAETOR y Overrides individuales', async () => {
    const tiersRes = await requestJson(baseUrl, 'GET', '/api/admin/v3/tiers', undefined, {
      Cookie: adminCookie
    });
    assert.equal(tiersRes.status, 200);
    assert.equal(tiersRes.body.tiers.length, 5);

    const byCode = Object.fromEntries(tiersRes.body.tiers.map((t) => [t.tier_code, t]));
    const expectedSeeds = {
      BASE:      { price_ars: 0,     included_seats: 0,  discount_3m_pct: 0,  discount_6m_pct: 0,  build_quota: 0,  extra_build_jcr: 2,   daily_trials: 5,  hwid_reset_limit: 4,  powered_by_joif: 1, can_whitelabel: 0, can_sub_resellers: 0 },
      TYRO:      { price_ars: 30000, included_seats: 7,  discount_3m_pct: 5,  discount_6m_pct: 10, build_quota: 3,  extra_build_jcr: 2,   daily_trials: 5,  hwid_reset_limit: 4,  powered_by_joif: 1, can_whitelabel: 1, can_sub_resellers: 0 },
      CUSTOS:    { price_ars: 45000, included_seats: 15, discount_3m_pct: 5,  discount_6m_pct: 10, build_quota: 3,  extra_build_jcr: 1.5, daily_trials: 10, hwid_reset_limit: 4,  powered_by_joif: 0, can_whitelabel: 1, can_sub_resellers: 0 },
      QUAESITOR: { price_ars: 60000, included_seats: 25, discount_3m_pct: 5,  discount_6m_pct: 10, build_quota: 20, extra_build_jcr: 1,   daily_trials: 15, hwid_reset_limit: 4,  powered_by_joif: 0, can_whitelabel: 1, can_sub_resellers: 0 },
      PRAETOR:   { price_ars: 75000, included_seats: 40, discount_3m_pct: 10, discount_6m_pct: 20, build_quota: 20, extra_build_jcr: 0.5, daily_trials: 20, hwid_reset_limit: -1, powered_by_joif: 0, can_whitelabel: 1, can_sub_resellers: 1 }
    };
    for (const [code, exp] of Object.entries(expectedSeeds)) {
      const row = byCode[code];
      assert.ok(row, `Falta tier ${code}`);
      for (const [col, val] of Object.entries(exp)) {
        assert.equal(row[col], val, `Seed ${code}.${col}`);
      }
    }

    // Persistencia de hwid_reset_limit (-1), can_whitelabel y can_sub_resellers vía PUT /api/admin/v3/tiers/:tierCode
    const putPraetor = await requestJson(baseUrl, 'PUT', '/api/admin/v3/tiers/PRAETOR', {
      price_ars: 75000,
      included_seats: 40,
      discount_3m_pct: 10,
      discount_6m_pct: 20,
      build_quota: 20,
      extra_build_jcr: 0.5,
      daily_trials: 20,
      hwid_reset_limit: -1,
      powered_by_joif: false,
      can_whitelabel: true,
      can_sub_resellers: true
    }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(putPraetor.status, 200);
    assert.equal(putPraetor.body.tier.hwid_reset_limit, -1);
    assert.equal(putPraetor.body.tier.can_whitelabel, 1);
    assert.equal(putPraetor.body.tier.can_sub_resellers, 1);

    const ovrRes = await requestJson(baseUrl, 'PUT', '/api/admin/v3/resellers/res_amigo_1/override', {
      tier_code: 'PRAETOR',
      custom_seats: 10,
      custom_price_ars: 25000,
      can_create_userpass: true
    }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(ovrRes.status, 200);
    assert.equal(ovrRes.body.override.tier_code, 'PRAETOR');
    assert.equal(ovrRes.body.override.custom_seats, 10);

    const ghost = await requestJson(baseUrl, 'PUT', '/api/admin/v3/resellers/res_inexistente/override', { tier_code: 'PRAETOR' }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(ghost.status, 404);

    const neg = await requestJson(baseUrl, 'PUT', '/api/admin/v3/resellers/res_amigo_1/override', { custom_seats: -5 }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(neg.status, 400);
  });

  it('3. Cupones (3 tipos) y sanitización de banner + esquema ui_theme', async () => {
    const cpn = await requestJson(baseUrl, 'POST', '/api/admin/v3/coupons', {
      code: 'PROMO20',
      type: 'PLAN_DISCOUNT',
      value: 20,
      max_uses: 10
    }, {
      Cookie: adminCookie,
      'X-CSRF-Token': adminCsrf
    });
    assert.equal(cpn.status, 201);

    const cleanBanner = sanitizeBannerHtml('<div onclick="alert(1)">Hola</div><script>evil()</script><a href="javascript:void(0)">Link</a>');
    assert.ok(!cleanBanner.includes('<script>'));
    assert.ok(!cleanBanner.includes('onclick'));
    assert.ok(!cleanBanner.includes('javascript:'));

    const badTheme = validateUiTheme({ primaryColor: 'not-a-color' });
    assert.equal(badTheme.valid, false);

    const goodTheme = validateUiTheme({ primaryColor: '#10b981', showLogsButton: true });
    assert.equal(goodTheme.valid, true);
  });

  it('5. Sanitizador allowlist resiste bypasses (svg/onload, anidado, entidades, javascript:)', () => {
    const payloads = [
      '<svg/onload=alert(1)>',
      '<scr<script>ipt>alert(1)</scr</script>ipt>',
      '<img src=x onerror=alert(1)>',
      '<a href="&#106;avascript:alert(1)">x</a>',
      '<a href=" javascript:alert(1)">x</a>',
      '<iframe srcdoc="<script>1</script>"></iframe>'
    ];
    for (const p of payloads) {
      const out = sanitizeBannerHtml(p);
      assert.ok(!/<(script|svg|img|iframe)/i.test(out), out);
      assert.ok(!/\son\w+=/i.test(out), out);
      assert.ok(!/href="[^h"#]/i.test(out), out);
    }
    assert.equal(validateUiTheme({ supportUrl: 'javascript:alert(1)' }).valid, false);
    assert.equal(validateUiTheme({ supportUrl: 'https://wa.me/549111' }).valid, true);
  });

  it('4. RBAC estricto: endpoints admin V3 rechazan sin sesión (401)', async () => {
    const unauth = await requestJson(baseUrl, 'GET', '/api/admin/v3/tiers');
    assert.equal(unauth.status, 401);
    const unauthRes = await requestJson(baseUrl, 'GET', '/api/reseller/v3/brand');
    assert.equal(unauthRes.status, 401);
    const unauthBuilds = await requestJson(baseUrl, 'GET', '/api/reseller/v3/apk/builds');
    assert.equal(unauthBuilds.status, 401);
  });

  it('6. E2E Revendedor con sesión real: Marca Blanca, APK Build, Lock 30m, Cupón y /app/:slug', async () => {
    const passHash = await hashAdminPassword('ResellerPass123!');
    await dbRef.query(
      "INSERT OR REPLACE INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('res_e2e', 'E2E', ?, 'reseller', 'auspex_e2e_1', 1, 1)",
      [passHash]
    );
    const loginRes = await requestJson(baseUrl, 'POST', '/api/auth/login', {
      username: 'res_e2e',
      password: 'ResellerPass123!'
    });
    assert.equal(loginRes.status, 200);
    const cookies = loginRes.headers['set-cookie'] || [];
    const resCookie = cookies.map((c) => c.split(';')[0]).join('; ');
    const csrfC = cookies.find((c) => c.startsWith('joif_csrf='));
    const resCsrf = csrfC ? csrfC.split(';')[0].split('=')[1] : '';
    const hdrs = { Cookie: resCookie, 'X-CSRF-Token': resCsrf };

    const brandPut = await requestJson(baseUrl, 'PUT', '/api/reseller/v3/brand', {
      app_name: 'MiVPN Pro',
      slug: 'mivpn-pro',
      package_name: 'com.mivpn.pro',
      ui_theme: { primaryColor: '#10b981' }
    }, hdrs);
    assert.equal(brandPut.status, 200);

    const quoteRes = await requestJson(baseUrl, 'POST', '/api/reseller/v3/topups/quote', {
      currency: 'ARS',
      amount: 13000
    }, hdrs);
    assert.equal(quoteRes.status, 201);
    assert.ok(quoteRes.body.request_id);
    assert.ok(quoteRes.body.rate_locked_until_ms > Date.now());

    const confirmRes = await requestJson(baseUrl, 'POST', '/api/reseller/v3/topups/confirm', {
      request_id: quoteRes.body.request_id,
      external_receipt_ref: 'MP-E2E-999'
    }, hdrs);
    assert.equal(confirmRes.status, 200);
    assert.equal(confirmRes.body.status, 'PENDING_REVIEW');
    assert.equal(confirmRes.body.recalculated, false);

    const redeemRes = await requestJson(baseUrl, 'POST', '/api/reseller/v3/coupons/redeem', {
      code: 'PROMO20'
    }, hdrs);
    assert.equal(redeemRes.status, 200);
    assert.equal(redeemRes.body.type, 'PLAN_DISCOUNT');

    const slugRes = await requestJson(baseUrl, 'GET', '/app/mivpn-pro');
    assert.equal(slugRes.status, 200);
    assert.ok(String(slugRes.body).includes('MiVPN Pro'));
  });

  it('7. Contrato estricto Auspex + Worker + FX + APK real PKCS12 + Callback', async () => {
    const auspexCalls = [];
    let nextAuspexResponse = null;
    const mockAuspex = {
      request: async (method, reqPath, opts) => {
        auspexCalls.push({ method, reqPath, opts });
        if (nextAuspexResponse) {
          const r = nextAuspexResponse;
          nextAuspexResponse = null;
          return r;
        }
        return { ok: true, status: 200 };
      }
    };

    const workerCalls = [];
    const workerServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch { parsed = body; }
        workerCalls.push({ method: req.method, url: req.url, headers: req.headers, body: parsed });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((r) => workerServer.listen(0, '127.0.0.1', r));
    const workerUrl = `http://127.0.0.1:${workerServer.address().port}`;

    const dispatchCalls = [];
    const prevEnv = {
      CLOUDFLARE_WORKER_URL: process.env.CLOUDFLARE_WORKER_URL,
      CLOUDFLARE_WORKER_ADMIN_TOKEN: process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN,
      INTERNAL_API_SECRET: process.env.INTERNAL_API_SECRET,
      KEYSTORE_MASTER_SECRET: process.env.KEYSTORE_MASTER_SECRET,
      GITHUB_CALLBACK_SECRET: process.env.GITHUB_CALLBACK_SECRET,
      GITHUB_TOKEN: process.env.GITHUB_TOKEN,
      GITHUB_WL_REPO: process.env.GITHUB_WL_REPO,
      PORTAL_PUBLIC_URL: process.env.PORTAL_PUBLIC_URL
    };
    process.env.CLOUDFLARE_WORKER_URL = workerUrl;
    process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN = 'worker-admin-token-super-secret-12345';
    process.env.INTERNAL_API_SECRET = 'legacy-internal-secret-must-not-be-used';
    process.env.KEYSTORE_MASTER_SECRET = 'ks-master-secret-at-least-32-bytes-long-abc';
    process.env.GITHUB_CALLBACK_SECRET = 'gh-callback-secret-super-secure-123456';
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_WL_REPO;
    delete process.env.PORTAL_PUBLIC_URL;

    const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-v3-contract-'));
    const bundle2 = createApp({
      dbPath: path.join(tmp2, 'portal.sqlite'),
      adminPassword: 'AdminStrongPassword123!',
      disableFxScheduler: true,
      auspexClient: mockAuspex,
      githubDispatch: async (payload) => {
        dispatchCalls.push(payload);
        return { ok: true };
      }
    });
    await bundle2.database.ready;
    const srv2 = bundle2.app.listen(0, '127.0.0.1');
    await new Promise((r) => srv2.once('listening', r));
    const url2 = `http://127.0.0.1:${srv2.address().port}`;
    try {
      // 7a. fx-service usa Bearer CLOUDFLARE_WORKER_ADMIN_TOKEN y lee ask_ars
      const fxFetchCalls = [];
      const fxSvc = createFxService({
        db: bundle2.database,
        fetchImpl: async (url, opts) => {
          fxFetchCalls.push({ url, opts });
          if (String(url).startsWith(workerUrl)) {
            return { ok: true, json: async () => ({ ask_ars: 1325.5, source: 'worker-p2p' }) };
          }
          return { ok: true, json: async () => ({ totalAsk: 1310, totalBid: 1290 }) };
        }
      });
      const fx1 = await fxSvc.refreshRate();
      assert.equal(fx1.rate_ars_per_usdt, 1325.5);
      assert.equal(fxFetchCalls[0].opts.headers.Authorization, 'Bearer worker-admin-token-super-secret-12345');
      assert.equal(fxFetchCalls[0].opts.headers['X-Internal-Secret'], undefined);

      // Sin CLOUDFLARE_WORKER_ADMIN_TOKEN NO llama al Worker y usa fallback
      delete process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN;
      fxFetchCalls.length = 0;
      const fx2 = await fxSvc.refreshRate();
      assert.equal(fx2.rate_ars_per_usdt, 1300);
      assert.ok(!fxFetchCalls.some((c) => String(c.url).startsWith(workerUrl)));
      process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN = 'worker-admin-token-super-secret-12345';

      const login2 = await requestJson(url2, 'POST', '/api/admin/login', { password: 'AdminStrongPassword123!' });
      const c2 = (login2.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const csrf2 = (login2.headers['set-cookie'] || []).find((c) => c.startsWith('joif_csrf=')).split(';')[0].split('=')[1];
      const h2 = { Cookie: c2, 'X-CSRF-Token': csrf2 };

      // 7b. PUT tier envía snake_case canónico de Auspex
      const tRes = await requestJson(url2, 'PUT', '/api/admin/v3/tiers/TYRO', {
        price_ars: 18000,
        included_seats: 12,
        build_quota: 4,
        extra_build_jcr: 1.75,
        daily_trials: 7,
        hwid_reset_limit: 5,
        powered_by_joif: true,
        extra_credit_discount_pct: 5
      }, h2);
      assert.equal(tRes.status, 200);
      assert.equal(tRes.body.tier.hwid_reset_limit, 5);
      assert.equal(tRes.body.tier.can_whitelabel, 1);
      assert.equal(tRes.body.tier.can_sub_resellers, 0);
      const tierCall = auspexCalls.at(-1);
      assert.equal(tierCall.method, 'PATCH');
      assert.equal(tierCall.reqPath, '/api/v1/admin/reseller-plans/TYRO');
      assert.equal(tierCall.opts.body.builds_per_month, 4);
      assert.equal(tierCall.opts.body.extra_build_milles, 1750);
      assert.equal(tierCall.opts.body.daily_trial_limit, 7);
      assert.equal(tierCall.opts.body.hwid_reset_limit, 5);
      assert.equal(tierCall.opts.body.show_powered_by_joif, true);
      assert.equal(tierCall.opts.body.extra_seat_discount_pct, 5);
      assert.equal(tierCall.opts.body.can_whitelabel, true);
      assert.equal(tierCall.opts.body.can_sub_resellers, false);
      assert.equal(tierCall.opts.body.build_quota, undefined);
      assert.equal(tierCall.opts.body.extra_build_jcr, undefined);

      // 7c. PUT override envía overrides en snake_case canónico
      const passHash = await hashAdminPassword('ResellerPass123!');
      await bundle2.database.query(
        "INSERT INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('ctr_res', 'Ctr', ?, 'reseller', 'res_ctr_1', 1, 1)",
        [passHash]
      );
      const ovrRes = await requestJson(url2, 'PUT', '/api/admin/v3/resellers/res_ctr_1/override', {
        tier_code: 'TYRO',
        custom_seats: 15,
        custom_price_ars: 20000,
        custom_build_quota: 6,
        extra_build_jcr: 1.2,
        custom_daily_trials: 9,
        custom_hwid_resets: 4,
        can_create_userpass: true
      }, h2);
      assert.equal(ovrRes.status, 200);
      const ovrCall = auspexCalls.at(-1);
      assert.equal(ovrCall.method, 'POST');
      assert.equal(ovrCall.reqPath, '/api/v1/admin/resellers/res_ctr_1/plan');
      assert.equal(ovrCall.opts.body.overrides.override_included_seats, 15);
      assert.equal(ovrCall.opts.body.overrides.override_plan_price_ars, 20000);
      assert.equal(ovrCall.opts.body.overrides.override_builds_per_month, 6);
      assert.equal(ovrCall.opts.body.overrides.override_extra_build_milles, 1200);
      assert.equal(ovrCall.opts.body.overrides.override_daily_trial_limit, 9);
      assert.equal(ovrCall.opts.body.overrides.override_hwid_reset_limit, 4);
      assert.equal(ovrCall.opts.body.overrides.can_create_userpass, true);
      assert.equal(ovrCall.opts.body.overrides.custom_seats, undefined);

      // 7d. POST/PATCH coupons propagan a Auspex y fallos no desincronizan SQLite
      const cpnRes = await requestJson(url2, 'POST', '/api/admin/v3/coupons', { code: 'CONTRACT10', type: 'PLAN_DISCOUNT', value: 10, max_uses: 5 }, h2);
      assert.equal(cpnRes.status, 201);
      assert.equal(auspexCalls.at(-1).method, 'POST');
      assert.equal(auspexCalls.at(-1).reqPath, '/api/v1/admin/coupons');
      assert.equal(auspexCalls.at(-1).opts.body.coupon_type, 'PLAN_DISCOUNT');
      assert.equal(auspexCalls.at(-1).opts.body.discount_pct, 10);

      nextAuspexResponse = { ok: false, status: 500 };
      const patchFail = await requestJson(url2, 'PATCH', '/api/admin/v3/coupons/CONTRACT10', { is_active: false }, h2);
      assert.equal(patchFail.status, 502);
      const cpnRowAfterFail = await bundle2.database.query('SELECT is_active FROM coupons WHERE code = ?', ['CONTRACT10']);
      assert.equal(cpnRowAfterFail.rows[0].is_active, 1);

      const patchOk = await requestJson(url2, 'PATCH', '/api/admin/v3/coupons/CONTRACT10', { is_active: false }, h2);
      assert.equal(patchOk.status, 200);
      assert.equal(auspexCalls.at(-1).method, 'PATCH');
      assert.equal(auspexCalls.at(-1).reqPath, '/api/v1/admin/coupons/CONTRACT10');
      assert.equal(auspexCalls.at(-1).opts.body.is_active, false);

      await requestJson(url2, 'PATCH', '/api/admin/v3/coupons/CONTRACT10', { is_active: true }, h2);

      // 7e. Redeem cupón: NO quema used_count ni inserta redemption si Auspex falla
      const rLogin = await requestJson(url2, 'POST', '/api/auth/login', { username: 'ctr_res', password: 'ResellerPass123!' });
      const rc = (rLogin.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const rCsrf = (rLogin.headers['set-cookie'] || []).find((c) => c.startsWith('joif_csrf=')).split(';')[0].split('=')[1];
      const rh = { Cookie: rc, 'X-CSRF-Token': rCsrf };

      nextAuspexResponse = { ok: false, status: 402 };
      const redeemFail = await requestJson(url2, 'POST', '/api/reseller/v3/coupons/redeem', { code: 'CONTRACT10' }, rh);
      assert.equal(redeemFail.status, 402);
      assert.equal(auspexCalls.at(-1).reqPath, '/api/v1/admin/resellers/res_ctr_1/coupons/redeem');
      assert.ok(auspexCalls.at(-1).opts.headers['X-Idempotency-Key']);
      const cpnCountAfterFail = await bundle2.database.query('SELECT used_count FROM coupons WHERE code = ?', ['CONTRACT10']);
      const redCountAfterFail = await bundle2.database.query('SELECT COUNT(*) as c FROM coupon_redemptions WHERE code = ?', ['CONTRACT10']);
      assert.equal(cpnCountAfterFail.rows[0].used_count, 0);
      assert.equal(redCountAfterFail.rows[0].c, 0);

      const redeemOk = await requestJson(url2, 'POST', '/api/reseller/v3/coupons/redeem', { code: 'CONTRACT10' }, rh);
      assert.equal(redeemOk.status, 200);
      const cpnCountAfterOk = await bundle2.database.query('SELECT used_count FROM coupons WHERE code = ?', ['CONTRACT10']);
      assert.equal(cpnCountAfterOk.rows[0].used_count, 1);

      // 7f. PUT brand envía contrato snake_case canónico al Worker + fuerza powered_by_joif en TYRO
      // Pre-autorizar modo VIP_AND_FREE (admin-only escalation) para probar mapeo hybrid -> Worker
      await bundle2.database.query(
        "INSERT INTO reseller_brand_configs (auspex_reseller_id, service_mode, updated_at_ms) VALUES ('res_ctr_1', 'VIP_AND_FREE', 1)"
      );
      const brandRes = await requestJson(url2, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'CtrVPN',
        slug: 'ctrvpn',
        package_name: 'com.ctr.vpn',
        service_mode: 'VIP_AND_FREE',
        countries: ['us-1'],
        methods: ['ws-ssl'],
        ui_theme: { primaryColor: '#123456', show_powered_by_joif: false, logo_url: 'https://cdn.joif.net/ctrvpn-logo.png' },
        in_app_notice: 'Mantenimiento programado'
      }, rh);
      assert.equal(brandRes.status, 200);
      assert.equal(workerCalls.length, 1);
      assert.equal(workerCalls[0].method, 'PUT');
      assert.equal(workerCalls[0].url, '/api/v1/admin/tenants/res_ctr_1/config');
      assert.equal(workerCalls[0].headers.authorization, 'Bearer worker-admin-token-super-secret-12345');
      assert.equal(workerCalls[0].body.mode, 'hybrid');
      assert.equal(workerCalls[0].body.ui_theme.primary_color, '#123456');
      assert.equal(workerCalls[0].body.ui_theme.show_powered_by_joif, true);
      assert.equal(workerCalls[0].body.ui_theme.app_name, 'CtrVPN');
      assert.equal(workerCalls[0].body.in_app_notice.enabled, true);
      assert.equal(workerCalls[0].body.in_app_notice.body, 'Mantenimiento programado');

      // 7g. APK build rechaza SVG
      const svgRes = await requestJson(url2, 'POST', '/api/reseller/v3/apk/build', {
        version_name: '1.0.0',
        logo_base64: 'data:image/svg+xml;base64,' + Buffer.from('<svg></svg>').toString('base64')
      }, rh);
      assert.equal(svgRes.status, 400);

      // 7h. APK build real con PNG válido + PKCS12 + consume + githubDispatch + callback autenticado
      const samplePng = await sharp({
        create: { width: 64, height: 64, channels: 4, background: { r: 16, g: 185, b: 129, alpha: 1 } }
      }).png().toBuffer();

      const buildRes = await requestJson(url2, 'POST', '/api/reseller/v3/apk/build', {
        version_name: '1.2.3',
        logo_base64: `data:image/png;base64,${samplePng.toString('base64')}`
      }, rh);
      assert.equal(buildRes.status, 202);
      assert.equal(buildRes.body.status, 'QUEUED');
      const consumeCall = auspexCalls.at(-1);
      assert.equal(consumeCall.method, 'POST');
      assert.equal(consumeCall.reqPath, '/api/v1/admin/resellers/res_ctr_1/apk-builds/consume');
      assert.ok(consumeCall.opts.headers['X-Idempotency-Key']);
      assert.equal(dispatchCalls.length, 1);
      const inputs1 = dispatchCalls[0].payload.inputs;
      assert.equal(inputs1.job_id, buildRes.body.job_id);
      assert.equal(inputs1.reseller_id, 'res_ctr_1');
      assert.equal(inputs1.package_name, 'com.ctr.vpn');
      assert.equal(inputs1.app_name, 'CtrVPN');
      assert.equal(inputs1.version_name, '1.2.3');
      assert.equal(inputs1.version_code, '1');
      assert.equal(inputs1.worker_url, workerUrl);
      assert.equal(inputs1.portal_callback_url, `https://panel.joif.net/api/internal/v3/apk-builds/${buildRes.body.job_id}/status`);
      assert.equal(inputs1.logo_url, 'https://cdn.joif.net/ctrvpn-logo.png');
      assert.equal(inputs1.logo_base64, '');

      // Verificar keystore PKCS12 cifrado AES-256-GCM en BD
      const brandRow = await bundle2.database.query('SELECT keystore_enc, logo_png_base64 FROM reseller_brand_configs WHERE auspex_reseller_id = ?', ['res_ctr_1']);
      const [ivHex, tagHex, encHex] = brandRow.rows[0].keystore_enc.split(':');
      const key = crypto.createHash('sha256').update(process.env.KEYSTORE_MASTER_SECRET).digest();
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
      decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
      const plainKs = JSON.parse(Buffer.concat([decipher.update(Buffer.from(encHex, 'hex')), decipher.final()]).toString('utf8'));
      assert.equal(plainKs.format, 'PKCS12');
      assert.ok(plainKs.p12_base64.length > 500);
      assert.ok(plainKs.store_password.length >= 20);
      const logoMeta = await sharp(Buffer.from(brandRow.rows[0].logo_png_base64, 'base64')).metadata();
      assert.equal(logoMeta.width, 512);
      assert.equal(logoMeta.height, 512);

      // 7i. Callback de estado de build
      const cbUnauth = await requestJson(url2, 'POST', `/api/internal/v3/apk-builds/${buildRes.body.job_id}/status`, {
        status: 'SUCCESS'
      });
      assert.equal(cbUnauth.status, 401);

      const sha = 'a'.repeat(64);
      const cbOk = await requestJson(url2, 'POST', `/api/internal/v3/apk-builds/${buildRes.body.job_id}/status`, {
        status: 'SUCCESS',
        download_url: 'https://downloads.joif.net/ctrvpn-1.2.3.apk',
        sha256: sha
      }, { Authorization: 'Bearer gh-callback-secret-super-secure-123456' });
      assert.equal(cbOk.status, 200);
      const jobRow = await bundle2.database.query('SELECT status, apk_url, apk_sha256 FROM apk_build_jobs WHERE job_id = ?', [buildRes.body.job_id]);
      assert.equal(jobRow.rows[0].status, 'SUCCESS');
      assert.equal(jobRow.rows[0].apk_url, 'https://downloads.joif.net/ctrvpn-1.2.3.apk');
      assert.equal(jobRow.rows[0].apk_sha256, sha);

      // 7j. Segundo build: version_code auto-incrementado ('2'), PORTAL_PUBLIC_URL custom y fallback de download_url en callback SUCCESS
      process.env.CLOUDFLARE_WORKER_URL = 'https://api.joif.net/';
      process.env.PORTAL_PUBLIC_URL = 'https://portal.joif.net/';
      const buildRes2 = await requestJson(url2, 'POST', '/api/reseller/v3/apk/build', {
        version_name: '1.2.4'
      }, rh);
      assert.equal(buildRes2.status, 202);
      assert.equal(dispatchCalls.length, 2);
      const inputs2 = dispatchCalls[1].payload.inputs;
      assert.equal(inputs2.job_id, buildRes2.body.job_id);
      assert.equal(inputs2.version_code, '2');
      assert.equal(inputs2.worker_url, 'https://api.joif.net');
      assert.equal(inputs2.portal_callback_url, `https://portal.joif.net/api/internal/v3/apk-builds/${buildRes2.body.job_id}/status`);

      // Tercer build con version_code explícito
      const buildRes3 = await requestJson(url2, 'POST', '/api/reseller/v3/apk/build', {
        version_name: '2.0.0',
        version_code: 10
      }, rh);
      assert.equal(buildRes3.status, 202);
      assert.equal(dispatchCalls[2].payload.inputs.version_code, '10');

      const sha2 = 'b'.repeat(64);
      const cbFallback = await requestJson(url2, 'POST', `/api/internal/v3/apk-builds/${buildRes2.body.job_id}/status`, {
        status: 'SUCCESS',
        sha256: sha2
      }, { Authorization: 'Bearer gh-callback-secret-super-secure-123456' });
      assert.equal(cbFallback.status, 200);
      const expectedFallbackUrl = 'https://api.joif.net/api/v1/apk/download?tenant=res_ctr_1';
      assert.equal(cbFallback.body.download_url, expectedFallbackUrl);

      const jobRow2 = await bundle2.database.query('SELECT status, apk_url, apk_sha256 FROM apk_build_jobs WHERE job_id = ?', [buildRes2.body.job_id]);
      assert.equal(jobRow2.rows[0].status, 'SUCCESS');
      assert.equal(jobRow2.rows[0].apk_url, expectedFallbackUrl);
      assert.equal(jobRow2.rows[0].apk_sha256, sha2);

      const buildsListRes = await requestJson(url2, 'GET', '/api/reseller/v3/apk/builds', undefined, rh);
      assert.equal(buildsListRes.status, 200);
      assert.equal(buildsListRes.body.ok, true);
      assert.ok(Array.isArray(buildsListRes.body.builds));
      assert.ok(buildsListRes.body.builds.length >= 1 && buildsListRes.body.builds.length <= 5);
      assert.ok(buildsListRes.body.builds.some((b) => b.job_id === buildRes2.body.job_id));

      const brandAfterFallback = await bundle2.database.query('SELECT latest_apk_url, latest_apk_version, latest_apk_sha256 FROM reseller_brand_configs WHERE auspex_reseller_id = ?', ['res_ctr_1']);
      assert.equal(brandAfterFallback.rows[0].latest_apk_url, expectedFallbackUrl);
      assert.equal(brandAfterFallback.rows[0].latest_apk_version, '1.2.4');
      assert.equal(brandAfterFallback.rows[0].latest_apk_sha256, sha2);

      const publicPageRes = await requestJson(url2, 'GET', '/app/ctrvpn');
      assert.equal(publicPageRes.status, 200);
      assert.ok(String(publicPageRes.body).includes(expectedFallbackUrl));
    } finally {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      bundle2.closeResources();
      await new Promise((r) => srv2.close(r));
      await new Promise((r) => workerServer.close(r));
      try { fs.rmSync(tmp2, { recursive: true, force: true }); } catch {}
    }
  });

  it('8. APK build sin GITHUB_TOKEN/GITHUB_WL_REPO responde 503 sin bloquear package_name', async () => {
    const prevToken = process.env.GITHUB_TOKEN;
    const prevRepo = process.env.GITHUB_WL_REPO;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_WL_REPO;

    const tmp3 = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-v3-nobuilder-'));
    const bundle3 = createApp({
      dbPath: path.join(tmp3, 'portal.sqlite'),
      adminPassword: 'AdminStrongPassword123!',
      disableFxScheduler: true
    });
    await bundle3.database.ready;
    const srv3 = bundle3.app.listen(0, '127.0.0.1');
    await new Promise((r) => srv3.once('listening', r));
    const url3 = `http://127.0.0.1:${srv3.address().port}`;
    try {
      const passHash = await hashAdminPassword('ResellerPass123!');
      await bundle3.database.query(
        "INSERT INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('nb_res', 'NB', ?, 'reseller', 'res_nb_1', 1, 1)",
        [passHash]
      );
      const rLogin = await requestJson(url3, 'POST', '/api/auth/login', { username: 'nb_res', password: 'ResellerPass123!' });
      const rc = (rLogin.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const rCsrf = (rLogin.headers['set-cookie'] || []).find((c) => c.startsWith('joif_csrf=')).split(';')[0].split('=')[1];
      const rh = { Cookie: rc, 'X-CSRF-Token': rCsrf };

      await requestJson(url3, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'NoBuilder',
        slug: 'nobuilder',
        package_name: 'com.no.builder'
      }, rh);

      const resBuild = await requestJson(url3, 'POST', '/api/reseller/v3/apk/build', { version_name: '1.0.0' }, rh);
      assert.equal(resBuild.status, 503);
      assert.equal(resBuild.body.code, 'BUILDER_NOT_CONFIGURED');

      const brandRow = await bundle3.database.query('SELECT package_locked, builds_used_month FROM reseller_brand_configs WHERE auspex_reseller_id = ?', ['res_nb_1']);
      assert.equal(brandRow.rows[0].package_locked, 0);
      assert.equal(brandRow.rows[0].builds_used_month, 0);
    } finally {
      if (prevToken === undefined) delete process.env.GITHUB_TOKEN; else process.env.GITHUB_TOKEN = prevToken;
      if (prevRepo === undefined) delete process.env.GITHUB_WL_REPO; else process.env.GITHUB_WL_REPO = prevRepo;
      bundle3.closeResources();
      await new Promise((r) => srv3.close(r));
      try { fs.rmSync(tmp3, { recursive: true, force: true }); } catch {}
    }
  });

  it('9. Regresiones QA/Security: vip_only->hybrid, rollback TYRO+Worker, partial in_app_notice, discount 0..80, callback secret estricto', async () => {
    const workerCalls = [];
    const workerServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch { parsed = body; }
        workerCalls.push({ method: req.method, url: req.url, headers: req.headers, body: parsed });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((r) => workerServer.listen(0, '127.0.0.1', r));
    const workerUrl = `http://127.0.0.1:${workerServer.address().port}`;

    const prevEnv = {
      CLOUDFLARE_WORKER_URL: process.env.CLOUDFLARE_WORKER_URL,
      CLOUDFLARE_WORKER_ADMIN_TOKEN: process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN,
      GITHUB_CALLBACK_SECRET: process.env.GITHUB_CALLBACK_SECRET
    };
    process.env.CLOUDFLARE_WORKER_URL = workerUrl;
    process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN = 'worker-only-token-not-for-callback-123';
    delete process.env.GITHUB_CALLBACK_SECRET;

    const tmp4 = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-v3-sec-'));
    const bundle4 = createApp({
      dbPath: path.join(tmp4, 'portal.sqlite'),
      adminPassword: 'AdminStrongPassword123!',
      disableFxScheduler: true,
      auspexClient: { request: async () => ({ ok: true, status: 200 }) }
    });
    await bundle4.database.ready;
    const srv4 = bundle4.app.listen(0, '127.0.0.1');
    await new Promise((r) => srv4.once('listening', r));
    const url4 = `http://127.0.0.1:${srv4.address().port}`;

    try {
      const aLogin = await requestJson(url4, 'POST', '/api/admin/login', { password: 'AdminStrongPassword123!' });
      const ac = (aLogin.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const aCsrf = (aLogin.headers['set-cookie'] || []).find((c) => c.startsWith('joif_csrf=')).split(';')[0].split('=')[1];
      const ah = { Cookie: ac, 'X-CSRF-Token': aCsrf };

      const passHash = await hashAdminPassword('ResellerPass123!');
      await bundle4.database.query(
        "INSERT INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('sec_res', 'Sec', ?, 'reseller', 'res_sec_1', 1, 1)",
        [passHash]
      );

      // Sec #4: rechazo extra_seat_discount_pct > 80 en tier y override
      const badTierPct = await requestJson(url4, 'PUT', '/api/admin/v3/tiers/TYRO', {
        price_ars: 10000,
        extra_seat_discount_pct: 85,
        show_powered_by_joif: false
      }, ah);
      assert.equal(badTierPct.status, 400);

      const badOvrPct = await requestJson(url4, 'PUT', '/api/admin/v3/resellers/res_sec_1/override', {
        tier_code: 'TYRO',
        override_extra_seat_discount_pct: 85
      }, ah);
      assert.equal(badOvrPct.status, 400);

      // Sec #10: TYRO fuerza show_powered_by_joif: true en tier y override
      const tyroTier = await requestJson(url4, 'PUT', '/api/admin/v3/tiers/TYRO', {
        price_ars: 10000,
        extra_seat_discount_pct: 10,
        show_powered_by_joif: false
      }, ah);
      assert.equal(tyroTier.status, 200);
      assert.equal(tyroTier.body.tier.powered_by_joif, 1);

      const tyroOvr = await requestJson(url4, 'PUT', '/api/admin/v3/resellers/res_sec_1/override', {
        tier_code: 'TYRO',
        override_extra_seat_discount_pct: 10,
        override_show_powered_by_joif: false
      }, ah);
      assert.equal(tyroOvr.status, 200);
      assert.equal(tyroOvr.body.override.powered_by_joif, 1);

      const rLogin = await requestJson(url4, 'POST', '/api/auth/login', { username: 'sec_res', password: 'ResellerPass123!' });
      const rc = (rLogin.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const rCsrf = (rLogin.headers['set-cookie'] || []).find((c) => c.startsWith('joif_csrf=')).split(';')[0].split('=')[1];
      const rh = { Cookie: rc, 'X-CSRF-Token': rCsrf };

      // Sec #1: bloqueo vip_only -> hybrid
      const escalate = await requestJson(url4, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'SecVPN',
        slug: 'secvpn-app',
        package_name: 'com.sec.vpn',
        service_mode: 'VIP_AND_FREE'
      }, rh);
      assert.equal(escalate.status, 403);
      assert.equal(escalate.body.code, 'HYBRID_NOT_ALLOWED');

      // Sec #21: slug reservado rechazado
      const badSlug = await requestJson(url4, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'SecVPN',
        slug: 'reseller',
        package_name: 'com.sec.vpn'
      }, rh);
      assert.equal(badSlug.status, 400);

      // QA #3: update parcial SIN in_app_notice no envía in_app_notice al Worker
      const partialBrand = await requestJson(url4, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'SecVPN',
        slug: 'secvpn-app',
        package_name: 'com.sec.vpn',
        service_mode: 'VIP_ONLY',
        countries: ['us-1'],
        methods: ['ws-ssl'],
        ui_theme: { primaryColor: '#112233' }
      }, rh);
      assert.equal(partialBrand.status, 200);
      assert.equal(workerCalls.length, 1);
      assert.equal('in_app_notice' in workerCalls[0].body, false);
      assert.equal(workerCalls[0].body.mode, 'vip_only');

      // Sec #2: rollback fuerza show_powered_by_joif: true en TYRO y propaga al Worker
      await bundle4.database.query(
        "UPDATE reseller_brand_configs SET theme_history_json = ? WHERE auspex_reseller_id = 'res_sec_1'",
        [JSON.stringify([JSON.stringify({ primary_color: '#abcdef', show_powered_by_joif: false })])]
      );
      const rb = await requestJson(url4, 'POST', '/api/reseller/v3/brand/rollback', {}, rh);
      assert.equal(rb.status, 200);
      assert.equal(rb.body.ui_theme.primary_color, '#abcdef');
      assert.equal(rb.body.ui_theme.show_powered_by_joif, true);
      assert.equal(workerCalls.length, 2);
      assert.equal(workerCalls[1].body.ui_theme.primary_color, '#abcdef');
      assert.equal(workerCalls[1].body.ui_theme.show_powered_by_joif, true);

      // Sync OTA al Worker incluso con countries=[] y methods=[] vacíos
      const emptyNodesBrand = await requestJson(url4, 'PUT', '/api/reseller/v3/brand', {
        app_name: 'SecVPN EmptyNodes',
        slug: 'secvpn-app',
        package_name: 'com.sec.vpn',
        service_mode: 'VIP_ONLY',
        countries: [],
        methods: [],
        banner_html: '<b>Aviso OTA</b>',
        ui_theme: { primaryColor: '#224466' }
      }, rh);
      assert.equal(emptyNodesBrand.status, 200);
      assert.equal(workerCalls.length, 3);
      assert.deepEqual(workerCalls[2].body.enabled_server_ids, []);
      assert.deepEqual(workerCalls[2].body.enabled_method_ids, []);
      assert.equal(workerCalls[2].body.ui_theme.app_name, 'SecVPN EmptyNodes');
      assert.equal(workerCalls[2].body.ui_theme.primary_color, '#224466');
      assert.equal(workerCalls[2].body.tunnel_banner, '<b>Aviso OTA</b>');

      // Sec #13: /app/:slug rechaza http:// (exige https://)
      await bundle4.database.query(
        "UPDATE reseller_brand_configs SET latest_apk_url = 'http://insecure.example/app.apk' WHERE auspex_reseller_id = 'res_sec_1'"
      );
      const slugHttp = await requestJson(url4, 'GET', '/app/secvpn-app');
      assert.equal(slugHttp.status, 200);
      assert.ok(!String(slugHttp.body).includes('http://insecure.example/app.apk'));
      assert.ok(String(slugHttp.body).includes('href="#"'));

      // Sec #7: callback exige GITHUB_CALLBACK_SECRET (ignora CLOUDFLARE_WORKER_ADMIN_TOKEN)
      const cbNoSecret = await requestJson(url4, 'POST', '/api/internal/v3/apk-builds/bld_0123456789abcdef/status', {
        status: 'SUCCESS'
      }, { Authorization: 'Bearer worker-only-token-not-for-callback-123' });
      assert.equal(cbNoSecret.status, 503);
    } finally {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      bundle4.closeResources();
      await new Promise((r) => srv4.close(r));
      await new Promise((r) => workerServer.close(r));
      try { fs.rmSync(tmp4, { recursive: true, force: true }); } catch {}
    }
  });

  it('10. GET /api/reseller/v3/catalog-options: campos seguros, aislamiento vip_only y soporte servers/methods', async () => {
    const tmp5 = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-v3-catopt-'));
    const mockCatalogState = {
      ok: true,
      status: 200,
      data: {
        published: {
          node_regions: [
            {
              id: 'latam',
              name: 'Latinoamérica',
              servers: [
                {
                  id: 'srv-vip-ar',
                  name: 'Argentina VIP 1',
                  country_code: 'AR',
                  flag: '🇦🇷',
                  access_tier: 'VIP',
                  enabled: true,
                  host: '1.2.3.4',
                  direct_host: 'ar1.secret.example',
                  ssh_pass: 'super-secret-pass',
                  bug_host: 'bug.example.com'
                },
                {
                  id: 'srv-free-br',
                  name: 'Brasil Gratis',
                  country_code: 'BR',
                  flag: '🇧🇷',
                  access_tier: 'FREE',
                  enabled: true,
                  host: '5.6.7.8'
                },
                {
                  id: 'srv-all-us',
                  name: 'USA Todos',
                  country_code: 'US',
                  flag: '🇺🇸',
                  tier: 'ALL',
                  enabled: true,
                  host: '9.10.11.12'
                },
                {
                  id: 'srv-vip-disabled',
                  name: 'VIP Apagado',
                  country_code: 'CL',
                  access_tier: 'VIP',
                  enabled: false
                }
              ]
            }
          ],
          method_regions: [
            {
              id: 'ar-methods',
              name: 'Argentina',
              servers: [
                {
                  id: 'm-ar-ws',
                  name: 'AR WS SSL',
                  protocol: 'ssh-ws',
                  requires_route: 'cloudflare',
                  enabled: true,
                  payload: 'GET / HTTP/1.1[crlf]Host: secret[crlf][crlf]',
                  bug_host: 'secret.bug.host',
                  sni: 'sni.secret.host',
                  proxy_host: 'proxy.secret',
                  cloudflare_host: 'cf.secret',
                  cloudfront_host: 'cfr.secret',
                  ws_path: '/secret-ws'
                },
                {
                  id: 'm-ar-off',
                  name: 'AR Apagado',
                  protocol: 'ssh-ws',
                  enabled: false
                }
              ]
            },
            {
              id: 'br-methods',
              name: 'Brasil',
              methods: [
                {
                  id: 'm-br-vless',
                  name: 'BR VLESS TLS',
                  type: 'vless',
                  enabled: true,
                  payload: 'SECRET_PAYLOAD',
                  sni: 'secret.sni'
                }
              ]
            }
          ]
        }
      }
    };

    const bundle5 = createApp({
      dbPath: path.join(tmp5, 'portal.sqlite'),
      adminPassword: 'AdminStrongPassword123!',
      disableFxScheduler: true,
      auspexClient: { request: async () => ({ ok: true, status: 200 }) },
      catalogClient: {
        isConfigured: () => true,
        getState: async () => mockCatalogState
      }
    });
    await bundle5.database.ready;
    const srv5 = bundle5.app.listen(0, '127.0.0.1');
    await new Promise((r) => srv5.once('listening', r));
    const url5 = `http://127.0.0.1:${srv5.address().port}`;
    try {
      const unauth = await requestJson(url5, 'GET', '/api/reseller/v3/catalog-options');
      assert.equal(unauth.status, 401);

      const passHash = await hashAdminPassword('ResellerPass123!');
      await bundle5.database.query(
        "INSERT INTO reseller_accounts (username, display_name, password_hash, role, auspex_reseller_id, created_at_ms, updated_at_ms) VALUES ('cat_res', 'Cat', ?, 'reseller', 'res_cat_1', 1, 1)",
        [passHash]
      );
      const rLogin = await requestJson(url5, 'POST', '/api/auth/login', {
        username: 'cat_res',
        password: 'ResellerPass123!'
      });
      assert.equal(rLogin.status, 200);
      const rc = (rLogin.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const rh = { Cookie: rc };

      const catRes = await requestJson(url5, 'GET', '/api/reseller/v3/catalog-options', undefined, rh);
      assert.equal(catRes.status, 200);
      assert.equal(catRes.body.ok, true);
      assert.equal(catRes.body.mode, 'vip_only');

      // Aislamiento vip_only: solo srv-vip-ar (excluye FREE, ALL y disabled)
      assert.deepEqual(catRes.body.servers, [
        {
          id: 'srv-vip-ar',
          name: 'Argentina VIP 1',
          region: 'Latinoamérica',
          country_code: 'AR',
          flag: '🇦🇷',
          tier: 'VIP'
        }
      ]);

      // Soporta method_regions[].servers y method_regions[].methods
      assert.deepEqual(catRes.body.methods, [
        {
          id: 'm-ar-ws',
          name: 'AR WS SSL',
          region: 'Argentina',
          protocol: 'ssh-ws',
          requires_route: 'cloudflare'
        },
        {
          id: 'm-br-vless',
          name: 'BR VLESS TLS',
          region: 'Brasil',
          protocol: 'vless',
          requires_route: 'any'
        }
      ]);

      // Ningún campo sensible filtrado
      const rawJson = JSON.stringify(catRes.body);
      for (const forbidden of [
        'payload', 'host', 'bug_host', 'direct_host', 'ssh_pass',
        'sni', 'proxy_host', 'cloudflare_host', 'cloudfront_host', 'ws_path',
        'super-secret-pass', 'SECRET_PAYLOAD', 'ar1.secret.example'
      ]) {
        assert.ok(!rawJson.includes(forbidden), `Se filtró dato sensible: ${forbidden}`);
      }
    } finally {
      bundle5.closeResources();
      await new Promise((r) => srv5.close(r));
      try { fs.rmSync(tmp5, { recursive: true, force: true }); } catch {}
    }
  });

  it('GET /api/public/v3/brand/:resellerId/logo.png sirve PNG público con headers seguros', async () => {
    const pngBuf = await sharp({
      create: { width: 16, height: 16, channels: 4, background: { r: 16, g: 185, b: 129, alpha: 1 } }
    }).png().toBuffer();
    const logoB64 = `data:image/png;base64,${pngBuf.toString('base64')}`;
    await dbRef.query(
      `INSERT OR REPLACE INTO reseller_brand_configs (auspex_reseller_id, app_name, package_name, logo_png_base64, updated_at_ms)
       VALUES (?, 'LogoTest', 'com.test.logoapp', ?, ?)`,
      ['res_logo_pub1', logoB64, Date.now()]
    );

    const res = await fetch(`${baseUrl}/api/public/v3/brand/res_logo_pub1/logo.png`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'image/png');
    assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    const bodyBuf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual(bodyBuf.subarray(0, 4), Buffer.from([0x89, 0x50, 0x4e, 0x47]));

    const missing = await fetch(`${baseUrl}/api/public/v3/brand/res_no_existe/logo.png`);
    assert.equal(missing.status, 404);

    const invalid = await fetch(`${baseUrl}/api/public/v3/brand/a/logo.png`);
    assert.equal(invalid.status, 404);
  });

  it('POST /api/reseller/users/:userId/reissue-code requiere sesión, valida userId y propaga campos', async () => {
    const unauth = await requestJson(baseUrl, 'POST', '/api/reseller/users/usr_test_1/reissue-code', {});
    assert.equal(unauth.status, 401);

    const loginRes = await requestJson(baseUrl, 'POST', '/api/auth/login', {
      username: 'res_e2e',
      password: 'ResellerPass123!'
    });
    assert.equal(loginRes.status, 200);
    const cookies = loginRes.headers['set-cookie'] || [];
    const resCookie = cookies.map((c) => c.split(';')[0]).join('; ');
    const csrfC = cookies.find((c) => c.startsWith('joif_csrf='));
    const resCsrf = csrfC ? csrfC.split(';')[0].split('=')[1] : '';

    const badId = await requestJson(baseUrl, 'POST', '/api/reseller/users/!bad!/reissue-code', {}, {
      Cookie: resCookie,
      'X-CSRF-Token': resCsrf
    });
    assert.equal(badId.status, 400);

    const okRes = await requestJson(baseUrl, 'POST', '/api/reseller/users/usr_test_1/reissue-code', {}, {
      Cookie: resCookie,
      'X-CSRF-Token': resCsrf
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body.ok, true);
    assert.ok('activation_code' in okRes.body);
    assert.ok('activation_expires_at' in okRes.body);
    assert.ok('status' in okRes.body);
  });
});
