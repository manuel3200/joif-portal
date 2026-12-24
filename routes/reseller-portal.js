'use strict';

const crypto = require('node:crypto');

function mountResellerPortalRoutes({ app, deps }) {
  const {
    database,
    getDelegateEncSecret,
    decryptDelegateSecret,
    calculateSeatPriceMilles,
    requireSession,
    auspexClient,
    isChytapayEnabled,
    handleAuspexError,
    auditLog,
    getAuditActor,
    getClientIp,
    AUSPEX_ENTITY_ID_RE,
    sendSafeServerError,
    resellerApiLimiter,
    requireResellerAuthV2,
    requireResellerAuth,
    withQuotaMutex,
    inFlightByResellerKey,
    inFlightByServer,
    bumpCounter,
    createEdgeAccount,
    deleteEdgeAccount
  } = deps;

  // =========================================================================
  // FASE 2: PORTAL WEB SCOPED DE REVENDEDORES (/api/reseller/*)
  // Aislamiento estricto por req.auth.auspex_reseller_id (nunca por body/query)
  // =========================================================================
  const resolveDelegateKeyForReseller = async (auspexResellerId) => {
    const rowRes = await database.query(
      'SELECT auspex_delegate_key_enc FROM reseller_accounts WHERE auspex_reseller_id = ? LIMIT 1',
      [auspexResellerId]
    );
    const enc = rowRes.rows[0]?.auspex_delegate_key_enc;
    if (!enc) return null;
    const encMaster = await getDelegateEncSecret();
    return decryptDelegateSecret(enc, encMaster);
  };

  const buildPricingTiers = () => ([7, 15, 30, 90, 365]).map((days) => ({
    days,
    base_milles: calculateSeatPriceMilles({ days, maxConnections: 1 }),
    extra_conn_milles: 800
  }));

  app.get('/api/reseller/dashboard', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const [summaryRes, usersRes, topupRes] = await Promise.all([
        auspexClient.getReseller(rid),
        auspexClient.listUsers({ reseller_id: rid, page: 1, limit: 100 }),
        database.query(
          'SELECT request_id, amount_usd_cents, amount_milles, provider, external_receipt_ref, status, review_note, created_at_ms, reviewed_at_ms FROM topup_requests WHERE auspex_reseller_id = ? ORDER BY created_at_ms DESC LIMIT 30',
          [rid]
        )
      ]);
      if (!summaryRes.ok) return res.status(summaryRes.status).json(summaryRes.data);

      const rawUsers = Array.isArray(usersRes.data?.users) ? usersRes.data.users : [];
      const scopedUsers = rawUsers.filter((u) => u.reseller_id === rid);
      const activeSeatsCount = scopedUsers.filter((u) => u.status === 'ACTIVE' || u.status === 'PENDING_ACTIVATION').length;

      return res.json({
        ok: true,
        reseller: summaryRes.data.reseller,
        ledger: summaryRes.data.ledger || [],
        traffic_light: summaryRes.data.traffic_light || null,
        users: scopedUsers,
        active_seats_count: activeSeatsCount,
        topup_requests: topupRes.rows || [],
        pricing_tiers: buildPricingTiers(),
        extra_conn_milles: 800,
        daily_refund_cap: 5,
        chytapay_enabled: isChytapayEnabled()
      });
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_DASHBOARD', err);
    }
  });

  app.post('/api/reseller/users', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const authMode = String(body.auth_mode || 'VIP_SEAT').trim().toUpperCase();
      const isTrial = body.is_trial === true;
      const days = isTrial ? 1 : Number(body.days || 30);
      const maxConnections = isTrial ? 1 : Number(body.max_connections || 1);

      if (!Number.isInteger(days) || days < 1 || days > 365) {
        return res.status(400).json({ ok: false, error: 'days debe ser un entero entre 1 y 365.' });
      }
      if (!Number.isInteger(maxConnections) || maxConnections < 1 || maxConnections > 10) {
        return res.status(400).json({ ok: false, error: 'max_connections debe ser un entero entre 1 y 10.' });
      }

      const alias = typeof body.alias === 'string' && body.alias.trim() ? body.alias.trim().slice(0, 64) : undefined;
      const idemKey = (typeof req.headers['x-idempotency-key'] === 'string' && req.headers['x-idempotency-key'].trim().length >= 8)
        ? req.headers['x-idempotency-key'].trim()
        : `web_${crypto.randomBytes(10).toString('hex')}`;

      if (authMode === 'USERPASS') {
        const username = typeof body.username === 'string' ? body.username.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        if (!/^[a-zA-Z0-9_]{3,24}$/.test(username) || password.length < 4 || password.length > 64 || /[\r\n\0:]/.test(password)) {
          return res.status(400).json({ ok: false, error: 'username (3-24 alfanuméricos) y password (4-64) válidos son requeridos.' });
        }
        const summaryRes = await auspexClient.getReseller(rid);
        if (!summaryRes.ok) return res.status(summaryRes.status).json(summaryRes.data);
        const priceMilles = calculateSeatPriceMilles({ days, maxConnections, isTrial });
        const balanceMilles = Number(summaryRes.data?.reseller?.balance_milles || 0);
        if (balanceMilles < priceMilles) {
          return res.status(402).json({ ok: false, code: 'INSUFFICIENT_BALANCE', error: 'Saldo JCr insuficiente.' });
        }
        const created = await auspexClient.createUser({
          auth_mode: 'USERPASS',
          username,
          password,
          days,
          max_connections: maxConnections,
          reseller_id: rid,
          ...(alias ? { alias } : {})
        });
        auditLog.record({
          actor: getAuditActor(req),
          ip: getClientIp(req),
          action: 'RESELLER_USERPASS_CREATED',
          resource_id: rid,
          result: created.ok ? 'OK' : 'ERROR',
          summary: `Revendedor ${req.auth.username} creó USERPASS ${username} (${days}d)`
        });
        return res.status(created.status).json(created.data);
      }

      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada de Auspex para este revendedor.' });
      }
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', '/api/v2/reseller/users', {
        body: {
          days,
          max_connections: maxConnections,
          is_trial: isTrial,
          activation_mode: body.activation_mode === 'PREBOUND_HWID' ? 'PREBOUND_HWID' : 'CLAIM_ANY_HWID',
          ...(typeof body.hwid === 'string' && body.hwid.trim() ? { hwid: body.hwid.trim() } : {}),
          ...(alias ? { alias } : {})
        },
        headers: { 'X-Idempotency-Key': idemKey }
      });
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: isTrial ? 'RESELLER_TRIAL_CREATED' : 'RESELLER_SEAT_CREATED',
        resource_id: rid,
        result: out.ok ? 'OK' : 'ERROR',
        summary: `Revendedor ${req.auth.username} aprovisionó asiento (${days}d, ${maxConnections} conn)`
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_USER_CREATE', err);
    }
  });

  app.post('/api/reseller/users/:userId/renew', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.' });
      }
      const days = Number(req.body?.days || 30);
      if (!Number.isInteger(days) || days < 1 || days > 365) {
        return res.status(400).json({ ok: false, error: 'days debe ser un entero entre 1 y 365.' });
      }
      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada de Auspex.' });
      }
      const idemKey = `ren_${crypto.randomBytes(10).toString('hex')}`;
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', `/api/v2/reseller/users/${encodeURIComponent(userId)}/renew`, {
        body: { days },
        headers: { 'X-Idempotency-Key': idemKey }
      });
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'RESELLER_SEAT_RENEWED',
        resource_id: userId,
        result: out.ok ? 'OK' : 'ERROR',
        summary: `Revendedor ${req.auth.username} renovó ${userId} +${days}d`
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_USER_RENEW', err);
    }
  });

  app.post('/api/reseller/users/:userId/refund', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.' });
      }
      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada de Auspex.' });
      }
      const idemKey = `ref_${crypto.randomBytes(10).toString('hex')}`;
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', `/api/v2/reseller/users/${encodeURIComponent(userId)}/revoke-if-pending`, {
        body: {},
        headers: { 'X-Idempotency-Key': idemKey }
      });
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'RESELLER_SEAT_REFUNDED',
        resource_id: userId,
        result: out.ok ? 'OK' : 'ERROR',
        summary: `Revendedor ${req.auth.username} solicitó reembolso <24h de ${userId}`
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_USER_REFUND', err);
    }
  });

  app.post('/api/reseller/users/:userId/reissue-code', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const { userId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(userId)) {
        return res.status(400).json({ ok: false, error: 'userId inválido.' });
      }
      const out = await auspexClient.request(
        'POST',
        `/api/v1/admin/resellers/${encodeURIComponent(rid)}/users/${encodeURIComponent(userId)}/reissue-code`,
        { body: {} }
      );
      if (auditLog && typeof auditLog.record === 'function') {
        auditLog.record({
          actor: getAuditActor(req),
          ip: getClientIp(req),
          action: 'RESELLER_SEAT_CODE_REISSUED',
          resource_id: userId,
          result: out.ok ? 'OK' : 'ERROR',
          summary: `Revendedor ${req.auth.username} reemitió código gratis de ${userId}`
        });
      }
      if (!out.ok) {
        return res.status(out.status || 502).json(out.data || { ok: false, error: 'No se pudo reemitir el código.' });
      }
      const data = out.data && typeof out.data === 'object' ? out.data : {};
      return res.status(out.status || 200).json({
        ...data,
        ok: true,
        activation_code: data.activation_code ?? null,
        activation_expires_at: data.activation_expires_at ?? null,
        status: data.status ?? null
      });
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_USER_REISSUE_CODE', err);
    }
  });

  app.post('/api/reseller/topup-requests', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const amountUsd = Number(body.amount_usd);
      const receiptRef = typeof body.external_receipt_ref === 'string' ? body.external_receipt_ref.trim().slice(0, 128) : '';
      const provider = typeof body.provider === 'string' && body.provider.trim()
        ? body.provider.trim().toUpperCase().slice(0, 32)
        : 'MANUAL';
      const note = typeof body.note === 'string' && body.note.trim() ? body.note.trim().slice(0, 250) : null;

      if (!Number.isFinite(amountUsd) || amountUsd < 1 || amountUsd > 10000) {
        return res.status(400).json({ ok: false, error: 'amount_usd debe estar entre $1 y $10,000 USD.' });
      }
      if (!receiptRef || receiptRef.length < 4) {
        return res.status(400).json({ ok: false, error: 'external_receipt_ref (comprobante/referencia único) obligatorio.' });
      }

      const amountUsdCents = Math.round(amountUsd * 100);
      const amountMilles = Math.round(amountUsd * 1000);
      const requestId = `treq_${crypto.randomBytes(6).toString('hex')}`;
      const now = Date.now();

      try {
        await database.query(`
          INSERT INTO topup_requests (
            request_id, account_id, auspex_reseller_id, amount_usd_cents, amount_milles,
            provider, external_receipt_ref, note, status, created_at_ms
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_REVIEW', ?)
        `, [requestId, req.auth.account_id, rid, amountUsdCents, amountMilles, provider, receiptRef, note, now]);
      } catch (dbErr) {
        if (String(dbErr?.message || '').includes('UNIQUE')) {
          return res.status(409).json({
            ok: false,
            code: 'DUPLICATE_RECEIPT',
            error: 'El comprobante external_receipt_ref ya fue enviado anteriormente.'
          });
        }
        throw dbErr;
      }

      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'RESELLER_TOPUP_REQUESTED',
        resource_id: requestId,
        summary: `Solicitud recarga manual $${amountUsd.toFixed(2)} USD (${(amountMilles / 1000).toFixed(3)} JCr, ref=${receiptRef})`
      });
      auditLog.sendTelegramForensicAlert(
        `💳 Nueva Solicitud de Recarga Manual\nRevendedor: ${req.auth.username} (${rid})\nMonto: $${amountUsd.toFixed(2)} USD (${(amountMilles / 1000).toFixed(3)} JCr)\nMétodo: ${provider}\nComprobante: ${receiptRef}${amountUsd > 100 ? '\n⚠️ Monto > $100 USD (requiere doble confirmación)' : ''}`
      ).catch(() => {});

      return res.status(201).json({
        ok: true,
        request: {
          request_id: requestId,
          auspex_reseller_id: rid,
          amount_usd_cents: amountUsdCents,
          amount_milles: amountMilles,
          provider,
          external_receipt_ref: receiptRef,
          status: 'PENDING_REVIEW',
          created_at_ms: now
        }
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_TOPUP_REQUEST', err);
    }
  });

  app.post('/api/reseller/topup-chytapay', requireSession(['master', 'reseller']), async (req, res) => {
    try {
      if (!isChytapayEnabled()) {
        return res.status(503).json({
          ok: false,
          code: 'CHYTAPAY_DISABLED',
          error: 'Checkout ChytaPay desactivado hasta configurar CHYTAPAY_ENABLED=true y CHYTAPAY_WEBHOOK_SECRET.'
        });
      }
      const rid = req.auth.auspex_reseller_id;
      const amountUsd = Number(req.body?.amount_usd);
      if (!Number.isFinite(amountUsd) || amountUsd < 1 || amountUsd > 500) {
        return res.status(400).json({ ok: false, error: 'amount_usd debe estar entre $1 y $500 USD.' });
      }
      const orderId = `chy_res_${crypto.randomBytes(8).toString('hex')}`;
      const expectedCents = Math.round(amountUsd * 100);
      await database.query(`
        INSERT INTO payment_orders (order_id, subscription_id, plan_id, days, expected_amount_cents, currency, status, created_at_ms)
        VALUES (?, ?, NULL, 1, ?, 'USD', 'PENDING', ?)
      `, [orderId, `reseller_topup:${rid}`, expectedCents, Date.now()]);

      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'RESELLER_CHYTAPAY_ORDER_CREATED',
        resource_id: orderId,
        summary: `Orden ChytaPay $${amountUsd.toFixed(2)} USD creada para ${rid}`
      });

      return res.status(201).json({
        ok: true,
        order_id: orderId,
        subscription_id: `reseller_topup:${rid}`,
        amount_usd: amountUsd,
        amount_cents: expectedCents,
        currency: 'USD',
        amount_milles: Math.round(amountUsd * 1000)
      });
    } catch (err) {
      return sendSafeServerError(res, 'RESELLER_CHYTAPAY_ORDER', err);
    }
  });

  app.post('/api/reseller/sub-resellers', requireSession(['master']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada de Auspex.' });
      }
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', '/api/v2/reseller/sub-resellers', {
        body: {
          name: typeof body.name === 'string' ? body.name.trim().slice(0, 64) : '',
          max_active_seats: Number(body.max_active_seats) || 25,
          daily_trial_limit: Number(body.daily_trial_limit ?? 2)
        }
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_SUB_CREATE', err);
    }
  });

  app.post('/api/reseller/sub-resellers/:subId/transfer-balance', requireSession(['master']), async (req, res) => {
    try {
      const rid = req.auth.auspex_reseller_id;
      const { subId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(subId)) {
        return res.status(400).json({ ok: false, error: 'subId inválido.' });
      }
      const amountJcr = Number(req.body?.amount_jcr);
      const amountMilles = Number.isInteger(Number(req.body?.amount_milles)) && Number(req.body?.amount_milles) > 0
        ? Number(req.body.amount_milles)
        : Math.round((Number.isFinite(amountJcr) ? amountJcr : 0) * 1000);
      if (!Number.isInteger(amountMilles) || amountMilles <= 0) {
        return res.status(400).json({ ok: false, error: 'amount_jcr / amount_milles inválido (> 0).' });
      }
      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada de Auspex.' });
      }
      const idemKey = `trf_${crypto.randomBytes(10).toString('hex')}`;
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', `/api/v2/reseller/sub-resellers/${encodeURIComponent(subId)}/transfer-balance`, {
        body: { amount_milles: amountMilles, idempotency_key: idemKey },
        headers: { 'X-Idempotency-Key': idemKey }
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_SUB_TRANSFER', err);
    }
  });

  // =========================================================================
  // API v2 EXTERNA DE REVENDEDORES CON API KEYS V2 (joif_res2_* SHA-256)
  // =========================================================================
  app.use('/api/v2/reseller', resellerApiLimiter);

  app.get('/api/v2/reseller/me', requireResellerAuthV2, async (req, res) => {
    try {
      const rid = req.resellerKeyV2.auspex_reseller_id;
      if (!rid) {
        return res.json({ ok: true, key_id: req.resellerKeyV2.key_id, scope: 'global' });
      }
      const out = await auspexClient.getReseller(rid);
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_V2_ME', err);
    }
  });

  app.post('/api/v2/reseller/users', requireResellerAuthV2, async (req, res) => {
    try {
      const rid = req.resellerKeyV2.auspex_reseller_id;
      if (!rid) {
        return res.status(400).json({ ok: false, error: 'Esta API Key v2 no está vinculada a un auspex_reseller_id.' });
      }
      const delegateKey = await resolveDelegateKeyForReseller(rid);
      if (!delegateKey) {
        return res.status(503).json({ ok: false, code: 'DELEGATE_KEY_MISSING', error: 'Falta credencial delegada del revendedor.' });
      }
      const idemKey = (typeof req.headers['x-idempotency-key'] === 'string' && req.headers['x-idempotency-key'].trim().length >= 8)
        ? req.headers['x-idempotency-key'].trim()
        : `v2_${crypto.randomBytes(10).toString('hex')}`;
      const out = await auspexClient.resellerV2Request(delegateKey, 'POST', '/api/v2/reseller/users', {
        body: req.body || {},
        headers: { 'X-Idempotency-Key': idemKey }
      });
      return res.status(out.status).json(out.data);
    } catch (err) {
      return handleAuspexError(res, 'RESELLER_V2_CREATE_USER', err);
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
}

module.exports = { mountResellerPortalRoutes };
