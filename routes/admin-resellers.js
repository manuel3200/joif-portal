'use strict';

const crypto = require('node:crypto');

function mountAdminResellerRoutes({ app, deps }) {
  const {
    requireAdmin,
    database,
    auspexClient,
    sendSafeServerError,
    getDelegateEncSecret,
    encryptDelegateSecret,
    hashAdminPassword,
    auditLog,
    getAuditActor,
    getClientIp,
    handleAuspexError,
    AUSPEX_ENTITY_ID_RE,
    sha256Hex
  } = deps;

  // =========================================================================
  // FASE 2: ADMIN REVENDEDORES, RECARGAS MANUALES & API KEYS V2 (SHA-256)
  // =========================================================================
  app.get('/api/admin/resellers', requireAdmin, async (_req, res) => {
    try {
      const rowsRes = await database.query(`
        SELECT id, username, display_name, role, auspex_reseller_id, parent_reseller_id,
               tokens_valid_after_ms, is_active, created_at_ms, updated_at_ms
        FROM reseller_accounts
        ORDER BY created_at_ms DESC
      `);
      const resellers = rowsRes.rows || [];

      const enriched = await Promise.all(resellers.map(async (r) => {
        if (!auspexClient.isConfigured()) {
          return { ...r, auspex: null };
        }
        try {
          const aus = await auspexClient.getReseller(r.auspex_reseller_id);
          return { ...r, auspex: aus.ok ? (aus.data?.reseller || null) : null };
        } catch {
          return { ...r, auspex: null };
        }
      }));

      const pendingRes = await database.query(
        "SELECT COUNT(*) AS cnt FROM topup_requests WHERE status = 'PENDING_REVIEW'"
      );
      return res.json({
        ok: true,
        resellers: enriched,
        pending_topups_count: Number(pendingRes.rows[0]?.cnt || 0)
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_RESELLERS_LIST', err);
    }
  });

  app.post('/api/admin/resellers', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      const displayName = typeof body.display_name === 'string' && body.display_name.trim()
        ? body.display_name.trim().slice(0, 64)
        : username;
      const password = typeof body.password === 'string' ? body.password : '';
      const role = String(body.role || 'reseller').trim().toLowerCase() === 'master' ? 'master' : 'reseller';
      const parentResellerId = typeof body.parent_reseller_id === 'string' && body.parent_reseller_id.trim()
        ? body.parent_reseller_id.trim()
        : null;
      const maxActiveSeats = Math.min(5000, Math.max(1, Number(body.max_active_seats) || 50));
      const dailyTrialLimit = Math.min(500, Math.max(0, Number(body.daily_trial_limit ?? 5)));

      if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
        return res.status(400).json({ ok: false, error: 'username inválido (3-32 caracteres a-z, 0-9, ._-).' });
      }
      if (!password || password.length < 8) {
        return res.status(400).json({ ok: false, error: 'La contraseña debe tener al menos 8 caracteres.' });
      }

      const existing = await database.query('SELECT id FROM reseller_accounts WHERE LOWER(username) = LOWER(?) LIMIT 1', [username]);
      if (existing.rowCount > 0) {
        return res.status(409).json({ ok: false, error: 'El username ya está registrado.', code: 'USERNAME_TAKEN' });
      }

      if (!auspexClient.isConfigured()) {
        return res.status(503).json({ ok: false, error: 'Auspex Sync no está configurado para crear revendedores.', code: 'AUSPEX_NOT_CONFIGURED' });
      }

      const ausCreated = await auspexClient.createReseller({
        name: displayName,
        parent_reseller_id: parentResellerId,
        max_active_seats: maxActiveSeats,
        daily_trial_limit: dailyTrialLimit
      });
      if (!ausCreated.ok || !ausCreated.data?.reseller?.reseller_id) {
        return res.status(ausCreated.status || 502).json(ausCreated.data || { ok: false, error: 'Error creando revendedor en Auspex.' });
      }

      const auspexResellerId = ausCreated.data.reseller.reseller_id;
      let delegateKeyEnc = null;
      try {
        const keyRes = await auspexClient.issueResellerApiKey(auspexResellerId, {});
        if (keyRes.ok && keyRes.data?.api_key) {
          const encMaster = await getDelegateEncSecret();
          delegateKeyEnc = encryptDelegateSecret(keyRes.data.api_key, encMaster);
        }
      } catch {}

      const passwordHash = await hashAdminPassword(password);
      const now = Date.now();
      const ins = await database.query(`
        INSERT INTO reseller_accounts (
          username, display_name, password_hash, role, auspex_reseller_id,
          parent_reseller_id, auspex_delegate_key_enc, tokens_valid_after_ms,
          is_active, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)
      `, [username, displayName, passwordHash, role, auspexResellerId, parentResellerId, delegateKeyEnc, now, now]);

      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'ADMIN_RESELLER_CREATED',
        resource_id: auspexResellerId,
        summary: `Creado ${role} web "${username}" -> Auspex ${auspexResellerId}`
      });

      return res.status(201).json({
        ok: true,
        account: {
          id: ins.lastID,
          username,
          display_name: displayName,
          role,
          auspex_reseller_id: auspexResellerId,
          parent_reseller_id: parentResellerId,
          is_active: 1
        },
        auspex: ausCreated.data.reseller
      });
    } catch (err) {
      return handleAuspexError(res, 'ADMIN_RESELLER_CREATE', err);
    }
  });

  app.get('/api/admin/resellers/topup-requests', requireAdmin, async (req, res) => {
    try {
      const status = typeof req.query?.status === 'string' ? req.query.status.trim().toUpperCase() : '';
      const validStatuses = new Set(['PENDING_REVIEW', 'APPROVED', 'REJECTED']);
      if (status && !validStatuses.has(status)) {
        return res.status(400).json({ ok: false, error: 'status inválido.' });
      }
      const rows = status
        ? await database.query(`
            SELECT t.*, a.username AS account_username, a.display_name AS account_display_name
            FROM topup_requests t
            LEFT JOIN reseller_accounts a ON a.auspex_reseller_id = t.auspex_reseller_id
            WHERE t.status = ?
            ORDER BY t.created_at_ms DESC LIMIT 200
          `, [status])
        : await database.query(`
            SELECT t.*, a.username AS account_username, a.display_name AS account_display_name
            FROM topup_requests t
            LEFT JOIN reseller_accounts a ON a.auspex_reseller_id = t.auspex_reseller_id
            ORDER BY CASE WHEN t.status = 'PENDING_REVIEW' THEN 0 ELSE 1 END, t.created_at_ms DESC LIMIT 200
          `);
      return res.json({ ok: true, requests: rows.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_TOPUP_LIST', err);
    }
  });

  app.post('/api/admin/resellers/topup-requests/:requestId/approve', requireAdmin, async (req, res) => {
    try {
      const { requestId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(requestId)) {
        return res.status(400).json({ ok: false, error: 'requestId inválido.' });
      }
      const rowRes = await database.query('SELECT * FROM topup_requests WHERE request_id = ? LIMIT 1', [requestId]);
      const reqRow = rowRes.rows[0];
      if (!reqRow) {
        return res.status(404).json({ ok: false, error: 'Solicitud de recarga no encontrada.' });
      }
      if (reqRow.status !== 'PENDING_REVIEW') {
        return res.status(409).json({ ok: false, code: 'ALREADY_REVIEWED', error: `La solicitud ya está en estado ${reqRow.status}.` });
      }

      // Doble confirmación obligatoria si supera $100 USD (10,000 centavos)
      if (Number(reqRow.amount_usd_cents) > 10000 && req.body?.confirm_high_amount !== true) {
        return res.status(409).json({
          ok: false,
          code: 'HIGH_AMOUNT_CONFIRMATION_REQUIRED',
          error: `Recarga superior a $100 USD ($${(reqRow.amount_usd_cents / 100).toFixed(2)}). Requiere confirm_high_amount: true.`
        });
      }

      const actor = getAuditActor(req);
      const topupRes = await auspexClient.topupReseller(reqRow.auspex_reseller_id, {
        amount_usd_cents: reqRow.amount_usd_cents,
        amount_milles: reqRow.amount_milles,
        provider: reqRow.provider || 'MANUAL',
        external_receipt_ref: reqRow.external_receipt_ref,
        approved_by: actor,
        idempotency_key: `topup-req:${reqRow.request_id}`
      });
      if (!topupRes.ok) {
        return res.status(topupRes.status).json(topupRes.data);
      }

      const now = Date.now();
      const reviewNote = typeof req.body?.review_note === 'string' ? req.body.review_note.trim().slice(0, 250) : null;
      await database.query(`
        UPDATE topup_requests
        SET status = 'APPROVED', reviewed_by = ?, review_note = ?, auspex_topup_id = ?, reviewed_at_ms = ?
        WHERE request_id = ? AND status = 'PENDING_REVIEW'
      `, [actor, reviewNote, topupRes.data?.topup_id || null, now, reqRow.request_id]);

      auditLog.record({
        actor,
        ip: getClientIp(req),
        action: 'ADMIN_TOPUP_APPROVED',
        resource_id: reqRow.auspex_reseller_id,
        summary: `Aprobada recarga ${reqRow.request_id} ($${(reqRow.amount_usd_cents / 100).toFixed(2)} USD / ${(reqRow.amount_milles / 1000).toFixed(3)} JCr, ref=${reqRow.external_receipt_ref})`
      });
      auditLog.sendTelegramForensicAlert(
        `✅ Recarga Manual Aprobada\nRevendedor: ${reqRow.auspex_reseller_id}\nMonto: $${(reqRow.amount_usd_cents / 100).toFixed(2)} USD (${(reqRow.amount_milles / 1000).toFixed(3)} JCr)\nRef: ${reqRow.external_receipt_ref}\nPor: ${actor}`
      ).catch(() => {});

      return res.json({
        ok: true,
        request_id: reqRow.request_id,
        status: 'APPROVED',
        auspex: topupRes.data
      });
    } catch (err) {
      return handleAuspexError(res, 'ADMIN_TOPUP_APPROVE', err);
    }
  });

  app.post('/api/admin/resellers/topup-requests/:requestId/reject', requireAdmin, async (req, res) => {
    try {
      const { requestId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(requestId)) {
        return res.status(400).json({ ok: false, error: 'requestId inválido.' });
      }
      const actor = getAuditActor(req);
      const reviewNote = typeof req.body?.review_note === 'string' ? req.body.review_note.trim().slice(0, 250) : 'Comprobante rechazado por administrador.';
      const upd = await database.query(`
        UPDATE topup_requests
        SET status = 'REJECTED', reviewed_by = ?, review_note = ?, reviewed_at_ms = ?
        WHERE request_id = ? AND status = 'PENDING_REVIEW'
      `, [actor, reviewNote, Date.now(), requestId]);
      if (upd.changes !== 1) {
        return res.status(409).json({ ok: false, error: 'Solicitud no encontrada o ya revisada.' });
      }
      auditLog.record({
        actor,
        ip: getClientIp(req),
        action: 'ADMIN_TOPUP_REJECTED',
        resource_id: requestId,
        summary: `Rechazada recarga ${requestId} (${reviewNote})`
      });
      return res.json({ ok: true, request_id: requestId, status: 'REJECTED' });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_TOPUP_REJECT', err);
    }
  });

  app.get('/api/admin/resellers/:resellerId', requireAdmin, async (req, res) => {
    try {
      const { resellerId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(resellerId)) {
        return res.status(400).json({ ok: false, error: 'resellerId inválido.' });
      }
      const accRes = await database.query(
        'SELECT id, username, display_name, role, auspex_reseller_id, parent_reseller_id, is_active, created_at_ms FROM reseller_accounts WHERE auspex_reseller_id = ? LIMIT 1',
        [resellerId]
      );
      const topups = await database.query(
        'SELECT * FROM topup_requests WHERE auspex_reseller_id = ? ORDER BY created_at_ms DESC LIMIT 20',
        [resellerId]
      );
      const aus = await auspexClient.getReseller(resellerId);
      if (!aus.ok) return res.status(aus.status).json(aus.data);
      return res.json({
        ok: true,
        ...aus.data,
        account: accRes.rows[0] || null,
        topup_requests: topups.rows || []
      });
    } catch (err) {
      return handleAuspexError(res, 'ADMIN_RESELLER_DETAIL', err);
    }
  });

  app.post('/api/admin/resellers/:resellerId/toggle', requireAdmin, async (req, res) => {
    try {
      const { resellerId } = req.params;
      const rowRes = await database.query('SELECT id, is_active, username FROM reseller_accounts WHERE auspex_reseller_id = ? LIMIT 1', [resellerId]);
      const acc = rowRes.rows[0];
      if (!acc) return res.status(404).json({ ok: false, error: 'Cuenta web de revendedor no encontrada.' });
      const nextActive = Number(acc.is_active) === 1 ? 0 : 1;
      const now = Date.now() + 1;
      await database.query(
        'UPDATE reseller_accounts SET is_active = ?, tokens_valid_after_ms = ?, updated_at_ms = ? WHERE id = ?',
        [nextActive, now, now, acc.id]
      );
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: nextActive ? 'ADMIN_RESELLER_ENABLED' : 'ADMIN_RESELLER_DISABLED',
        resource_id: resellerId,
        summary: `Cuenta web ${acc.username} ${nextActive ? 'habilitada' : 'desactivada'}`
      });
      return res.json({ ok: true, auspex_reseller_id: resellerId, is_active: nextActive });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_RESELLER_TOGGLE', err);
    }
  });

  app.post('/api/admin/resellers/:resellerId/topup', requireAdmin, async (req, res) => {
    try {
      const { resellerId } = req.params;
      if (!AUSPEX_ENTITY_ID_RE.test(resellerId)) {
        return res.status(400).json({ ok: false, error: 'resellerId inválido.' });
      }
      const amountUsd = Number(req.body?.amount_usd);
      if (!Number.isFinite(amountUsd) || amountUsd < 1 || amountUsd > 10000) {
        return res.status(400).json({ ok: false, error: 'amount_usd debe estar entre 1 y 10000.' });
      }
      const amountUsdCents = Math.round(amountUsd * 100);
      const amountMilles = Math.round(amountUsd * 1000);
      if (amountUsdCents > 10000 && req.body?.confirm_high_amount !== true) {
        return res.status(409).json({
          ok: false,
          code: 'HIGH_AMOUNT_CONFIRMATION_REQUIRED',
          error: `Recarga directa > $100 USD ($${amountUsd.toFixed(2)}). Requiere confirm_high_amount: true.`
        });
      }
      const ref = typeof req.body?.external_receipt_ref === 'string' && req.body.external_receipt_ref.trim()
        ? req.body.external_receipt_ref.trim().slice(0, 128)
        : `ADM-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const actor = getAuditActor(req);
      const result = await auspexClient.topupReseller(resellerId, {
        amount_usd_cents: amountUsdCents,
        amount_milles: amountMilles,
        provider: 'MANUAL_ADMIN',
        external_receipt_ref: ref,
        approved_by: actor,
        idempotency_key: `adm-topup:${ref}`
      });
      auditLog.record({
        actor,
        ip: getClientIp(req),
        action: 'ADMIN_RESELLER_DIRECT_TOPUP',
        resource_id: resellerId,
        result: result.ok ? 'OK' : 'ERROR',
        summary: `Abono directo $${amountUsd.toFixed(2)} USD (${(amountMilles / 1000).toFixed(3)} JCr) a ${resellerId} (ref=${ref})`
      });
      return res.status(result.status).json(result.data);
    } catch (err) {
      return handleAuspexError(res, 'ADMIN_RESELLER_TOPUP', err);
    }
  });

  // Gestión de múltiples API Keys v2 (SHA-256 hashed en DB, token completo mostrado una sola vez)
  app.get('/api/admin/api-keys-v2', requireAdmin, async (_req, res) => {
    try {
      const rows = await database.query(`
        SELECT key_id, name, auspex_reseller_id, role, key_prefix, daily_limit, is_active, created_at_ms, last_used_at_ms, revoked_at_ms
        FROM reseller_api_keys_v2
        ORDER BY created_at_ms DESC
      `);
      return res.json({ ok: true, keys: rows.rows || [] });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_V2_LIST', err);
    }
  });

  app.post('/api/admin/api-keys-v2', requireAdmin, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const name = typeof body.name === 'string' && body.name.trim()
        ? body.name.trim().slice(0, 64)
        : `API Key v2 ${new Date().toISOString().slice(0, 10)}`;
      const resellerId = typeof body.auspex_reseller_id === 'string' && body.auspex_reseller_id.trim()
        ? body.auspex_reseller_id.trim()
        : null;
      if (resellerId && !AUSPEX_ENTITY_ID_RE.test(resellerId)) {
        return res.status(400).json({ ok: false, error: 'auspex_reseller_id inválido.' });
      }
      const dailyLimit = Math.min(100000, Math.max(1, Number(body.daily_limit) || 500));
      const rawToken = `joif_res2_${crypto.randomBytes(24).toString('hex')}`;
      const keyPrefix = `${rawToken.slice(0, 18)}…`;
      const keyHash = sha256Hex(rawToken);
      const keyId = `rkv2_${crypto.randomBytes(6).toString('hex')}`;
      const now = Date.now();

      await database.query(`
        INSERT INTO reseller_api_keys_v2 (
          key_id, name, auspex_reseller_id, role, key_prefix, key_hash, daily_limit, is_active, created_at_ms, last_used_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 0)
      `, [keyId, name, resellerId, resellerId ? 'reseller' : 'admin', keyPrefix, keyHash, dailyLimit, now]);

      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'API_KEY_V2_CREATED',
        resource_id: keyId,
        summary: `Generada API Key v2 "${name}" (${keyPrefix}) scope=${resellerId || 'global'}`
      });

      return res.status(201).json({
        ok: true,
        key: {
          key_id: keyId,
          name,
          auspex_reseller_id: resellerId,
          key_prefix: keyPrefix,
          daily_limit: dailyLimit,
          is_active: 1,
          created_at_ms: now
        },
        api_key: rawToken
      });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_V2_CREATE', err);
    }
  });

  app.post('/api/admin/api-keys-v2/:keyId/toggle', requireAdmin, async (req, res) => {
    try {
      const { keyId } = req.params;
      const cur = await database.query('SELECT is_active FROM reseller_api_keys_v2 WHERE key_id = ? LIMIT 1', [keyId]);
      if (cur.rowCount === 0) return res.status(404).json({ ok: false, error: 'API Key v2 no encontrada.' });
      const nextActive = Number(cur.rows[0].is_active) === 1 ? 0 : 1;
      await database.query(
        'UPDATE reseller_api_keys_v2 SET is_active = ?, revoked_at_ms = ? WHERE key_id = ?',
        [nextActive, nextActive ? null : Date.now(), keyId]
      );
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: nextActive ? 'API_KEY_V2_ENABLED' : 'API_KEY_V2_REVOKED',
        resource_id: keyId,
        summary: `API Key v2 ${keyId} ${nextActive ? 'reactivada' : 'revocada'}`
      });
      return res.json({ ok: true, key_id: keyId, is_active: nextActive });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_V2_TOGGLE', err);
    }
  });

  app.delete('/api/admin/api-keys-v2/:keyId', requireAdmin, async (req, res) => {
    try {
      const { keyId } = req.params;
      await database.query('DELETE FROM reseller_api_keys_v2 WHERE key_id = ?', [keyId]);
      auditLog.record({
        actor: getAuditActor(req),
        ip: getClientIp(req),
        action: 'API_KEY_V2_DELETED',
        resource_id: keyId,
        summary: `Eliminada API Key v2 ${keyId}`
      });
      return res.json({ ok: true });
    } catch (err) {
      return sendSafeServerError(res, 'ADMIN_API_KEYS_V2_DELETE', err);
    }
  });
}

module.exports = { mountAdminResellerRoutes };
