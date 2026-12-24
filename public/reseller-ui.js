/**
 * Portal Multi-Rol de Revendedores (JCr + Recarga Manual + API Keys v2) - Fase 2
 * - Cero dialogos nativos del navegador
 * - CSP script-src 'self' estricta + escapeHtml anti-XSS
 */
(function initResellerUI() {
  'use strict';

  const esc = (v) => (typeof window.escapeHtml === 'function' ? window.escapeHtml(v) : String(v ?? ''));
  const fmtDate = (ms) => (typeof window.formatDateShort === 'function' ? window.formatDateShort(ms) : '—');
  const toast = (msg, type = 'info') => {
    if (typeof window.showAdminToast === 'function') window.showAdminToast(msg, type);
  };
  const copySafe = (txt, msg) => {
    if (typeof window.copyToClipboardSafe === 'function') {
      window.copyToClipboardSafe(txt, msg);
      return;
    }
    const text = String(txt ?? '');
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text)
        .then(() => toast(msg || 'Copiado al portapapeles.', 'success'))
        .catch(() => toast('No se pudo copiar automáticamente.', 'warning'));
    } else {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        toast(msg || 'Copiado al portapapeles.', 'success');
      } catch {
        toast('No se pudo copiar automáticamente.', 'warning');
      }
    }
  };
  const $ = (id) => document.getElementById(id);

  const state = {
    initialized: false,
    dashboard: null,
    lastCreatedMsg: '',
    lastCreatedCode: '',
    pendingConfirm: null
  };

  function fmtJcr(milles) {
    return `${(Number(milles || 0) / 1000).toFixed(3)} JCr`;
  }

  function calcEstimatedMilles() {
    const isTrial = Boolean($('resPortalIsTrial')?.checked);
    if (isTrial) return 0;
    const days = Math.max(1, Math.floor(Number($('resPortalDays')?.value) || 30));
    const maxConn = Math.max(1, Math.floor(Number($('resPortalMaxConn')?.value) || 1));
    return Math.ceil((days / 30) * 1000) + (maxConn - 1) * 800;
  }

  function updateEstimatedCostBadge() {
    const badge = $('resellerEstimatedCostBadge');
    if (!badge) return;
    const milles = calcEstimatedMilles();
    badge.textContent = `Costo estimado: ${fmtJcr(milles)}`;
  }

  async function apiJson(url, method = 'GET', body = undefined) {
    const headers = body !== undefined ? { 'Content-Type': 'application/json' } : {};
    const res = await window.adminFetch(url, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data?.error || `Error HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // Reutiliza el modal declarativo compartido de window.UsersUI (cero dialogos nativos ni handlers duplicados)
  function openConfirmDialog({ title, subtitle = '', tone = 'amber', submitLabel = 'Confirmar', bodyHtml = '', onSubmit }) {
    if (window.UsersUI && typeof window.UsersUI.openModal === 'function') {
      window.UsersUI.openModal({ title, subtitle, tone, submitLabel, bodyHtml, onSubmit });
    }
  }

  // ========================================================
  // ADMIN: REVENDEDORES & RECARGAS MANUALES
  // ========================================================
  async function loadAdminResellers() {
    try {
      const [resData, topupsData] = await Promise.all([
        apiJson('/api/admin/resellers'),
        apiJson('/api/admin/resellers/topup-requests')
      ]);

      const tbodyRes = $('adminResellersTbody');
      const resellers = Array.isArray(resData.resellers) ? resData.resellers : [];
      if (tbodyRes) {
        tbodyRes.innerHTML = resellers.length === 0
          ? '<tr><td colspan="6" class="py-4 text-center text-slate-500">Sin cuentas de revendedor creadas.</td></tr>'
          : resellers.map((r) => `
            <tr class="hover:bg-slate-900/40">
              <td class="py-2.5 pr-3">
                <span class="font-bold text-white block font-mono">${esc(r.username)}</span>
                <span class="text-[11px] text-slate-400">${esc(r.display_name)}</span>
              </td>
              <td class="py-2.5 pr-3 font-mono uppercase text-amber-300">${esc(r.role)}</td>
              <td class="py-2.5 pr-3 font-mono text-slate-300">${esc(r.auspex_reseller_id)}</td>
              <td class="py-2.5 pr-3 font-mono font-bold text-emerald-300">${r.auspex ? esc(fmtJcr(r.auspex.balance_milles)) : '—'}</td>
              <td class="py-2.5 pr-3">
                ${Number(r.is_active) === 1
                  ? '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-bold">Activo</span>'
                  : '<span class="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[10px] font-bold">Desactivado</span>'}
              </td>
              <td class="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                <button type="button" data-admin-reseller-topup="${esc(r.auspex_reseller_id)}" data-reseller-label="${esc(r.username)}" class="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 font-bold text-[11px]">+ Recargar JCr</button>
                <button type="button" data-admin-reseller-toggle="${esc(r.auspex_reseller_id)}" class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold text-[11px]">${Number(r.is_active) === 1 ? 'Desactivar' : 'Activar'}</button>
              </td>
            </tr>
          `).join('');
      }

      const tbodyTop = $('adminTopupRequestsTbody');
      const reqs = Array.isArray(topupsData.requests) ? topupsData.requests : [];
      if (tbodyTop) {
        tbodyTop.innerHTML = reqs.length === 0
          ? '<tr><td colspan="6" class="py-4 text-center text-slate-500">No hay solicitudes de recarga manual.</td></tr>'
          : reqs.map((t) => {
            const usd = (Number(t.amount_usd_cents || 0) / 100).toFixed(2);
            const isHigh = Number(t.amount_usd_cents || 0) > 10000;
            const statusCls = t.status === 'APPROVED'
              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
              : (t.status === 'REJECTED'
                  ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                  : 'bg-amber-500/15 text-amber-300 border-amber-500/30');
            return `
              <tr class="hover:bg-slate-900/40">
                <td class="py-2.5 pr-3 font-mono">
                  <span class="block text-white font-bold">${esc(t.request_id)}</span>
                  <span class="text-[10px] text-slate-400">${esc(fmtDate(t.created_at_ms))}</span>
                </td>
                <td class="py-2.5 pr-3 font-mono text-slate-300">${esc(t.account_username || t.auspex_reseller_id)}</td>
                <td class="py-2.5 pr-3 font-mono">
                  <span class="font-bold text-white">$${esc(usd)} USD</span>
                  <span class="block text-[10px] text-amber-300">${esc(fmtJcr(t.amount_milles))}${isHigh ? ' · ⚠️ >$100' : ''}</span>
                </td>
                <td class="py-2.5 pr-3 font-mono text-slate-300">
                  <span class="block">${esc(t.provider)} · ${esc(t.external_receipt_ref)}</span>
                  ${t.note ? `<span class="text-[10px] text-slate-400">${esc(t.note)}</span>` : ''}
                </td>
                <td class="py-2.5 pr-3"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${statusCls}">${esc(t.status)}</span></td>
                <td class="py-2.5 text-right whitespace-nowrap space-x-1.5">
                  ${t.status === 'PENDING_REVIEW' ? `
                    <button type="button" data-topup-approve="${esc(t.request_id)}" data-topup-cents="${Number(t.amount_usd_cents || 0)}" data-topup-label="${esc(t.account_username || t.auspex_reseller_id)} ($${esc(usd)})" class="px-2.5 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-200 font-bold text-[11px]">Aprobar</button>
                    <button type="button" data-topup-reject="${esc(t.request_id)}" class="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-300 font-bold text-[11px]">Rechazar</button>
                  ` : `<span class="text-[10px] text-slate-500">${esc(t.reviewed_by || '—')}</span>`}
                </td>
              </tr>
            `;
          }).join('');
      }
    } catch (err) {
      toast(`Error cargando revendedores: ${err.message}`, 'error');
    }
  }

  // ========================================================
  // ADMIN: API KEYS V2 (SHA-256)
  // ========================================================
  async function loadApiKeysV2() {
    const tbody = $('apiKeysV2Tbody');
    if (!tbody) return;
    try {
      const data = await apiJson('/api/admin/api-keys-v2');
      const keys = Array.isArray(data.keys) ? data.keys : [];
      tbody.innerHTML = keys.length === 0
        ? '<tr><td colspan="5" class="py-4 text-center text-slate-500">No hay API Keys v2 generadas todavía.</td></tr>'
        : keys.map((k) => `
          <tr class="hover:bg-slate-900/40">
            <td class="py-2 pr-3 font-semibold text-white">${esc(k.name)}</td>
            <td class="py-2 pr-3 font-mono text-cyan-300">${esc(k.key_prefix)}</td>
            <td class="py-2 pr-3 font-mono text-slate-300">${esc(k.auspex_reseller_id || 'global')}</td>
            <td class="py-2 pr-3">
              ${Number(k.is_active) === 1
                ? '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-bold">Activa</span>'
                : '<span class="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[10px] font-bold">Revocada</span>'}
            </td>
            <td class="py-2 text-right space-x-1.5">
              <button type="button" data-keyv2-toggle="${esc(k.key_id)}" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-[11px] font-bold">${Number(k.is_active) === 1 ? 'Revocar' : 'Reactivar'}</button>
              <button type="button" data-keyv2-delete="${esc(k.key_id)}" class="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-300 text-[11px] font-bold">Eliminar</button>
            </td>
          </tr>
        `).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="py-4 text-center text-rose-400">${esc(err.message)}</td></tr>`;
    }
  }

  // ========================================================
  // RESELLER / MASTER SCOPED PORTAL
  // ========================================================
  async function loadResellerPortal() {
    try {
      const data = await apiJson('/api/reseller/dashboard');
      state.dashboard = data;
      const r = data.reseller || {};
      const role = window.currentAuthSession?.role || 'reseller';

      if ($('resellerPortalBalance')) $('resellerPortalBalance').textContent = fmtJcr(r.balance_milles);
      if ($('resellerPortalTier')) $('resellerPortalTier').textContent = `Nivel: ${r.plan_code || r.tier_code || r.tier_level || 'BASE'} · Reseller ID: ${r.reseller_id || '—'}`;
      if ($('resellerPortalSeats')) $('resellerPortalSeats').textContent = `${Number(data.active_seats_count || 0)} / ${Number(r.max_active_seats || 50)}`;

      const tl = data.traffic_light || {};
      const tlEl = $('resellerPortalTrafficLight');
      if (tlEl) {
        const lvl = tl.level || 'GREEN';
        tlEl.textContent = `${lvl} (${tl.vip_sellable_slots_available ?? '—'} disp.)`;
        tlEl.className = lvl === 'RED'
          ? 'mt-1 text-2xl font-extrabold text-rose-400 font-mono'
          : (lvl === 'YELLOW' ? 'mt-1 text-2xl font-extrabold text-amber-300 font-mono' : 'mt-1 text-2xl font-extrabold text-emerald-300 font-mono');
      }

      const chytapayTxt = $('resellerChytapayStatusText');
      const chytapayBtn = $('btnResellerChytapayOrder');
      if (chytapayTxt && chytapayBtn) {
        if (data.chytapay_enabled) {
          chytapayTxt.textContent = 'ChytaPay habilitado ($1 USD = 1.000 JCr). El saldo se acredita tras webhook PAID.';
          chytapayBtn.disabled = false;
        } else {
          chytapayTxt.textContent = 'Checkout ChytaPay desactivado hasta configurar el secreto en Portainer.';
          chytapayBtn.disabled = true;
        }
      }

      $('resellerMasterCard')?.classList.toggle('hidden', role !== 'master');

      const tbody = $('resellerPortalUsersTbody');
      const users = Array.isArray(data.users) ? data.users : [];
      const now = Date.now();
      if (tbody) {
        tbody.innerHTML = users.length === 0
          ? '<tr><td colspan="5" class="py-4 text-center text-slate-500">Aún no has creado cuentas bajo tu revendedor.</td></tr>'
          : users.map((u) => {
            const isPending = u.status === 'PENDING_ACTIVATION';
            const canRefund = isPending && Number(u.created_at || 0) > 0 && (now - Number(u.created_at) <= 86400000);
            return `
              <tr class="hover:bg-slate-900/40">
                <td class="py-2.5 pr-3 font-mono">
                  <span class="font-bold text-white block">${esc(u.username || u.user_id)}</span>
                  <span class="text-[10px] text-slate-400">${esc(u.alias || u.seat_id || '')}</span>
                </td>
                <td class="py-2.5 pr-3 font-mono text-cyan-300">${esc(u.status)}</td>
                <td class="py-2.5 pr-3 font-mono text-slate-300">${Number(u.max_connections || 1)}</td>
                <td class="py-2.5 pr-3 font-mono text-slate-300">${esc(fmtDate(u.expires_at))}</td>
                <td class="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                  <button type="button" data-reseller-renew="${esc(u.user_id)}" class="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 font-bold text-[11px]">+30d</button>
                  ${isPending ? `<button type="button" data-reseller-reissue="${esc(u.user_id)}" class="px-2.5 py-1 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-300 font-bold text-[11px]">Reemitir código</button>` : ''}
                  ${canRefund ? `<button type="button" data-reseller-refund="${esc(u.user_id)}" class="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-300 font-bold text-[11px]">Reembolso &lt;24h</button>` : ''}
                </td>
              </tr>
            `;
          }).join('');
      }

      const histBox = $('resellerTopupHistory');
      const topups = Array.isArray(data.topup_requests) ? data.topup_requests : [];
      if (histBox) {
        histBox.innerHTML = topups.slice(0, 5).map((t) => `
          <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between gap-2 font-mono">
            <span>$${(Number(t.amount_usd_cents || 0) / 100).toFixed(2)} · ${esc(t.external_receipt_ref)}</span>
            <span class="${t.status === 'APPROVED' ? 'text-emerald-300' : (t.status === 'REJECTED' ? 'text-rose-300' : 'text-amber-300')}">${esc(t.status)}</span>
          </div>
        `).join('');
      }
      updateEstimatedCostBadge();
    } catch (err) {
      toast(`Error cargando portal revendedor: ${err.message}`, 'error');
    }
  }

  function bindEvents() {
    if (state.initialized) return;
    state.initialized = true;

    ['resPortalDays', 'resPortalMaxConn', 'resPortalIsTrial'].forEach((id) => {
      $(id)?.addEventListener('change', updateEstimatedCostBadge);
      $(id)?.addEventListener('input', updateEstimatedCostBadge);
    });

    $('resPortalAuthMode')?.addEventListener('change', (e) => {
      $('resPortalUserpassInputs')?.classList.toggle('hidden', e.target.value !== 'USERPASS');
    });

    $('btnAdminRefreshResellers')?.addEventListener('click', loadAdminResellers);
    $('btnRefreshResellerPortal')?.addEventListener('click', loadResellerPortal);

    $('btnCopyApiKeyV2Once')?.addEventListener('click', () => {
      const tok = $('apiKeyV2OnceToken')?.textContent || '';
      if (tok) copySafe(tok, 'API Key v2 copiada al portapapeles.');
    });

    function ensureCopyOnlyCodeBtn() {
      let btn = $('btnCopyResellerCodeOnly');
      if (!btn) {
        const waBtn = $('btnCopyResellerWhatsappTpl');
        if (!waBtn || !waBtn.parentElement) return null;
        btn = document.createElement('button');
        btn.type = 'button';
        btn.id = 'btnCopyResellerCodeOnly';
        btn.className = 'hidden px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 font-bold text-xs transition';
        btn.textContent = 'Copiar solo código';
        btn.addEventListener('click', () => {
          if (state.lastCreatedCode) copySafe(state.lastCreatedCode, 'Código único copiado.');
        });
        waBtn.insertAdjacentElement('afterend', btn);
      }
      return btn;
    }

    function showResellerCreatedTemplate(tpl, code = '') {
      state.lastCreatedMsg = tpl;
      state.lastCreatedCode = code || '';
      if ($('resellerPortalCreatedPre')) $('resellerPortalCreatedPre').textContent = tpl;
      const copyCodeBtn = ensureCopyOnlyCodeBtn();
      if (copyCodeBtn) copyCodeBtn.classList.toggle('hidden', !state.lastCreatedCode);
      $('resellerPortalCreatedOnceBox')?.classList.remove('hidden');
    }

    $('btnCopyResellerWhatsappTpl')?.addEventListener('click', () => {
      if (state.lastCreatedMsg) copySafe(state.lastCreatedMsg, 'Plantilla WhatsApp copiada.');
    });
    ensureCopyOnlyCodeBtn();

    $('adminCreateResellerForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiJson('/api/admin/resellers', 'POST', {
          username: ($('newResellerUsername')?.value || '').trim(),
          display_name: ($('newResellerDisplayName')?.value || '').trim(),
          password: $('newResellerPassword')?.value || '',
          role: $('newResellerRole')?.value || 'reseller',
          max_active_seats: Number($('newResellerMaxSeats')?.value) || 50
        });
        e.target.reset();
        toast('Cuenta de revendedor creada y sincronizada con Auspex.', 'success');
        await loadAdminResellers();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('apiKeyV2CreateForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const data = await apiJson('/api/admin/api-keys-v2', 'POST', {
          name: ($('apiKeyV2NameInput')?.value || '').trim(),
          auspex_reseller_id: ($('apiKeyV2ResellerIdInput')?.value || '').trim() || undefined,
          daily_limit: Number($('apiKeyV2DailyLimitInput')?.value) || 500
        });
        if ($('apiKeyV2OnceToken')) $('apiKeyV2OnceToken').textContent = data.api_key || '';
        $('apiKeyV2OnceBox')?.classList.remove('hidden');
        e.target.reset();
        toast('API Key v2 generada (hash SHA-256 almacenado).', 'success');
        await loadApiKeysV2();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('resellerPortalCreateForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const authMode = $('resPortalAuthMode')?.value || 'VIP_SEAT';
        const payload = {
          auth_mode: authMode,
          days: Number($('resPortalDays')?.value) || 30,
          max_connections: Number($('resPortalMaxConn')?.value) || 1,
          is_trial: Boolean($('resPortalIsTrial')?.checked),
          alias: ($('resPortalAlias')?.value || '').trim() || undefined,
          ...(authMode === 'USERPASS' ? {
            username: ($('resPortalUsername')?.value || '').trim(),
            password: $('resPortalPassword')?.value || ''
          } : {})
        };
        const data = await apiJson('/api/reseller/users', 'POST', payload);
        const code = data?.activation_code || '';
        const uname = data?.username || data?.user?.username || payload.username || '';
        const tpl = code
          ? `✅ *Acceso VIP JOIF Activado*\n🔑 Código único:\n${code}\n⏳ Vigencia: ${payload.is_trial ? '24h Trial' : `${payload.days} días`} (empieza al activar) · ${payload.max_connections} disp.`
          : `✅ *Acceso VIP JOIF*\n👤 Usuario: ${uname}\n🔒 Password: ${payload.password}\n⏳ Vigencia: ${payload.days} días`;
        showResellerCreatedTemplate(tpl, code);
        toast('Cuenta aprovisionada correctamente.', 'success');
        await loadResellerPortal();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('resellerTopupRequestForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiJson('/api/reseller/topup-requests', 'POST', {
          amount_usd: Number($('resTopupAmountUsd')?.value),
          provider: ($('resTopupProvider')?.value || 'MANUAL').trim(),
          external_receipt_ref: ($('resTopupReceiptRef')?.value || '').trim(),
          note: ($('resTopupNote')?.value || '').trim()
        });
        $('resTopupReceiptRef').value = '';
        if ($('resTopupNote')) $('resTopupNote').value = '';
        toast('Solicitud enviada en estado PENDING_REVIEW.', 'success');
        await loadResellerPortal();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('resellerChytapayForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const data = await apiJson('/api/reseller/topup-chytapay', 'POST', {
          amount_usd: Number($('resChytapayUsd')?.value)
        });
        toast(`Orden ChytaPay creada: ${data.order_id} ($${data.amount_usd} USD).`, 'success');
      } catch (err) {
        toast(err.message, 'warning');
      }
    });

    $('resellerCreateSubForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const data = await apiJson('/api/reseller/sub-resellers', 'POST', {
          name: ($('subResellerName')?.value || '').trim()
        });
        $('subResellerName').value = '';
        toast(`Sub-revendedor creado: ${data.reseller?.reseller_id || 'OK'}.`, 'success');
        await loadResellerPortal();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    document.addEventListener('click', async (e) => {
      const approveBtn = e.target.closest('[data-topup-approve]');
      if (approveBtn) {
        const reqId = approveBtn.getAttribute('data-topup-approve');
        const cents = Number(approveBtn.getAttribute('data-topup-cents') || 0);
        const label = approveBtn.getAttribute('data-topup-label') || reqId;
        const isHigh = cents > 10000;
        openConfirmDialog({
          title: isHigh ? `Doble Confirmación > $100 USD` : `Aprobar Recarga Manual`,
          subtitle: `${label} · Solicitud ${reqId}`,
          tone: isHigh ? 'rose' : 'amber',
          submitLabel: 'Aprobar y Acreditar JCr',
          bodyHtml: isHigh
            ? `<label class="flex items-start gap-2 p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200 cursor-pointer">
                 <input type="checkbox" id="modalConfirmHighTopup" class="mt-0.5 accent-rose-500">
                 <span>Confirmo que verifiqué el comprobante por monto elevado superior a <strong>$100 USD</strong>.</span>
               </label>`
            : '<p class="text-slate-300">Se acreditarán los JCr inmediatamente en el ledger de Auspex Sync.</p>',
          onSubmit: async () => {
            if (isHigh && !$('modalConfirmHighTopup')?.checked) {
              throw new Error('Debes marcar la confirmación obligatoria para recargas > $100 USD.');
            }
            await apiJson(`/api/admin/resellers/topup-requests/${encodeURIComponent(reqId)}/approve`, 'POST', {
              ...(isHigh ? { confirm_high_amount: true } : {})
            });
            toast('Recarga aprobada y acreditada.', 'success');
            await loadAdminResellers();
          }
        });
        return;
      }

      const rejectBtn = e.target.closest('[data-topup-reject]');
      if (rejectBtn) {
        const reqId = rejectBtn.getAttribute('data-topup-reject');
        openConfirmDialog({
          title: 'Rechazar Solicitud de Recarga',
          subtitle: `Solicitud ${reqId}`,
          tone: 'rose',
          submitLabel: 'Rechazar',
          bodyHtml: '<input type="text" id="modalRejectNote" value="Comprobante no válido" maxlength="250" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">',
          onSubmit: async () => {
            await apiJson(`/api/admin/resellers/topup-requests/${encodeURIComponent(reqId)}/reject`, 'POST', {
              review_note: ($('modalRejectNote')?.value || '').trim()
            });
            toast('Solicitud rechazada.', 'info');
            await loadAdminResellers();
          }
        });
        return;
      }

      const directTopupBtn = e.target.closest('[data-admin-reseller-topup]');
      if (directTopupBtn) {
        const rid = directTopupBtn.getAttribute('data-admin-reseller-topup');
        const label = directTopupBtn.getAttribute('data-reseller-label') || rid;
        openConfirmDialog({
          title: `Recargar Saldo JCr: ${label}`,
          subtitle: `Auspex ID: ${rid} ($1 USD = 1.000 JCr)`,
          tone: 'amber',
          submitLabel: 'Acreditar JCr',
          bodyHtml: `
            <input type="number" id="modalDirectTopupUsd" min="1" max="10000" value="10" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            <label class="flex items-start gap-2 text-slate-300 cursor-pointer">
              <input type="checkbox" id="modalDirectTopupConfirmHigh" class="mt-0.5 accent-amber-500">
              <span>Confirmar monto elevado si supera $100 USD</span>
            </label>
          `,
          onSubmit: async () => {
            const usd = Number($('modalDirectTopupUsd')?.value);
            await apiJson(`/api/admin/resellers/${encodeURIComponent(rid)}/topup`, 'POST', {
              amount_usd: usd,
              confirm_high_amount: Boolean($('modalDirectTopupConfirmHigh')?.checked)
            });
            toast(`Acreditados $${usd} USD (${usd}.000 JCr).`, 'success');
            await loadAdminResellers();
          }
        });
        return;
      }

      const toggleResBtn = e.target.closest('[data-admin-reseller-toggle]');
      if (toggleResBtn) {
        const rid = toggleResBtn.getAttribute('data-admin-reseller-toggle');
        try {
          await apiJson(`/api/admin/resellers/${encodeURIComponent(rid)}/toggle`, 'POST', {});
          toast('Estado de cuenta actualizado.', 'success');
          await loadAdminResellers();
        } catch (err) {
          toast(err.message, 'error');
        }
        return;
      }

      const toggleKeyBtn = e.target.closest('[data-keyv2-toggle]');
      if (toggleKeyBtn) {
        const kid = toggleKeyBtn.getAttribute('data-keyv2-toggle');
        try {
          await apiJson(`/api/admin/api-keys-v2/${encodeURIComponent(kid)}/toggle`, 'POST', {});
          await loadApiKeysV2();
        } catch (err) { toast(err.message, 'error'); }
        return;
      }

      const delKeyBtn = e.target.closest('[data-keyv2-delete]');
      if (delKeyBtn) {
        const kid = delKeyBtn.getAttribute('data-keyv2-delete');
        openConfirmDialog({
          title: 'Eliminar API Key v2',
          subtitle: kid,
          tone: 'rose',
          submitLabel: 'Eliminar',
          bodyHtml: '<p class="text-slate-300">Las integraciones que usen esta clave dejarán de funcionar inmediatamente.</p>',
          onSubmit: async () => {
            await apiJson(`/api/admin/api-keys-v2/${encodeURIComponent(kid)}`, 'DELETE');
            toast('API Key v2 eliminada.', 'success');
            await loadApiKeysV2();
          }
        });
        return;
      }

      const renewResBtn = e.target.closest('[data-reseller-renew]');
      if (renewResBtn) {
        const uid = renewResBtn.getAttribute('data-reseller-renew');
        openConfirmDialog({
          title: 'Renovar Asiento VIP (+30d)',
          subtitle: uid,
          tone: 'amber',
          submitLabel: 'Renovar y Descontar JCr',
          bodyHtml: '<input type="number" id="modalResellerRenewDays" min="1" max="365" value="30" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">',
          onSubmit: async () => {
            const days = Number($('modalResellerRenewDays')?.value) || 30;
            await apiJson(`/api/reseller/users/${encodeURIComponent(uid)}/renew`, 'POST', { days });
            toast(`Asiento renovado +${days} días.`, 'success');
            await loadResellerPortal();
          }
        });
        return;
      }

      const reissueBtn = e.target.closest('[data-reseller-reissue]');
      if (reissueBtn) {
        const uid = reissueBtn.getAttribute('data-reseller-reissue');
        openConfirmDialog({
          title: 'Reemitir Código Único',
          subtitle: uid,
          tone: 'cyan',
          submitLabel: 'Generar nuevo código',
          bodyHtml: '<p class="text-slate-300">Se invalidará el código anterior y se generará un nuevo código de activación único para este asiento en <strong>PENDING_ACTIVATION</strong>.</p>',
          onSubmit: async () => {
            const data = await apiJson(`/api/reseller/users/${encodeURIComponent(uid)}/reissue-code`, 'POST', {});
            const newCode = data?.activation_code || '';
            const tpl = newCode
              ? `✅ *Acceso VIP JOIF Activado*\n🔑 Código único:\n${newCode}\n⏳ Vigencia: empieza al activar`
              : `Código reemitido para ${uid}`;
            showResellerCreatedTemplate(tpl, newCode);
            if (newCode) {
              toast('Nuevo código único generado.', 'success');
            } else {
              toast('Reemisión completada.', 'info');
            }
            await loadResellerPortal();
          }
        });
        return;
      }

      const refundBtn = e.target.closest('[data-reseller-refund]');
      if (refundBtn) {
        const uid = refundBtn.getAttribute('data-reseller-refund');
        openConfirmDialog({
          title: 'Solicitar Reembolso (<24h)',
          subtitle: uid,
          tone: 'amber',
          submitLabel: 'Revocar y Reembolsar JCr',
          bodyHtml: '<p class="text-slate-300">Solo aplica para asientos en estado <strong>PENDING_ACTIVATION</strong> creados hace menos de 24 horas (máx. 5/día).</p>',
          onSubmit: async () => {
            await apiJson(`/api/reseller/users/${encodeURIComponent(uid)}/refund`, 'POST', {});
            toast('Reembolso acreditado a tu saldo JCr.', 'success');
            await loadResellerPortal();
          }
        });
      }
    });
  }

  bindEvents();

  window.ResellerUI = {
    onTabActivated: (tab) => {
      if (tab === 'resellerAdmin') loadAdminResellers();
      else if (tab === 'resellerPortal') loadResellerPortal();
      else if (tab === 'api') loadApiKeysV2();
    },
    loadAdminResellers,
    loadResellerPortal,
    loadApiKeysV2
  };
})();
