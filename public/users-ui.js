/**
 * Modulo Avanzado de Gestion de Usuarios Auspex Sync (Fase 1)
 * - Cero dialogos nativos bloqueantes del navegador
 * - CSP script-src 'self' estricta (delegacion de eventos, cero inline handlers)
 * - Anti-XSS (escapeHtml / textContent en todos los campos de usuario)
 */
(function initUsersUI() {
  'use strict';

  const esc = (v) => (typeof window.escapeHtml === 'function' ? window.escapeHtml(v) : String(v ?? ''));
  const fmtGb = (b) => (typeof window.formatBytesToGB === 'function' ? window.formatBytesToGB(b) : `${(Number(b || 0) / 1073741824).toFixed(2)} GB`);
  const fmtDate = (ms) => (typeof window.formatDateShort === 'function' ? window.formatDateShort(ms) : '—');
  const toast = (msg, type = 'info') => {
    if (typeof window.showAdminToast === 'function') window.showAdminToast(msg, type);
  };
  const copyTextSafe = (txt, msg) => {
    if (typeof window.copyToClipboardSafe === 'function') window.copyToClipboardSafe(txt, msg);
  };

  const STATUS_META = {
    ACTIVE: { label: 'ACTIVE', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
    PENDING_ACTIVATION: { label: 'SIN ACTIVAR', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/30' },
    EXPIRED: { label: 'VENCIDO', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' },
    SUSPENDED: { label: 'SUSPENDIDO', cls: 'bg-orange-500/15 text-orange-300 border-orange-500/30' },
    BANNED: { label: 'BANEADO', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30' },
    DELETED_SOFT: { label: 'PAPELERA', cls: 'bg-slate-700/60 text-slate-300 border-slate-600' }
  };

  const BATCH_ACTION_LABELS = {
    suspend: { title: 'Suspender seleccionados', desc: 'Congelará sus días restantes (freeze_expiration: true) y aplicará KICK_USER.', danger: false, hasFreeze: true },
    unsuspend: { title: 'Reactivar suspendidos', desc: 'Restaurará el tiempo congelado y volverá a propagar el acceso a los nodos.', danger: false },
    reset_usage: { title: 'Resetear consumo GB', desc: 'Reinicia el contador de tráfico consumido en todos los nodos sincronizados.', danger: false },
    kick: { title: 'Desconectar en vivo (Kick)', desc: 'Cierra inmediatamente las sesiones SSH/VPN activas de los usuarios seleccionados.', danger: false },
    ban: { title: 'Banear seleccionados', desc: 'Revoca sesiones, tokens e impide reconexión en <15s.', danger: true, hasReason: true },
    unban: { title: 'Desbanear seleccionados', desc: 'Rota credenciales y devuelve el acceso (omite ABUSE_SECURITY salvo confirmación explícita).', danger: false, hasReason: true },
    soft_delete: { title: 'Mover a Papelera (30d)', desc: 'Cierra sesiones y oculta las cuentas durante 30 días antes del purgado automático.', danger: true },
    restore: { title: 'Restaurar desde Papelera', desc: 'Recupera las cuentas eliminadas si su username sigue disponible.', danger: false }
  };

  const state = {
    initialized: false,
    users: [],
    usersById: new Map(),
    facets: null,
    page: 1,
    limit: 25,
    total: 0,
    totalPages: 1,
    activeKpi: 'all',
    selectedIds: new Set(),
    searchTimer: null,
    menuUserId: null,
    drawer: {
      open: false,
      userId: null,
      tab: 'summary',
      user: null,
      live: null,
      timeline: null,
      loading: false
    },
    modalSubmitHandler: null
  };

  const $ = (id) => document.getElementById(id);

  function toIsoLocalInput(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return '';
    return new Date(n).toISOString().slice(0, 16);
  }

  function formatCountdown(user) {
    const status = String(user?.status || '').toUpperCase();
    if (status === 'SUSPENDED') {
      const days = Math.ceil((Number(user.frozen_remaining_ms) || 0) / 86400000);
      return days > 0 ? `⏸ ${days}d cong.` : '⏸ Congelado';
    }
    if (status === 'DELETED_SOFT') {
      const rem = Math.max(0, Math.ceil(((Number(user.trash_expires_at) || 0) - Date.now()) / 86400000));
      return `🗑 ${rem}d rest.`;
    }
    const exp = Number(user?.expires_at || 0);
    if (!exp) return 'Sin fecha';
    const diff = exp - Date.now();
    if (diff <= 0) return 'Vencido';
    const days = Math.floor(diff / 86400000);
    if (days >= 1) return `⏳ ${days}d`;
    const hrs = Math.max(1, Math.floor(diff / 3600000));
    return `⏳ ${hrs}h`;
  }

  function buildFilterParams(includePagination = true) {
    const params = new URLSearchParams();
    const q = ($('auspexUserSearchInput')?.value || '').trim();
    const tier = ($('auspexUserTierFilter')?.value || '').trim();
    const status = ($('auspexUserStatusFilter')?.value || '').trim();
    const authMode = ($('auspexUserAuthModeFilter')?.value || '').trim();
    const resellerId = ($('auspexUserResellerFilter')?.value || '').trim();
    const tag = ($('auspexUserTagFilter')?.value || '').trim();
    const onlineOnly = Boolean($('auspexUserOnlineOnlyFilter')?.checked);

    if (q) params.set('q', q);
    if (tier) params.set('tier', tier);
    if (status) params.set('status', status);
    if (authMode) params.set('auth_mode', authMode);
    if (resellerId) params.set('reseller_id', resellerId);
    if (tag) params.set('tag', tag);
    if (onlineOnly || state.activeKpi === 'online') params.set('online_only', '1');
    if (state.activeKpi === 'expiring') params.set('expiring_in_days', '3');
    if (state.activeKpi === 'trash' || status === 'DELETED_SOFT') params.set('view', 'trash');
    else params.set('view', 'active');

    if (includePagination) {
      params.set('page', String(state.page));
      params.set('limit', String(state.limit));
    }
    return params;
  }

  function applyKpi(kpiKey) {
    state.activeKpi = kpiKey || 'all';
    state.page = 1;

    const statusSel = $('auspexUserStatusFilter');
    const onlineCb = $('auspexUserOnlineOnlyFilter');
    if (onlineCb) onlineCb.checked = state.activeKpi === 'online';

    if (statusSel) {
      if (state.activeKpi === 'pending') statusSel.value = 'PENDING_ACTIVATION';
      else if (state.activeKpi === 'suspended') statusSel.value = 'SUSPENDED';
      else if (state.activeKpi === 'banned') statusSel.value = 'BANNED';
      else if (state.activeKpi === 'trash') statusSel.value = 'DELETED_SOFT';
      else if (['all', 'online', 'expiring'].includes(state.activeKpi)) statusSel.value = '';
    }

    updateKpiActiveStyles();
    loadUsers();
  }

  function updateKpiActiveStyles() {
    document.querySelectorAll('[data-users-kpi]').forEach((btn) => {
      const key = btn.getAttribute('data-users-kpi');
      const active = key === state.activeKpi;
      btn.classList.toggle('border-cyan-500/40', active);
      btn.classList.toggle('bg-cyan-500/10', active);
      btn.classList.toggle('border-slate-800', !active);
    });
  }

  function resetFilters() {
    if ($('auspexUserSearchInput')) $('auspexUserSearchInput').value = '';
    if ($('auspexUserTierFilter')) $('auspexUserTierFilter').value = '';
    if ($('auspexUserStatusFilter')) $('auspexUserStatusFilter').value = '';
    if ($('auspexUserAuthModeFilter')) $('auspexUserAuthModeFilter').value = '';
    if ($('auspexUserResellerFilter')) $('auspexUserResellerFilter').value = '';
    if ($('auspexUserTagFilter')) $('auspexUserTagFilter').value = '';
    if ($('auspexUserOnlineOnlyFilter')) $('auspexUserOnlineOnlyFilter').checked = false;
    state.activeKpi = 'all';
    state.page = 1;
    updateKpiActiveStyles();
    loadUsers();
  }

  function updateKpiCounters(facets, total) {
    const byStatus = facets?.by_status || {};
    const activeTotal = (byStatus.ACTIVE || 0) + (byStatus.PENDING_ACTIVATION || 0) + (byStatus.EXPIRED || 0) + (byStatus.SUSPENDED || 0) + (byStatus.BANNED || 0);
    if ($('kpiUsersAll')) $('kpiUsersAll').textContent = String(activeTotal || total || 0);
    if ($('kpiUsersOnline')) $('kpiUsersOnline').textContent = String(facets?.online_count ?? 0);
    if ($('kpiUsersExpiring')) {
      $('kpiUsersExpiring').textContent = state.activeKpi === 'expiring' ? String(total) : '≤3d';
    }
    if ($('kpiUsersPending')) $('kpiUsersPending').textContent = String(byStatus.PENDING_ACTIVATION ?? 0);
    if ($('kpiUsersSuspended')) $('kpiUsersSuspended').textContent = String(byStatus.SUSPENDED ?? 0);
    if ($('kpiUsersBanned')) $('kpiUsersBanned').textContent = String(byStatus.BANNED ?? 0);
    if ($('kpiUsersTrash')) $('kpiUsersTrash').textContent = String(byStatus.DELETED_SOFT ?? 0);
  }

  function updateBatchBar() {
    const bar = $('auspexBatchBar');
    const lbl = $('auspexBatchCountLabel');
    const selectAll = $('auspexUsersSelectAll');
    const count = state.selectedIds.size;
    if (bar) bar.classList.toggle('hidden', count === 0);
    if (lbl) lbl.textContent = `${count} usuario${count === 1 ? '' : 's'} seleccionado${count === 1 ? '' : 's'}${count > 100 ? ' (máx 100)' : ''}`;
    if (selectAll) {
      const visibleIds = state.users.map((u) => String(u.user_id || '')).filter(Boolean);
      const allChecked = visibleIds.length > 0 && visibleIds.every((id) => state.selectedIds.has(id));
      selectAll.checked = allChecked;
    }
  }

  function renderPagination() {
    const summary = $('auspexUsersPageSummary');
    const indicator = $('auspexUsersPageIndicator');
    const prevBtn = $('btnUsersPrevPage');
    const nextBtn = $('btnUsersNextPage');
    if (summary) summary.textContent = `Mostrando ${state.users.length} de ${state.total} registros`;
    if (indicator) indicator.textContent = `Página ${state.page} / ${state.totalPages}`;
    if (prevBtn) prevBtn.disabled = state.page <= 1;
    if (nextBtn) nextBtn.disabled = state.page >= state.totalPages;
  }

  function renderTable() {
    const tbody = $('auspexUsersTbody');
    if (!tbody) return;
    if (!Array.isArray(state.users) || state.users.length === 0) {
      tbody.innerHTML = '<tr><td colspan="9" class="p-8 text-center text-slate-500">No se encontraron usuarios con esos filtros.</td></tr>';
      updateBatchBar();
      renderPagination();
      return;
    }

    tbody.innerHTML = state.users.map((u) => {
      const userId = String(u.user_id || u.id || u.username || u.hwid || '');
      const userIdEsc = esc(userId);
      const identity = esc(u.username || u.hwid || '—');
      const checked = state.selectedIds.has(userId) ? 'checked' : '';

      const seatLine = u.seat_id
        ? `<span class="block text-[10px] text-amber-300/90 font-mono truncate max-w-[180px]" title="${esc(u.seat_id)}">seat: ${esc(u.seat_id)}</span>`
        : '';
      const boundHwid = u.hwid
        ? `HWID: ${esc(u.hwid)}`
        : (String(u.auth_mode || '').toUpperCase() === 'VIP_SEAT' ? 'HWID: Sin vincular' : '');
      const secondaryId = boundHwid
        ? `<span class="block text-[10px] text-slate-400 font-mono truncate max-w-[185px]" title="${esc(u.hwid || '')}">${boundHwid}</span>`
        : '';

      const alias = esc(u.alias || '—');
      const resellerBadge = u.reseller_id
        ? `<span class="inline-block text-[10px] text-slate-400 font-mono bg-slate-900 border border-slate-700 px-1.5 py-0.5 rounded mt-0.5">${esc(u.reseller_id)}</span>`
        : '';
      const tags = Array.isArray(u.tags) ? u.tags : [];
      const tagsHtml = tags.slice(0, 2).map((t) => `<span class="px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 text-[10px]">#${esc(t)}</span>`).join('')
        + (tags.length > 2 ? `<span class="text-[10px] text-slate-400">+${tags.length - 2}</span>` : '');
      const waDigits = typeof u.whatsapp === 'string' ? u.whatsapp.replace(/[^\d]/g, '') : '';
      const waBtn = waDigits
        ? `<a href="https://wa.me/${esc(waDigits)}" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 text-[10px] text-emerald-300 hover:underline mt-0.5"><i class="fa-brands fa-whatsapp"></i> ${esc(u.whatsapp)}</a>`
        : '';

      const tier = String(u.tier || 'FREE').toUpperCase();
      const tierCls = tier === 'VIP' ? 'bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-slate-800 text-slate-300 border-slate-700';
      const authMode = String(u.auth_mode || (u.hwid && !u.username ? 'HWID' : 'USERPASS')).toUpperCase();
      const bindingVer = Number(u.binding_version || 1);
      const boundBadge = authMode === 'VIP_SEAT'
        ? (u.device_bound
            ? '<span class="inline-block mt-1 px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-bold">Vinculado</span>'
            : '<span class="inline-block mt-1 px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 text-[10px]">Pendiente</span>')
        : '';

      const status = String(u.status || 'ACTIVE').toUpperCase();
      const sMeta = STATUS_META[status] || { label: status, cls: 'bg-slate-800 text-slate-300 border-slate-700' };
      const liveSess = Number(u.online_sessions_count || 0);
      const maxConn = Number(u.max_connections ?? 1);
      const presenceHtml = liveSess > 0
        ? `<span class="inline-flex items-center gap-1 text-[10px] font-bold text-emerald-300 mt-1"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400 pulse-dot"></span>Online ${liveSess}/${maxConn} conn</span>`
        : `<span class="block text-[10px] text-slate-500 font-mono mt-1">0/${maxConn} conn · Trf ${Number(u.transfer_count || 0)}/${Number(u.max_transfers_per_cycle ?? 2)}</span>`;

      const usedBytes = Number(u.total_bytes_used || 0);
      const quotaBytes = Number(u.quota_bytes || 0);
      const pct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;
      const barColor = pct >= 90 ? 'bg-rose-500' : (pct >= 70 ? 'bg-amber-400' : 'bg-sky-400');
      const quotaBlock = quotaBytes > 0
        ? `<div class="w-28 space-y-1">
             <div class="text-[11px] font-mono text-sky-300">${esc(fmtGb(usedBytes))} <span class="text-slate-500">/ ${esc(fmtGb(quotaBytes))}</span></div>
             <div class="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden"><div class="h-full ${barColor}" style="width:${pct}%"></div></div>
           </div>`
        : `<span class="text-[11px] font-mono text-sky-300">${esc(fmtGb(usedBytes))} <span class="text-slate-500">/ ∞</span></span>`;

      return `
        <tr class="hover:bg-slate-900/50 transition">
          <td class="p-3 text-center">
            <input type="checkbox" data-user-select="${userIdEsc}" ${checked} aria-label="Seleccionar ${identity}" class="w-4 h-4 accent-cyan-500 cursor-pointer">
          </td>
          <td class="p-3 font-mono">
            <button type="button" data-users-open="${userIdEsc}" class="font-bold text-white hover:text-cyan-300 text-left block transition">${identity}</button>
            ${seatLine}
            ${secondaryId}
          </td>
          <td class="p-3 text-slate-300 space-y-0.5">
            <span class="block font-semibold text-slate-200">${alias}</span>
            <div class="flex flex-wrap items-center gap-1">${resellerBadge}${tagsHtml}</div>
            ${waBtn}
          </td>
          <td class="p-3">
            <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${tierCls}">${esc(tier)}</span>
            <span class="block text-[10px] text-slate-400 font-mono mt-1">${esc(authMode)} · bv${bindingVer}</span>
            ${boundBadge}
          </td>
          <td class="p-3">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${sMeta.cls}">${esc(sMeta.label)}</span>
            ${presenceHtml}
          </td>
          <td class="p-3 font-mono">
            <span class="block text-[11px] text-slate-200">${esc(fmtDate(u.expires_at))}</span>
            <span class="block text-[10px] text-slate-400 mt-0.5">${esc(formatCountdown(u))}</span>
          </td>
          <td class="p-3">${quotaBlock}</td>
          <td class="p-3 font-mono text-[11px] text-slate-400 max-w-[130px] truncate" title="${esc(u.subscription_id || '')}">${esc(u.subscription_id || '—')}</td>
          <td class="p-3 text-right whitespace-nowrap">
            <div class="inline-flex items-center gap-1">
              <button type="button" data-users-open="${userIdEsc}" class="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/30 border border-cyan-500/30 text-cyan-300 font-bold text-[11px] transition">
                Detalle
              </button>
              <button type="button" data-users-menu="${userIdEsc}" class="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold text-[11px] transition" title="Más acciones" aria-label="Menú de acciones">
                <i class="fa-solid fa-ellipsis-vertical"></i>
              </button>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    updateBatchBar();
    renderPagination();
  }

  async function loadUsers() {
    const tbody = $('auspexUsersTbody');
    const alertBox = $('auspexUsersAlert');
    const qs = buildFilterParams(true).toString();

    try {
      const { ok, status, data } = await window.auspexFetch(`/api/admin/auspex/users${qs ? `?${qs}` : ''}`);
      if (status === 503 || data?.code === 'AUSPEX_NOT_CONFIGURED' || data?.code === 'AUSPEX_UNREACHABLE') {
        if (alertBox) {
          const msgEl = $('auspexUsersAlertMsg');
          if (msgEl) msgEl.textContent = data?.error || 'Auspex Sync no está configurado (503).';
          alertBox.classList.remove('hidden');
        }
        if (tbody) {
          tbody.innerHTML = `<tr><td colspan="9" class="p-6 text-center text-amber-300/90">${esc(data?.error || 'Auspex Sync no disponible (503).')}</td></tr>`;
        }
        return;
      }
      if (!ok) throw new Error(data?.error || `Error HTTP ${status}`);
      if (alertBox) alertBox.classList.add('hidden');

      const users = Array.isArray(data) ? data : (data.users || data.items || []);
      state.users = users;
      state.usersById.clear();
      for (const u of users) {
        const uid = String(u.user_id || u.id || u.username || u.hwid || '');
        if (uid) state.usersById.set(uid, u);
      }
      state.facets = data?.facets || null;
      state.total = Number(data?.total ?? users.length);
      state.page = Math.max(1, Number(data?.page || state.page));
      state.totalPages = Math.max(1, Number(data?.total_pages || Math.ceil(state.total / state.limit) || 1));

      updateKpiCounters(state.facets, state.total);
      renderTable();

      if (state.drawer.open && state.drawer.userId) {
        await refreshDrawerData(false);
      }
    } catch (err) {
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="9" class="p-6 text-center text-rose-400">Error cargando usuarios: ${esc(err.message)}</td></tr>`;
      }
    }
  }

  function scheduleSearch() {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => {
      state.page = 1;
      loadUsers();
    }, 280);
  }

  async function exportCsv() {
    const btn = $('btnUsersExportCsv');
    if (btn) btn.disabled = true;
    try {
      const qs = buildFilterParams(false).toString();
      const res = await window.adminFetch(`/api/admin/auspex/users/export.csv${qs ? `?${qs}` : ''}`);
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData?.error || `Error HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `auspex-users-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast('Exportación CSV segura descargada.', 'success');
    } catch (err) {
      toast(`Error exportando CSV: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ========================================================
  // MODAL DECLARATIVO MULTI-PROPOSITO (CERO NATIVE DIALOGS)
  // ========================================================
  function closeModal() {
    $('usersActionModal')?.classList.add('hidden');
    state.modalSubmitHandler = null;
    const errEl = $('usersModalError');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
  }

  function showModalError(msg) {
    const errEl = $('usersModalError');
    if (!errEl) return;
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
  }

  function openModal({ title, subtitle = '', tone = 'cyan', submitLabel = 'Confirmar', bodyHtml = '', onSubmit }) {
    const modal = $('usersActionModal');
    if (!modal) return;
    if ($('usersModalTitle')) $('usersModalTitle').textContent = title;
    if ($('usersModalSubtitle')) $('usersModalSubtitle').textContent = subtitle;
    if ($('usersModalBody')) $('usersModalBody').innerHTML = bodyHtml;

    const icon = $('usersModalIcon');
    const okBtn = $('btnUsersModalSubmit');
    if (okBtn) {
      okBtn.textContent = submitLabel;
      okBtn.disabled = false;
      okBtn.className = tone === 'rose'
        ? 'px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-extrabold transition'
        : (tone === 'amber'
            ? 'px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-extrabold transition'
            : 'px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-extrabold transition');
    }
    if (icon) {
      icon.className = tone === 'rose'
        ? 'w-10 h-10 rounded-xl bg-rose-500/15 text-rose-300 border border-rose-500/35 flex items-center justify-center text-base shrink-0'
        : (tone === 'amber'
            ? 'w-10 h-10 rounded-xl bg-amber-500/15 text-amber-300 border border-amber-500/35 flex items-center justify-center text-base shrink-0'
            : 'w-10 h-10 rounded-xl bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 flex items-center justify-center text-base shrink-0');
    }

    const errEl = $('usersModalError');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }

    state.modalSubmitHandler = onSubmit;
    modal.classList.remove('hidden');
  }

  async function submitCurrentModal() {
    if (typeof state.modalSubmitHandler !== 'function') return;
    const okBtn = $('btnUsersModalSubmit');
    const errEl = $('usersModalError');
    if (errEl) errEl.classList.add('hidden');
    if (okBtn) okBtn.disabled = true;
    try {
      const keepOpen = await state.modalSubmitHandler();
      if (keepOpen !== true) closeModal();
    } catch (err) {
      showModalError(err.message || 'Error ejecutando operación.');
    } finally {
      if (okBtn) okBtn.disabled = false;
    }
  }

  async function apiUserCall(url, method = 'POST', body = undefined) {
    const opts = { method };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const { ok, status, data } = await window.auspexFetch(url, opts);
    if (status === 503) {
      throw new Error(data?.error || 'Auspex Sync no disponible (503).');
    }
    if (!ok) {
      const err = new Error(data?.error || `Error HTTP ${status}`);
      err.status = status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function presentOneTimeSecret(title, lines, seatCodes = []) {
    if (typeof window.showOneTimeCredentialsBox === 'function') {
      window.showOneTimeCredentialsBox({ title, summaryLines: lines, seatCodes });
    }
  }

  // ========================================================
  // ACCIONES DE MODAL (LAS 12 OPERACIONES + LEGACY VIP_SEAT)
  // ========================================================
  function promptBanUser(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Banear a ${label}`,
      subtitle: 'Revoca sesiones (<15s), bloquea acceso en nodos y limpia códigos de activación.',
      tone: 'rose',
      submitLabel: 'Banear Usuario',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Motivo del baneo (opcional)</label>
          <input type="text" id="modalBanReason" value="Incumplimiento de términos" maxlength="250" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-rose-500">
        </div>
      `,
      onSubmit: async () => {
        const reason = ($('modalBanReason')?.value || '').trim();
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/ban`, 'POST', reason ? { reason } : {});
        toast(`Usuario "${label}" baneado (<15s).`, 'success');
        await loadUsers();
      }
    });
  }

  function promptUnbanUser(u) {
    const label = u.username || u.user_id;
    const isAbuse = String(u.ban_category || '').toUpperCase() === 'ABUSE_SECURITY';
    openModal({
      title: `Desbanear a ${label}`,
      subtitle: 'Rotará contraseña y credenciales SSH para rehabilitar el acceso de forma segura.',
      tone: 'amber',
      submitLabel: 'Desbanear',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Motivo de rehabilitación</label>
          <input type="text" id="modalUnbanReason" placeholder="Ej: Pago verificado / Revisión manual" maxlength="250" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-500">
        </div>
        <div id="modalUnbanAbuseWrap" class="${isAbuse ? '' : 'hidden'} p-3 rounded-xl bg-rose-500/10 border border-rose-500/35">
          <label class="flex items-start gap-2 text-rose-200 cursor-pointer">
            <input type="checkbox" id="modalUnbanConfirmAbuse" class="mt-0.5 accent-rose-500">
            <span>Este usuario fue baneado por <strong>ABUSE_SECURITY</strong>. Confirmo explícitamente asumir el riesgo de desbanearlo.</span>
          </label>
        </div>
      `,
      onSubmit: async () => {
        const reason = ($('modalUnbanReason')?.value || '').trim();
        const confirmAbuse = Boolean($('modalUnbanConfirmAbuse')?.checked);
        try {
          await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/unban`, 'POST', {
            ...(reason ? { reason } : {}),
            ...(confirmAbuse ? { confirm_abuse: true } : {})
          });
          toast(`Usuario "${label}" desbaneado correctamente.`, 'success');
          await loadUsers();
        } catch (err) {
          if (err.status === 409 && err.data?.code === 'ABUSE_CONFIRMATION_REQUIRED') {
            $('modalUnbanAbuseWrap')?.classList.remove('hidden');
            throw new Error('Cuenta con bandera ABUSE_SECURITY: marca la casilla de confirmación para continuar.');
          }
          throw err;
        }
      }
    });
  }

  function promptSuspendUser(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Suspender a ${label}`,
      subtitle: 'Cierra sesiones activas e impide conexión hasta que lo reactives.',
      tone: 'amber',
      submitLabel: 'Suspender Cuenta',
      bodyHtml: `
        <label class="flex items-start gap-2.5 p-3 rounded-xl bg-slate-900 border border-slate-800 cursor-pointer text-slate-200">
          <input type="checkbox" id="modalSuspendFreeze" checked class="mt-0.5 w-4 h-4 accent-amber-500">
          <span><strong>Congelar días restantes</strong> (el vencimiento se pausará y se restaurará al reactivar, máx. 90 días).</span>
        </label>
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Motivo (opcional)</label>
          <input type="text" id="modalSuspendReason" placeholder="Ej: Pausa solicitada por cliente" maxlength="200" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-amber-500">
        </div>
      `,
      onSubmit: async () => {
        const freeze = Boolean($('modalSuspendFreeze')?.checked);
        const reason = ($('modalSuspendReason')?.value || '').trim();
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/suspend`, 'POST', {
          freeze_expiration: freeze,
          ...(reason ? { reason } : {})
        });
        toast(`Usuario "${label}" suspendido.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptUnsuspendUser(u) {
    const label = u.username || u.user_id;
    const frozenDays = Math.ceil((Number(u.frozen_remaining_ms) || 0) / 86400000);
    openModal({
      title: `Reactivar a ${label}`,
      subtitle: frozenDays > 0
        ? `Se restaurarán ~${frozenDays} día(s) congelados a partir de hoy.`
        : 'Volverá a propagar la cuenta como activa en el clúster.',
      tone: 'cyan',
      submitLabel: 'Reactivar Ahora',
      bodyHtml: '<p class="text-slate-300">¿Deseas quitar la suspensión y rehabilitar el acceso VPN?</p>',
      onSubmit: async () => {
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/unsuspend`, 'POST', {});
        toast(`Usuario "${label}" reactivado.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptSoftDeleteUser(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Enviar a Papelera (30d): ${label}`,
      subtitle: 'Desconecta al usuario y conserva su registro 30 días en papelera antes del purgado definitivo.',
      tone: 'amber',
      submitLabel: 'Mover a Papelera',
      bodyHtml: '<p class="text-slate-300">Podrás restaurarlo desde el filtro <strong>🗑 Papelera</strong> mientras no colisione su username.</p>',
      onSubmit: async () => {
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}?mode=soft`, 'DELETE');
        toast(`"${label}" enviado a papelera (30 días).`, 'success');
        await loadUsers();
      }
    });
  }

  function promptRestoreUser(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Restaurar desde Papelera: ${label}`,
      subtitle: 'Recupera el usuario a su estado anterior si el username no fue reutilizado.',
      tone: 'cyan',
      submitLabel: 'Restaurar Cuenta',
      bodyHtml: '<p class="text-slate-300">Si su fecha de expiración sigue vigente, se propagará nuevamente a los nodos.</p>',
      onSubmit: async () => {
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/restore`, 'POST', {});
        toast(`Usuario "${label}" restaurado.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptHardDeleteUser(u) {
    const targetName = String(u.username || u.user_id || '');
    openModal({
      title: `Hard Purge Irreversible: ${targetName}`,
      subtitle: 'Borra definitivamente el registro, historial de consumo y sesiones de Auspex Sync.',
      tone: 'rose',
      submitLabel: 'Purgar Definitivamente',
      bodyHtml: `
        <div class="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200">
          Esta acción NO se puede deshacer y elimina auditoría vinculada del usuario en el plano de datos.
        </div>
        <div>
          <label class="block text-rose-300 font-bold mb-1">Escribe exactamente <code class="px-1.5 py-0.5 rounded bg-rose-500/20 font-mono">${esc(targetName)}</code> para confirmar:</label>
          <input type="text" id="modalHardDeleteConfirm" autocomplete="off" placeholder="${esc(targetName)}" class="w-full bg-slate-950 border border-rose-500/40 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-rose-400">
        </div>
      `,
      onSubmit: async () => {
        const typed = ($('modalHardDeleteConfirm')?.value || '').trim();
        if (typed !== targetName) {
          throw new Error(`Debes escribir exactamente "${targetName}".`);
        }
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}?mode=hard`, 'DELETE', {
          confirm_username: typed
        });
        state.selectedIds.delete(String(u.user_id));
        if (state.drawer.userId === u.user_id) closeDrawer();
        toast(`Usuario "${targetName}" purgado definitivamente.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptRenewSubscription(u) {
    const subId = u.subscription_id;
    if (!subId) {
      toast('Este usuario no tiene subscription_id asignado; usa "+/- Días" en el detalle.', 'warning');
      return;
    }
    const label = u.username || u.user_id;
    openModal({
      title: `Renovar Suscripción: ${label}`,
      subtitle: `Subscription ID: ${subId}`,
      tone: 'cyan',
      submitLabel: 'Aplicar Renovación',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Días a sumar (1 - 3650)</label>
          <input type="number" id="modalRenewDays" min="1" max="3650" value="30" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-cyan-500">
        </div>
      `,
      onSubmit: async () => {
        const days = Number($('modalRenewDays')?.value);
        if (!Number.isInteger(days) || days < 1 || days > 3650) {
          throw new Error('Ingresa un entero válido entre 1 y 3650 días.');
        }
        await apiUserCall(`/api/admin/auspex/subscriptions/${encodeURIComponent(subId)}/renew`, 'POST', { days });
        toast(`Suscripción "${subId}" renovada +${days} días.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptKickUser(u, { serverId = null, pid = null } = {}) {
    const label = u.username || u.user_id;
    openModal({
      title: pid ? `Kick Sesión PID ${pid}` : `Kick en Vivo: ${label}`,
      subtitle: serverId ? `Nodo: ${serverId}` : 'Cierra todas las sesiones SSH/VPN activas en los nodos.',
      tone: 'amber',
      submitLabel: 'Ejecutar Kick',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Motivo técnico</label>
          <input type="text" id="modalKickReason" value="ADMIN_KICK" maxlength="64" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-amber-500">
        </div>
        <div id="modalKickForceWrap" class="hidden p-3 rounded-xl bg-amber-500/10 border border-amber-500/35">
          <label class="flex items-start gap-2 text-amber-200 cursor-pointer">
            <input type="checkbox" id="modalKickForce" class="mt-0.5 accent-amber-500">
            <span>Cooldown activo (30s). Marcar <strong>Forzar Kick</strong> para ignorar el rate limit.</span>
          </label>
        </div>
      `,
      onSubmit: async () => {
        const reason = ($('modalKickReason')?.value || 'ADMIN_KICK').trim();
        const force = Boolean($('modalKickForce')?.checked);
        try {
          const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/kick`, 'POST', {
            ...(serverId ? { server_id: serverId } : {}),
            ...(pid ? { pid } : {}),
            ...(reason ? { reason } : {}),
            ...(force ? { force: true } : {})
          });
          toast(`Kick enviado a ${data.notified_nodes ?? 0} nodo(s).`, 'success');
          if (state.drawer.open && state.drawer.userId === u.user_id) {
            await loadDrawerLive(u.user_id);
          }
          await loadUsers();
        } catch (err) {
          if (err.status === 429 && err.data?.code === 'KICK_RATE_LIMITED') {
            $('modalKickForceWrap')?.classList.remove('hidden');
            throw new Error('Espera 30s entre kicks o marca "Forzar Kick".');
          }
          throw err;
        }
      }
    });
  }

  function promptResetUsage(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Resetear Consumo GB: ${label}`,
      subtitle: `Uso actual: ${fmtGb(u.total_bytes_used ?? 0)} · Cuota: ${Number(u.quota_bytes) > 0 ? fmtGb(u.quota_bytes) : '∞'}`,
      tone: 'cyan',
      submitLabel: 'Resetear a 0 GB',
      bodyHtml: '<p class="text-slate-300">Actualiza <code>quota_reset_at_ms</code> monotónico para evitar que deltas previos sobrescriban el reinicio.</p>',
      onSubmit: async () => {
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/reset-usage`, 'POST', {});
        toast(`Consumo de "${label}" reseteado a 0 GB.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptResetBinding(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Resetear Binding: ${label}`,
      subtitle: 'Invalida sesión actual (KICK_USER + rotación SSH) y emite un nuevo código único.',
      tone: 'amber',
      submitLabel: 'Resetear Binding',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Nuevo HWID opcional (dejar vacío para CLAIM_ANY_HWID)</label>
          <input type="text" id="modalResetHwid" placeholder="Ej: a1b2c3d4e5f60001" maxlength="128" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-amber-500">
        </div>
      `,
      onSubmit: async () => {
        const cleanHwid = ($('modalResetHwid')?.value || '').trim();
        const payload = cleanHwid
          ? { activation_mode: 'PREBOUND_HWID', hwid: cleanHwid }
          : { activation_mode: 'CLAIM_ANY_HWID', clear_hwid: true };
        const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/reset-binding`, 'POST', payload);
        const code = data?.activation_code || '';
        presentOneTimeSecret(`Binding Reseteado para ${label} — Código único`, [
          `Usuario: ${data?.username || label}`,
          `Seat ID: ${data?.seat_id || u.user_id}`,
          `Estado: ${data?.status || 'PENDING_ACTIVATION'}`,
          `binding_version: ${data?.binding_version ?? '—'}`,
          `Nuevo Código: ${code || '—'}`
        ], code ? [{ seat_id: data?.seat_id || u.user_id, username: data?.username || label, activation_code: code }] : []);
        toast(`Binding reseteado (bv${data?.binding_version ?? '?'}).`, 'success');
        await loadUsers();
      }
    });
  }

  function promptTransferDevice(u) {
    const label = u.username || u.user_id;
    const transfersInfo = `${Number(u.transfer_count || 0)}/${Number(u.max_transfers_per_cycle ?? 2)}`;
    openModal({
      title: `Transferir Dispositivo: ${label}`,
      subtitle: `Transferencias en ciclo actual: ${transfersInfo}`,
      tone: 'cyan',
      submitLabel: 'Transferir Dispositivo',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Nuevo HWID destino (vacío = emitir código de reclamo)</label>
          <input type="text" id="modalTransferHwid" placeholder="Opcional" maxlength="128" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-cyan-500">
        </div>
        <div id="modalTransferOverrideWrap" class="hidden p-3 rounded-xl bg-amber-500/10 border border-amber-500/35">
          <label class="flex items-start gap-2 text-amber-200 cursor-pointer">
            <input type="checkbox" id="modalTransferOverride" class="mt-0.5 accent-amber-500">
            <span>Se alcanzó el límite de transferencias. Marcar <strong>Forzar como Admin (override_limit)</strong>.</span>
          </label>
        </div>
      `,
      onSubmit: async () => {
        const cleanHwid = ($('modalTransferHwid')?.value || '').trim();
        const override = Boolean($('modalTransferOverride')?.checked);
        const payload = {
          ...(cleanHwid ? { new_hwid: cleanHwid } : {}),
          ...(override ? { override_limit: true } : {})
        };
        try {
          const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/transfer`, 'POST', payload);
          const code = data?.activation_code || '';
          presentOneTimeSecret(`Dispositivo Transferido para ${label}`, [
            `Usuario: ${data?.username || label}`,
            `Seat ID: ${data?.seat_id || u.user_id}`,
            `HWID: ${data?.hwid || 'Pendiente de reclamo'}`,
            `binding_version: ${data?.binding_version ?? '—'}`,
            `Transferencias: ${data?.transfer_count ?? 0}/${data?.max_transfers_per_cycle ?? 2}`,
            ...(code ? [`Código de activación: ${code}`] : [])
          ], code ? [{ seat_id: data?.seat_id || u.user_id, username: data?.username || label, activation_code: code }] : []);
          toast(`Transferencia completada (bv${data?.binding_version ?? '?'}).`, 'success');
          await loadUsers();
        } catch (err) {
          if (err.status === 409 && err.data?.code === 'TRANSFER_LIMIT_REACHED') {
            $('modalTransferOverrideWrap')?.classList.remove('hidden');
            throw new Error('Límite de transferencias alcanzado. Marca "Forzar como Admin" y vuelve a confirmar.');
          }
          throw err;
        }
      }
    });
  }

  function promptChangePassword(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Cambiar Contraseña SSH: ${label}`,
      subtitle: 'Rota la contraseña, incrementa binding_version y expulsa sesiones anteriores.',
      tone: 'amber',
      submitLabel: 'Rotar Contraseña',
      bodyHtml: `
        <div>
          <label class="block text-slate-300 font-semibold mb-1">Nueva contraseña (dejar vacío para generar aleatoria)</label>
          <input type="text" id="modalNewSshPass" autocomplete="off" placeholder="Auto-generar segura (recomendado)" maxlength="128" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono focus:outline-none focus:border-amber-500">
        </div>
      `,
      onSubmit: async () => {
        const pw = ($('modalNewSshPass')?.value || '').trim();
        const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/change-password`, 'POST', pw ? { password: pw } : {});
        presentOneTimeSecret(`Nueva Contraseña SSH — ${label}`, [
          `Usuario: ${data?.username || label}`,
          `Password SSH: ${data?.ssh_pass || '—'}`,
          `binding_version: ${data?.binding_version ?? '—'}`
        ]);
        toast(`Contraseña rotada (bv${data?.binding_version ?? '?'}).`, 'success');
        await loadUsers();
      }
    });
  }

  function promptReissueCode(u) {
    const label = u.username || u.user_id;
    openModal({
      title: `Regenerar Código Único: ${label}`,
      subtitle: 'Genera un nuevo código de activación one-time para este VIP Seat.',
      tone: 'amber',
      submitLabel: 'Regenerar Código',
      bodyHtml: `
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-slate-300 font-semibold mb-1">Longitud (12-16)</label>
            <input type="number" id="modalReissueLen" min="12" max="16" value="12" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
          </div>
          <div>
            <label class="block text-slate-300 font-semibold mb-1">TTL horas (1-720)</label>
            <input type="number" id="modalReissueTtl" min="1" max="720" value="168" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
          </div>
        </div>
      `,
      onSubmit: async () => {
        const code_length = Number($('modalReissueLen')?.value) || 12;
        const activation_ttl_hours = Number($('modalReissueTtl')?.value) || 168;
        const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/reissue-code`, 'POST', {
          code_length,
          activation_ttl_hours
        });
        const code = data?.activation_code || '';
        presentOneTimeSecret(`Código Reemitido — ${label}`, [
          `Usuario: ${data?.username || label}`,
          `Seat ID: ${data?.seat_id || u.user_id}`,
          `binding_version: ${data?.binding_version ?? '—'}`,
          `Código: ${code || '—'}`
        ], code ? [{ seat_id: data?.seat_id || u.user_id, username: data?.username || label, activation_code: code }] : []);
        toast('Código único regenerado.', 'success');
        await loadUsers();
      }
    });
  }

  function promptConvertTier(u) {
    const label = u.username || u.user_id;
    const current = String(u.tier || 'FREE').toUpperCase();
    const target = current === 'VIP' ? 'FREE' : 'VIP';
    openModal({
      title: `Convertir Tier: ${label}`,
      subtitle: `Transición segura ${current} → ${target} (purga tier origen y rota credenciales).`,
      tone: 'cyan',
      submitLabel: `Convertir a ${target}`,
      bodyHtml: target === 'VIP'
        ? `<div>
             <label class="block text-slate-300 font-semibold mb-1">Días VIP iniciales (si vencido)</label>
             <input type="number" id="modalConvertDays" min="1" max="3650" value="30" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
           </div>`
        : '<p class="text-slate-300">Se eliminará de la lista VIP en los nodos y pasará al pool FREE.</p>',
      onSubmit: async () => {
        const days = target === 'VIP' ? (Number($('modalConvertDays')?.value) || 30) : undefined;
        await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}/convert-tier`, 'POST', {
          target_tier: target,
          ...(days ? { days } : {})
        });
        toast(`Usuario "${label}" convertido a ${target}.`, 'success');
        await loadUsers();
      }
    });
  }

  function promptBatchAction(action) {
    const ids = Array.from(state.selectedIds);
    if (ids.length === 0) return;
    if (ids.length > 100) {
      toast('El límite por lote es de 100 usuarios. Reduce tu selección.', 'warning');
      return;
    }
    const meta = BATCH_ACTION_LABELS[action];
    if (!meta) return;

    const previewNames = ids.slice(0, 6).map((id) => state.usersById.get(id)?.username || id);
    const extraCount = Math.max(0, ids.length - previewNames.length);

    openModal({
      title: `${meta.title} (${ids.length})`,
      subtitle: meta.desc,
      tone: meta.danger ? 'rose' : 'cyan',
      submitLabel: `Ejecutar sobre ${ids.length}`,
      bodyHtml: `
        <div class="p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
          <span class="block text-[10px] uppercase tracking-wider text-slate-400 font-bold">Preview de lote</span>
          <p class="font-mono text-slate-200">${esc(previewNames.join(', '))}${extraCount ? ` … (+${extraCount} más)` : ''}</p>
        </div>
        ${meta.hasFreeze ? `
          <label class="flex items-start gap-2 text-slate-200 cursor-pointer">
            <input type="checkbox" id="modalBatchFreeze" checked class="mt-0.5 accent-amber-500">
            <span>Congelar días restantes durante la suspensión</span>
          </label>` : ''}
        ${meta.hasReason ? `
          <div>
            <label class="block text-slate-300 font-semibold mb-1">Motivo</label>
            <input type="text" id="modalBatchReason" maxlength="200" placeholder="Opcional" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">
          </div>` : ''}
        <div id="modalBatchResultBox" class="hidden p-3 rounded-xl bg-slate-950 border border-slate-700 space-y-1 font-mono text-[11px]"></div>
      `,
      onSubmit: async () => {
        const params = {};
        if (meta.hasFreeze) params.freeze_expiration = Boolean($('modalBatchFreeze')?.checked);
        if (meta.hasReason) {
          const r = ($('modalBatchReason')?.value || '').trim();
          if (r) params.reason = r;
        }
        const data = await apiUserCall('/api/admin/auspex/users/batch', 'POST', {
          action,
          user_ids: ids,
          params
        });
        const okCount = Array.isArray(data.succeeded) ? data.succeeded.length : 0;
        const failList = Array.isArray(data.failed) ? data.failed : [];
        if (failList.length > 0) {
          const box = $('modalBatchResultBox');
          if (box) {
            box.innerHTML = `<div class="text-emerald-300">Exitosos: ${okCount}</div>`
              + `<div class="text-rose-300">Fallidos (${failList.length}): ${failList.slice(0, 5).map((f) => `${esc(f.user_id)}: ${esc(f.error)}`).join(' · ')}</div>`;
            box.classList.remove('hidden');
          }
          toast(`Lote parcial: ${okCount} OK, ${failList.length} con error.`, 'warning');
          await loadUsers();
          return true;
        }
        state.selectedIds.clear();
        toast(`Lote completado: ${okCount}/${ids.length} exitosos.`, 'success');
        await loadUsers();
      }
    });
  }

  // ========================================================
  // MENU CONTEXTUAL FLOTANTE POR FILA (⋮)
  // ========================================================
  function closeRowMenu() {
    $('usersRowMenuPopover')?.classList.add('hidden');
    state.menuUserId = null;
  }

  function openRowMenu(userId, anchorEl) {
    const u = state.usersById.get(userId);
    const pop = $('usersRowMenuPopover');
    if (!u || !pop) return;

    if (state.menuUserId === userId && !pop.classList.contains('hidden')) {
      closeRowMenu();
      return;
    }

    state.menuUserId = userId;
    const status = String(u.status || 'ACTIVE').toUpperCase();
    const isVipSeat = String(u.auth_mode || '').toUpperCase() === 'VIP_SEAT';
    const items = [];

    items.push({ action: 'detail', icon: 'fa-eye text-cyan-300', label: 'Ver Detalle (Drawer)' });
    if (u.subscription_id) items.push({ action: 'renew', icon: 'fa-calendar-plus text-emerald-300', label: 'Renovar Suscripción' });
    items.push({ action: 'kick', icon: 'fa-bolt text-amber-300', label: 'Kick en vivo' });
    items.push({ action: 'reset-usage', icon: 'fa-gauge-high text-sky-300', label: 'Resetear GB' });
    if (status === 'SUSPENDED') {
      items.push({ action: 'unsuspend', icon: 'fa-play text-emerald-300', label: 'Reactivar (Quitar Pausa)' });
    } else if (status !== 'BANNED' && status !== 'DELETED_SOFT') {
      items.push({ action: 'suspend', icon: 'fa-pause text-orange-300', label: 'Suspender (Congelar días)' });
    }
    if (isVipSeat && status !== 'BANNED') {
      items.push({ action: 'reset-binding', icon: 'fa-key text-amber-300', label: 'Resetear Binding' });
      items.push({ action: 'transfer', icon: 'fa-mobile-screen-button text-cyan-300', label: 'Transferir Dispositivo' });
      items.push({ action: 'reissue-code', icon: 'fa-qrcode text-amber-200', label: 'Regenerar Código' });
    }
    items.push({ action: 'change-password', icon: 'fa-lock text-slate-300', label: 'Cambiar Contraseña SSH' });
    items.push({ action: 'convert-tier', icon: 'fa-right-left text-violet-300', label: `Convertir a ${String(u.tier).toUpperCase() === 'VIP' ? 'FREE' : 'VIP'}` });
    if (status === 'BANNED') {
      items.push({ action: 'unban', icon: 'fa-shield-check text-emerald-300', label: 'Desbanear' });
    } else if (status !== 'DELETED_SOFT') {
      items.push({ action: 'ban', icon: 'fa-ban text-rose-400', label: 'Banear (<15s)' });
    }
    if (status === 'DELETED_SOFT') {
      items.push({ action: 'restore', icon: 'fa-trash-arrow-up text-emerald-300', label: 'Restaurar de Papelera' });
    } else {
      items.push({ action: 'soft-delete', icon: 'fa-trash text-slate-400', label: 'Mover a Papelera (30d)' });
    }
    items.push({ action: 'hard-delete', icon: 'fa-skull-crossbones text-rose-400', label: 'Hard Purge (Definitivo)' });

    pop.innerHTML = items.map((it) => `
      <button type="button" data-row-menu-action="${esc(it.action)}" data-user-id="${esc(userId)}" class="w-full text-left px-2.5 py-1.5 rounded-lg hover:bg-slate-800 text-slate-200 flex items-center gap-2 transition">
        <i class="fa-solid ${esc(it.icon)} w-4 text-center"></i>
        <span>${esc(it.label)}</span>
      </button>
    `).join('');

    pop.classList.remove('hidden');
    const rect = anchorEl.getBoundingClientRect();
    const popW = pop.offsetWidth || 224;
    const popH = pop.offsetHeight || 260;
    const left = Math.max(8, Math.min(window.innerWidth - popW - 8, rect.right - popW));
    const top = rect.bottom + popH + 8 > window.innerHeight ? Math.max(8, rect.top - popH - 6) : rect.bottom + 6;
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;
  }

  function dispatchUserAction(action, u) {
    if (!u) return;
    if (action === 'detail') openDrawer(u.user_id);
    else if (action === 'renew') promptRenewSubscription(u);
    else if (action === 'kick') promptKickUser(u);
    else if (action === 'reset-usage') promptResetUsage(u);
    else if (action === 'suspend') promptSuspendUser(u);
    else if (action === 'unsuspend') promptUnsuspendUser(u);
    else if (action === 'reset-binding') promptResetBinding(u);
    else if (action === 'transfer') promptTransferDevice(u);
    else if (action === 'reissue-code') promptReissueCode(u);
    else if (action === 'change-password') promptChangePassword(u);
    else if (action === 'convert-tier') promptConvertTier(u);
    else if (action === 'ban') promptBanUser(u);
    else if (action === 'unban') promptUnbanUser(u);
    else if (action === 'soft-delete') promptSoftDeleteUser(u);
    else if (action === 'restore') promptRestoreUser(u);
    else if (action === 'hard-delete') promptHardDeleteUser(u);
  }

  // ========================================================
  // SLIDE-OVER DRAWER DE DETALLE (5 PESTANAS)
  // ========================================================
  function closeDrawer() {
    $('userDetailDrawer')?.classList.add('hidden');
    state.drawer.open = false;
  }

  function setDrawerTab(tab) {
    state.drawer.tab = tab;
    document.querySelectorAll('[data-drawer-tab]').forEach((btn) => {
      const active = btn.getAttribute('data-drawer-tab') === tab;
      btn.classList.toggle('border-cyan-400', active);
      btn.classList.toggle('text-cyan-300', active);
      btn.classList.toggle('border-transparent', !active);
      btn.classList.toggle('text-slate-400', !active);
    });
    if (tab === 'live' && state.drawer.userId) {
      loadDrawerLive(state.drawer.userId);
    } else if (tab === 'timeline' && state.drawer.userId) {
      loadDrawerTimeline(state.drawer.userId);
    } else {
      renderDrawerBody();
    }
  }

  async function openDrawer(userId, initialTab = 'summary') {
    const cached = state.usersById.get(userId) || null;
    state.drawer.open = true;
    state.drawer.userId = userId;
    state.drawer.user = cached;
    state.drawer.live = null;
    state.drawer.timeline = null;
    $('userDetailDrawer')?.classList.remove('hidden');
    setDrawerTab(initialTab);
    await refreshDrawerData(true);
  }

  async function loadDrawerLive(userId) {
    try {
      const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(userId)}/live`, 'GET');
      state.drawer.live = data;
    } catch (err) {
      state.drawer.live = { error: err.message };
    }
    renderDrawerBody();
  }

  async function loadDrawerTimeline(userId) {
    try {
      const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(userId)}/timeline`, 'GET');
      state.drawer.timeline = Array.isArray(data.events) ? data.events : [];
    } catch (err) {
      state.drawer.timeline = { error: err.message };
    }
    renderDrawerBody();
  }

  async function refreshDrawerData(fetchExtras = false) {
    const uid = state.drawer.userId;
    if (!uid) return;
    state.drawer.loading = true;
    renderDrawerHeader();
    try {
      const data = await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(uid)}`, 'GET');
      if (data?.user) {
        state.drawer.user = data.user;
        state.usersById.set(uid, data.user);
      }
      if (fetchExtras && state.drawer.tab === 'live') await loadDrawerLive(uid);
      if (fetchExtras && state.drawer.tab === 'timeline') await loadDrawerTimeline(uid);
    } catch (err) {
      toast(`Error cargando detalle: ${err.message}`, 'error');
    } finally {
      state.drawer.loading = false;
      renderDrawerHeader();
      renderDrawerBody();
    }
  }

  function renderDrawerHeader() {
    const u = state.drawer.user;
    if (!u) return;
    if ($('userDrawerTitle')) $('userDrawerTitle').textContent = u.username || u.hwid || u.user_id || 'Usuario';
    if ($('userDrawerSubtitle')) {
      $('userDrawerSubtitle').textContent = `ID: ${u.user_id || '—'}${u.seat_id ? ` · Seat: ${u.seat_id}` : ''}${u.hwid ? ` · HWID: ${u.hwid}` : ''}`;
    }
    const status = String(u.status || 'ACTIVE').toUpperCase();
    const sMeta = STATUS_META[status] || { label: status, cls: 'bg-slate-800 text-slate-300 border-slate-700' };
    const statusBadge = $('userDrawerStatusBadge');
    if (statusBadge) {
      statusBadge.textContent = sMeta.label;
      statusBadge.className = `px-2 py-0.5 rounded-full text-[10px] font-bold border ${sMeta.cls}`;
    }
    const tierBadge = $('userDrawerTierBadge');
    if (tierBadge) {
      const tier = String(u.tier || 'FREE').toUpperCase();
      tierBadge.textContent = `${tier} · ${u.auth_mode || 'USERPASS'}`;
      tierBadge.className = tier === 'VIP'
        ? 'px-2 py-0.5 rounded text-[10px] font-bold border border-amber-500/30 bg-amber-500/15 text-amber-300'
        : 'px-2 py-0.5 rounded text-[10px] font-bold border border-slate-700 bg-slate-800 text-slate-300';
    }
  }

  function renderDrawerBody() {
    const body = $('userDrawerBody');
    const u = state.drawer.user;
    if (!body) return;
    if (!u) {
      body.innerHTML = '<div class="p-8 text-center text-slate-400">Cargando información de usuario...</div>';
      return;
    }

    const status = String(u.status || 'ACTIVE').toUpperCase();
    const tab = state.drawer.tab;

    if (tab === 'summary') {
      const banBanner = status === 'BANNED'
        ? `<div class="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200">
             <strong>Baneado:</strong> ${esc(u.ban_category || 'ADMIN')} — ${esc(u.ban_reason || 'Sin motivo especificado')}
           </div>` : '';
      const suspBanner = status === 'SUSPENDED'
        ? `<div class="p-3 rounded-xl bg-orange-500/10 border border-orange-500/35 text-orange-200">
             <strong>Suspendido:</strong> ${u.frozen_remaining_ms > 0 ? `Días congelados (${Math.ceil(u.frozen_remaining_ms / 86400000)}d aprox.)` : 'Expiración no congelada'}
           </div>` : '';

      body.innerHTML = `
        ${banBanner}
        ${suspBanner}
        <div class="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Vencimiento UTC</span><strong class="font-mono text-white">${esc(fmtDate(u.expires_at))}</strong></div>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Consumo / Cuota</span><strong class="font-mono text-sky-300">${esc(fmtGb(u.total_bytes_used || 0))} / ${Number(u.quota_bytes) > 0 ? esc(fmtGb(u.quota_bytes)) : '∞'}</strong></div>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Conexiones</span><strong class="font-mono text-emerald-300">${Number(u.online_sessions_count || 0)} / ${Number(u.max_connections ?? 1)}</strong></div>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Binding Version</span><strong class="font-mono text-white">bv${Number(u.binding_version || 1)}</strong></div>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Transferencias</span><strong class="font-mono text-white">${Number(u.transfer_count || 0)} / ${Number(u.max_transfers_per_cycle ?? 2)}</strong></div>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800"><span class="block text-[10px] text-slate-400">Reseller / Sub</span><strong class="font-mono text-slate-200 truncate block">${esc(u.reseller_id || 'direct')} · ${esc(u.subscription_id || '—')}</strong></div>
        </div>

        <div class="card-glass rounded-xl p-4 border border-slate-800 space-y-2.5">
          <h4 class="font-bold text-white uppercase tracking-wider text-[11px]">Acciones Rápidas de Ciclo de Vida</h4>
          <div class="flex flex-wrap gap-2">
            <button type="button" data-drawer-action="kick" class="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 font-bold">Kick Global</button>
            ${status === 'SUSPENDED'
              ? '<button type="button" data-drawer-action="unsuspend" class="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 font-bold">Reactivar Cuenta</button>'
              : (status !== 'BANNED' && status !== 'DELETED_SOFT' ? '<button type="button" data-drawer-action="suspend" class="px-3 py-1.5 rounded-lg bg-orange-500/15 hover:bg-orange-500/25 border border-orange-500/35 text-orange-200 font-bold">Suspender (Congelar)</button>' : '')}
            ${status === 'BANNED'
              ? '<button type="button" data-drawer-action="unban" class="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 font-bold">Desbanear</button>'
              : (status !== 'DELETED_SOFT' ? '<button type="button" data-drawer-action="ban" class="px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-200 font-bold">Banear (&lt;15s)</button>' : '')}
            ${status === 'DELETED_SOFT'
              ? '<button type="button" data-drawer-action="restore" class="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 font-bold">Restaurar de Papelera</button>'
              : '<button type="button" data-drawer-action="soft-delete" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-200 font-bold">Enviar a Papelera</button>'}
            <button type="button" data-drawer-action="hard-delete" class="px-3 py-1.5 rounded-lg bg-rose-950/60 hover:bg-rose-600 border border-rose-500/40 text-rose-200 hover:text-white font-bold">Hard Purge</button>
          </div>
        </div>
      `;
      return;
    }

    if (tab === 'live') {
      const live = state.drawer.live;
      const sessions = Array.isArray(live?.sessions) ? live.sessions : [];
      const liveHtml = live?.error
        ? `<div class="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200">${esc(live.error)}</div>`
        : (!live
            ? '<p class="text-slate-400">Consultando sesiones activas en la flota...</p>'
            : (sessions.length === 0
                ? '<p class="text-slate-400">Sin sesiones activas en este momento.</p>'
                : `<div class="space-y-2">${sessions.map((s) => `
                    <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-between gap-2">
                      <div class="font-mono">
                        <span class="text-emerald-300 font-bold">${esc(s.server_id)}</span>
                        <span class="text-slate-400"> · PID ${esc(s.pid)} · IP ${esc(s.client_ip || '—')} · ${esc(s.etimes || 0)}s</span>
                      </div>
                      <button type="button" data-kick-session-server="${esc(s.server_id)}" data-kick-session-pid="${esc(s.pid)}" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/35 text-amber-200 font-bold">Kick PID</button>
                    </div>
                  `).join('')}</div>`));

      const isVipSeat = String(u.auth_mode || '').toUpperCase() === 'VIP_SEAT';
      body.innerHTML = `
        <div class="card-glass rounded-xl p-4 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between">
            <h4 class="font-bold text-white uppercase tracking-wider text-[11px]">Sesiones en Vivo</h4>
            <div class="flex items-center gap-2">
              <button type="button" id="btnDrawerReloadLive" class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold">Refrescar</button>
              <button type="button" data-drawer-action="kick" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/35 text-amber-200 font-bold">Kick Global</button>
            </div>
          </div>
          ${liveHtml}
        </div>
        <div class="card-glass rounded-xl p-4 border border-slate-800 space-y-2.5">
          <h4 class="font-bold text-white uppercase tracking-wider text-[11px]">Dispositivo &amp; Credenciales</h4>
          <p class="font-mono text-slate-300">HWID actual: <span class="text-white">${esc(u.hwid || 'Sin vincular')}</span></p>
          <div class="flex flex-wrap gap-2">
            <button type="button" data-drawer-action="change-password" class="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 font-bold">Cambiar Contraseña SSH</button>
            ${isVipSeat ? `
              <button type="button" data-drawer-action="reset-binding" class="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 font-bold">Resetear Binding</button>
              <button type="button" data-drawer-action="transfer" class="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 font-bold">Transferir Dispositivo</button>
              <button type="button" data-drawer-action="reissue-code" class="px-3 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-200 font-bold">Regenerar Código</button>
            ` : ''}
          </div>
        </div>
      `;
      return;
    }

    if (tab === 'quota') {
      const quotaGbVal = Number(u.quota_bytes) > 0 ? (Number(u.quota_bytes) / 1073741824).toFixed(2) : '0';
      body.innerHTML = `
        <form id="drawerQuotaForm" class="card-glass rounded-xl p-4 border border-slate-800 space-y-3">
          <h4 class="font-bold text-white uppercase tracking-wider text-[11px]">Vencimiento, Cuota &amp; Conexiones</h4>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Sumar / Restar días (±365)</label>
              <input type="number" id="drawerDeltaDays" min="-365" max="365" placeholder="Ej: +15 o -5" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Fecha exacta UTC (opcional)</label>
              <input type="datetime-local" id="drawerExactExpires" value="${esc(toIsoLocalInput(u.expires_at))}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Cuota GB (0 = Ilimitado)</label>
              <input type="number" id="drawerQuotaGb" min="0" step="0.1" value="${esc(quotaGbVal)}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Máx. Conexiones (1 - 50)</label>
              <input type="number" id="drawerMaxConn" min="1" max="50" value="${Number(u.max_connections ?? 1)}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
          </div>
          <label id="drawerConfirmLargeWrap" class="hidden flex items-start gap-2 p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/35 text-amber-200 cursor-pointer">
            <input type="checkbox" id="drawerConfirmLargeDelta" class="mt-0.5 accent-amber-500">
            <span>El cambio supera ±365 días. Confirmo explícitamente la nueva fecha.</span>
          </label>
          <div class="flex flex-wrap items-center justify-between gap-2 pt-2">
            <div class="flex flex-wrap gap-2">
              <button type="button" data-drawer-action="reset-usage" class="px-3 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-200 font-bold">Resetear Consumo GB</button>
              <button type="button" data-drawer-action="convert-tier" class="px-3 py-1.5 rounded-lg bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/35 text-violet-200 font-bold">Convertir FREE ↔ VIP</button>
              ${u.subscription_id ? '<button type="button" data-drawer-action="renew" class="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 font-bold">Renovar Subscripción</button>' : ''}
            </div>
            <button type="submit" class="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-extrabold">Guardar Cambios</button>
          </div>
        </form>
      `;
      return;
    }

    if (tab === 'crm') {
      const tagsStr = Array.isArray(u.tags) ? u.tags.join(', ') : '';
      const waDigits = typeof u.whatsapp === 'string' ? u.whatsapp.replace(/[^\d]/g, '') : '';
      body.innerHTML = `
        <form id="drawerCrmForm" class="card-glass rounded-xl p-4 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between">
            <h4 class="font-bold text-white uppercase tracking-wider text-[11px]">CRM, Etiquetas &amp; WhatsApp</h4>
            ${waDigits ? `<a href="https://wa.me/${esc(waDigits)}" target="_blank" rel="noopener noreferrer" class="px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 font-bold"><i class="fa-brands fa-whatsapp mr-1"></i> Abrir WhatsApp</a>` : ''}
          </div>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Alias / Nombre Cliente</label>
              <input type="text" id="drawerCrmAlias" maxlength="64" value="${esc(u.alias || '')}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">WhatsApp (E.164 ej. +5491122334455)</label>
              <input type="text" id="drawerCrmWhatsapp" maxlength="20" placeholder="+5491122334455" value="${esc(u.whatsapp || '')}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Tags (separadas por coma, máx. 20)</label>
              <input type="text" id="drawerCrmTags" value="${esc(tagsStr)}" placeholder="vip, soporte, renovado" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">
            </div>
            <div>
              <label class="block text-slate-300 font-semibold mb-1">Subscription ID</label>
              <input type="text" id="drawerCrmSubId" maxlength="64" value="${esc(u.subscription_id || '')}" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono">
            </div>
          </div>
          <div>
            <label class="block text-slate-300 font-semibold mb-1">Notas Admin</label>
            <textarea id="drawerCrmAdminNotes" rows="2" maxlength="500" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">${esc(u.admin_notes ?? u.notes ?? '')}</textarea>
          </div>
          <div>
            <label class="block text-slate-300 font-semibold mb-1">Notas Revendedor</label>
            <textarea id="drawerCrmResellerNotes" rows="2" maxlength="500" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white">${esc(u.reseller_notes || '')}</textarea>
          </div>
          <div class="flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-extrabold">Guardar CRM</button>
          </div>
        </form>
      `;
      return;
    }

    if (tab === 'timeline') {
      const tl = state.drawer.timeline;
      if (tl?.error) {
        body.innerHTML = `<div class="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200">${esc(tl.error)}</div>`;
        return;
      }
      if (!Array.isArray(tl)) {
        body.innerHTML = '<p class="text-slate-400">Cargando timeline forense...</p>';
        return;
      }
      if (tl.length === 0) {
        body.innerHTML = '<p class="text-slate-400">No hay eventos registrados para este usuario.</p>';
        return;
      }
      body.innerHTML = `<div class="space-y-2">${tl.map((ev) => `
        <div class="p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
          <div class="flex items-center justify-between gap-2">
            <span class="font-bold font-mono text-cyan-300">${esc(ev.action || ev.event_type || 'EVENT')}</span>
            <span class="text-[10px] font-mono text-slate-400">${esc(fmtDate(ev.created_at || ev.ts_ms))}</span>
          </div>
          <p class="text-[11px] text-slate-300 font-mono">Actor: ${esc(ev.actor_type || 'system')}:${esc(ev.actor_id || '—')}</p>
          ${ev.detail ? `<pre class="text-[10px] text-slate-400 bg-slate-950 p-2 rounded border border-slate-800 overflow-x-auto">${esc(typeof ev.detail === 'string' ? ev.detail : JSON.stringify(ev.detail))}</pre>` : ''}
        </div>
      `).join('')}</div>`;
    }
  }

  async function submitDrawerQuota(e) {
    e.preventDefault();
    const u = state.drawer.user;
    if (!u) return;
    const payload = {};
    const deltaRaw = ($('drawerDeltaDays')?.value || '').trim();
    const exactRaw = ($('drawerExactExpires')?.value || '').trim();
    const origIso = toIsoLocalInput(u.expires_at);

    if (deltaRaw) {
      const d = Number(deltaRaw);
      if (!Number.isFinite(d) || d < -365 || d > 365 || d === 0) {
        toast('delta_days debe estar entre -365 y +365 (y distinto de 0).', 'warning');
        return;
      }
      payload.delta_days = d;
    } else if (exactRaw && exactRaw !== origIso) {
      const parsed = Date.parse(`${exactRaw}:00.000Z`);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        toast('Fecha UTC inválida.', 'warning');
        return;
      }
      payload.expires_at = parsed;
      if ($('drawerConfirmLargeDelta')?.checked) payload.confirm_large_delta = true;
    }

    const quotaGb = Number($('drawerQuotaGb')?.value);
    if (Number.isFinite(quotaGb) && quotaGb >= 0) {
      const qb = Math.round(quotaGb * 1073741824);
      if (qb !== Number(u.quota_bytes || 0)) payload.quota_bytes = qb;
    }
    const maxConn = Number($('drawerMaxConn')?.value);
    if (Number.isInteger(maxConn) && maxConn >= 1 && maxConn <= 50 && maxConn !== Number(u.max_connections ?? 1)) {
      payload.max_connections = maxConn;
    }

    if (Object.keys(payload).length === 0) {
      toast('No hay cambios por guardar.', 'info');
      return;
    }

    try {
      await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}`, 'PATCH', payload);
      toast('Vencimiento / Cuota actualizados.', 'success');
      await loadUsers();
    } catch (err) {
      if (String(err.message).includes('confirm_large_delta')) {
        $('drawerConfirmLargeWrap')?.classList.remove('hidden');
      }
      toast(err.message, 'error');
    }
  }

  async function submitDrawerCrm(e) {
    e.preventDefault();
    const u = state.drawer.user;
    if (!u) return;
    const rawTags = ($('drawerCrmTags')?.value || '');
    const tags = rawTags.split(',').map((t) => t.trim()).filter(Boolean).slice(0, 20);
    const payload = {
      alias: ($('drawerCrmAlias')?.value || '').trim() || null,
      whatsapp: ($('drawerCrmWhatsapp')?.value || '').trim(),
      tags,
      subscription_id: ($('drawerCrmSubId')?.value || '').trim() || null,
      admin_notes: ($('drawerCrmAdminNotes')?.value || '').trim() || null,
      reseller_notes: ($('drawerCrmResellerNotes')?.value || '').trim() || null
    };
    try {
      await apiUserCall(`/api/admin/auspex/users/${encodeURIComponent(u.user_id)}`, 'PATCH', payload);
      toast('Datos CRM guardados.', 'success');
      await loadUsers();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // ========================================================
  // INICIALIZACION Y EVENTOS DELEGADOS
  // ========================================================
  function bindEvents() {
    if (state.initialized) return;
    state.initialized = true;

    $('auspexUserSearchInput')?.addEventListener('input', scheduleSearch);
    $('auspexUserResellerFilter')?.addEventListener('input', scheduleSearch);
    $('auspexUserTagFilter')?.addEventListener('input', scheduleSearch);

    ['auspexUserTierFilter', 'auspexUserStatusFilter', 'auspexUserAuthModeFilter', 'auspexUserOnlineOnlyFilter'].forEach((id) => {
      $(id)?.addEventListener('change', () => {
        state.page = 1;
        loadUsers();
      });
    });

    $('auspexUsersLimitSelect')?.addEventListener('change', (e) => {
      state.limit = Number(e.target.value) || 25;
      state.page = 1;
      loadUsers();
    });

    $('btnUsersPrevPage')?.addEventListener('click', () => {
      if (state.page > 1) {
        state.page -= 1;
        loadUsers();
      }
    });
    $('btnUsersNextPage')?.addEventListener('click', () => {
      if (state.page < state.totalPages) {
        state.page += 1;
        loadUsers();
      }
    });

    $('btnUsersResetFilters')?.addEventListener('click', resetFilters);
    $('btnUsersRefresh')?.addEventListener('click', loadUsers);
    $('btnUsersExportCsv')?.addEventListener('click', exportCsv);
    $('btnUsersClearSelection')?.addEventListener('click', () => {
      state.selectedIds.clear();
      renderTable();
    });

    $('auspexUsersSelectAll')?.addEventListener('change', (e) => {
      const checked = Boolean(e.target.checked);
      for (const u of state.users) {
        const uid = String(u.user_id || u.id || u.username || u.hwid || '');
        if (!uid) continue;
        if (checked) state.selectedIds.add(uid);
        else state.selectedIds.delete(uid);
      }
      renderTable();
    });

    $('btnUsersModalCloseX')?.addEventListener('click', closeModal);
    $('btnUsersModalCancel')?.addEventListener('click', closeModal);
    $('btnUsersModalSubmit')?.addEventListener('click', submitCurrentModal);
    $('btnUserDrawerClose')?.addEventListener('click', closeDrawer);
    $('userDrawerBackdrop')?.addEventListener('click', closeDrawer);
    $('btnUserDrawerRefresh')?.addEventListener('click', () => refreshDrawerData(true));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeRowMenu();
        if (!$('usersActionModal')?.classList.contains('hidden')) closeModal();
        else if (state.drawer.open) closeDrawer();
      }
    });

    document.addEventListener('click', (e) => {
      const kpiBtn = e.target.closest('[data-users-kpi]');
      if (kpiBtn) {
        applyKpi(kpiBtn.getAttribute('data-users-kpi'));
        return;
      }

      const batchBtn = e.target.closest('[data-users-batch]');
      if (batchBtn) {
        promptBatchAction(batchBtn.getAttribute('data-users-batch'));
        return;
      }

      const menuBtn = e.target.closest('[data-users-menu]');
      if (menuBtn) {
        e.stopPropagation();
        openRowMenu(menuBtn.getAttribute('data-users-menu'), menuBtn);
        return;
      }

      const menuActionBtn = e.target.closest('[data-row-menu-action]');
      if (menuActionBtn) {
        const uid = menuActionBtn.getAttribute('data-user-id');
        const action = menuActionBtn.getAttribute('data-row-menu-action');
        closeRowMenu();
        dispatchUserAction(action, state.usersById.get(uid));
        return;
      }

      if (!e.target.closest('#usersRowMenuPopover')) {
        closeRowMenu();
      }

      const openBtn = e.target.closest('[data-users-open]');
      if (openBtn) {
        openDrawer(openBtn.getAttribute('data-users-open'));
        return;
      }

      const tabBtn = e.target.closest('[data-drawer-tab]');
      if (tabBtn) {
        setDrawerTab(tabBtn.getAttribute('data-drawer-tab'));
        return;
      }

      const drawerActionBtn = e.target.closest('[data-drawer-action]');
      if (drawerActionBtn && state.drawer.user) {
        dispatchUserAction(drawerActionBtn.getAttribute('data-drawer-action'), state.drawer.user);
        return;
      }

      if (e.target.closest('#btnDrawerReloadLive') && state.drawer.userId) {
        loadDrawerLive(state.drawer.userId);
        return;
      }

      const kickSessBtn = e.target.closest('[data-kick-session-pid]');
      if (kickSessBtn && state.drawer.user) {
        promptKickUser(state.drawer.user, {
          serverId: kickSessBtn.getAttribute('data-kick-session-server') || null,
          pid: Number(kickSessBtn.getAttribute('data-kick-session-pid')) || null
        });
      }
    });

    document.addEventListener('change', (e) => {
      const selCb = e.target.closest('[data-user-select]');
      if (!selCb) return;
      const uid = selCb.getAttribute('data-user-select');
      if (!uid) return;
      if (selCb.checked) state.selectedIds.add(uid);
      else state.selectedIds.delete(uid);
      updateBatchBar();
    });

    document.addEventListener('submit', (e) => {
      if (e.target?.id === 'drawerQuotaForm') submitDrawerQuota(e);
      else if (e.target?.id === 'drawerCrmForm') submitDrawerCrm(e);
    });
  }

  bindEvents();

  window.UsersUI = {
    loadUsers,
    scheduleSearch,
    openDrawer,
    closeDrawer,
    openModal,
    closeModal,
    copyTextSafe
  };
})();
