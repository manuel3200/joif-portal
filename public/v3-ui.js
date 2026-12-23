(function (global) {
  'use strict';

  const state = {
    fx: null,
    tiers: [],
    readOnlyImpersonation: false,
    impersonatedReseller: null,
    logoBase64: '',
    activeQuote: null,
    catalog: {
      loaded: false,
      loading: false,
      error: '',
      servers: [],
      methods: [],
      lastMode: ''
    },
    dropdowns: {
      countries: null,
      methods: null
    },
    previewNodes: [
      {
        id: 'default',
        name: 'Nodo demo (ar1.joif.net)',
        direct_host: 'ar1.joif.net',
        cloudfront_host: 'd123abc.cloudfront.net',
        cloudflare_host: 'cf-ar1.joif.net',
        ws_path: '/ws-joif'
      }
    ]
  };

  function createEl(tag, attrs, text) {
    const el = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === 'className') el.className = v;
        else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v === true ? '' : String(v));
      });
    }
    if (text !== undefined) el.textContent = String(text);
    return el;
  }

  function showToast(message, type) {
    const container = document.getElementById('adminToastContainer');
    if (!container) return;
    const tone = type === 'error'
      ? 'bg-rose-950/95 border-rose-500/40 text-rose-100'
      : type === 'warning'
        ? 'bg-amber-950/95 border-amber-500/40 text-amber-100'
        : 'bg-emerald-950/95 border-emerald-500/40 text-emerald-100';
    const toast = createEl('div', {
      className: `pointer-events-auto rounded-xl px-4 py-3 border shadow-2xl text-xs font-semibold transition ${tone}`
    }, message);
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  function getCsrfToken() {
    if (typeof global.getAdminCsrfToken === 'function') return global.getAdminCsrfToken();
    const m = document.cookie.match(/(?:^|;\s*)joif_csrf=([^;]+)/);
    if (!m) return '';
    try {
      return decodeURIComponent(m[1]);
    } catch {
      return m[1];
    }
  }

  async function fetchJson(url, opts) {
    const method = String((opts && opts.method) || 'GET').toUpperCase();
    const isMutating = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
    const headers = { ...(opts && opts.headers ? opts.headers : {}) };
    if (isMutating && !headers['X-CSRF-Token'] && !headers['x-csrf-token']) {
      const csrfToken = getCsrfToken();
      if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
    }
    if (opts && opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, { credentials: 'same-origin', ...opts, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function applyI18n() {
    if (!global.JoifI18n) return;
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = global.JoifI18n.t(key);
    });
  }

  function updateFxDisplay(fx) {
    if (fx) state.fx = fx;
    const rateEl = document.getElementById('v3-fx-rate-text');
    if (!rateEl || !state.fx || !global.JoifI18n) return;
    const hhmm = global.JoifI18n.formatArgentinaTime(state.fx.updated_at_ms || Date.now());
    const rateVal = Number(state.fx.rate_ars_per_usdt || 0);
    const cur = global.JoifI18n.getCurrency();
    const srcLabel = state.fx.is_manual ? 'Manual' : (state.fx.source || 'Binance');
    const spreadTxt = state.fx.spread_pct ? ` +${Number(state.fx.spread_pct)}%` : '';
    rateEl.textContent = cur === 'USDT'
      ? `1 USDT ≈ $${rateVal.toLocaleString('es-AR')} ARS · ${srcLabel}${spreadTxt} (${hhmm})`
      : `1 USDT = $${rateVal.toLocaleString('es-AR')} ARS · ${srcLabel}${spreadTxt} (${hhmm})`;
    refreshTierPriceHints();
  }

  function openFxModal() {
    const modal = document.getElementById('v3-fx-override-modal');
    if (!modal) return;
    const manualInput = document.getElementById('v3-fx-manual-input');
    const spreadInput = document.getElementById('v3-fx-spread-input');
    if (manualInput) manualInput.value = state.fx && state.fx.is_manual ? String(state.fx.rate_ars_per_usdt || '') : '';
    if (spreadInput) spreadInput.value = state.fx && state.fx.spread_pct !== undefined ? String(state.fx.spread_pct) : '0';
    modal.classList.remove('hidden');
  }

  function closeFxModal() {
    const modal = document.getElementById('v3-fx-override-modal');
    if (modal) modal.classList.add('hidden');
  }

  function renderFxBar() {
    const bar = document.getElementById('v3-fx-bar');
    if (!bar) return;
    const curBtn = document.getElementById('v3-currency-toggle');
    const langBtn = document.getElementById('v3-lang-toggle');
    const refreshBtn = document.getElementById('v3-fx-refresh-btn');
    const overrideBtn = document.getElementById('v3-fx-override-btn');

    if (curBtn && global.JoifI18n && !curBtn.dataset.v3Bound) {
      curBtn.dataset.v3Bound = '1';
      curBtn.textContent = global.JoifI18n.getCurrency() === 'ARS' ? '🇦🇷 ARS' : '💵 USDT';
      curBtn.addEventListener('click', () => {
        const next = global.JoifI18n.getCurrency() === 'ARS' ? 'USDT' : 'ARS';
        global.JoifI18n.setCurrency(next);
        curBtn.textContent = next === 'ARS' ? '🇦🇷 ARS' : '💵 USDT';
        updateFxDisplay();
        refreshTierPriceHints();
      });
    }

    if (langBtn && global.JoifI18n && !langBtn.dataset.v3Bound) {
      langBtn.dataset.v3Bound = '1';
      langBtn.textContent = global.JoifI18n.getLang() === 'es' ? '🇪🇸 ES' : '🇺🇸 EN';
      langBtn.addEventListener('click', () => {
        const next = global.JoifI18n.getLang() === 'es' ? 'en' : 'es';
        global.JoifI18n.setLang(next);
        langBtn.textContent = next === 'es' ? '🇪🇸 ES' : '🇺🇸 EN';
        applyI18n();
      });
    }

    if (refreshBtn && !refreshBtn.dataset.v3Bound) {
      refreshBtn.dataset.v3Bound = '1';
      refreshBtn.addEventListener('click', async () => {
        if (state.readOnlyImpersonation) {
          showToast(global.JoifI18n ? global.JoifI18n.t('read_only_blocked') : 'Solo lectura', 'warning');
          return;
        }
        refreshBtn.disabled = true;
        try {
          const fx = await fetchJson('/api/admin/fx/refresh', { method: 'POST' });
          updateFxDisplay(fx);
          showToast('Tasa FX actualizada desde Binance.', 'success');
        } catch (err) {
          showToast(err.message || 'No se pudo actualizar FX.', 'error');
        } finally {
          refreshBtn.disabled = false;
        }
      });
    }

    if (overrideBtn && !overrideBtn.dataset.v3Bound) {
      overrideBtn.dataset.v3Bound = '1';
      overrideBtn.addEventListener('click', () => {
        if (state.readOnlyImpersonation) {
          showToast(global.JoifI18n ? global.JoifI18n.t('read_only_blocked') : 'Solo lectura', 'warning');
          return;
        }
        openFxModal();
      });
    }

    const modalClose = document.getElementById('v3-fx-modal-close');
    const modalCancel = document.getElementById('v3-fx-modal-cancel');
    const clearBtn = document.getElementById('v3-fx-clear-override-btn');
    const fxForm = document.getElementById('v3-fx-override-form');

    if (modalClose && !modalClose.dataset.v3Bound) {
      modalClose.dataset.v3Bound = '1';
      modalClose.addEventListener('click', closeFxModal);
    }
    if (modalCancel && !modalCancel.dataset.v3Bound) {
      modalCancel.dataset.v3Bound = '1';
      modalCancel.addEventListener('click', closeFxModal);
    }
    if (clearBtn && !clearBtn.dataset.v3Bound) {
      clearBtn.dataset.v3Bound = '1';
      clearBtn.addEventListener('click', async () => {
        try {
          const spreadPct = Number(document.getElementById('v3-fx-spread-input')?.value || 0);
          const fx = await fetchJson('/api/admin/fx/override', {
            method: 'PUT',
            body: JSON.stringify({ manual_override_ars: null, spread_pct: spreadPct })
          });
          updateFxDisplay(fx);
          closeFxModal();
          showToast('Override eliminado: usando tasa automática Binance.', 'success');
        } catch (err) {
          showToast(err.message || 'Error al limpiar override.', 'error');
        }
      });
    }
    if (fxForm && !fxForm.dataset.v3Bound) {
      fxForm.dataset.v3Bound = '1';
      fxForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const manualRaw = document.getElementById('v3-fx-manual-input')?.value.trim();
        const spreadPct = Number(document.getElementById('v3-fx-spread-input')?.value || 0);
        const manualOverrideArs = manualRaw ? Number(manualRaw) : null;
        try {
          const fx = await fetchJson('/api/admin/fx/override', {
            method: 'PUT',
            body: JSON.stringify({ manual_override_ars: manualOverrideArs, spread_pct: spreadPct })
          });
          updateFxDisplay(fx);
          closeFxModal();
          showToast('Cotización FX guardada.', 'success');
        } catch (err) {
          showToast(err.message || 'Error al guardar override FX.', 'error');
        }
      });
    }

    fetchJson('/api/fx/rate')
      .then((fx) => updateFxDisplay(fx))
      .catch(() => {});
  }

  // --- Impersonación solo lectura ---
  function setImpersonationMode(reseller) {
    state.readOnlyImpersonation = Boolean(reseller);
    state.impersonatedReseller = reseller || null;
    const banner = document.getElementById('v3-impersonate-banner');
    const text = document.getElementById('v3-impersonate-text');
    document.body.classList.toggle('v3-readonly-mode', state.readOnlyImpersonation);

    if (banner) {
      if (reseller) {
        banner.classList.remove('hidden');
        banner.classList.add('flex');
      } else {
        banner.classList.add('hidden');
        banner.classList.remove('flex');
      }
    }
    if (text && reseller) {
      const label = global.JoifI18n ? global.JoifI18n.t('support_banner') : 'Modo soporte solo lectura viendo a';
      const who = reseller.display_name || reseller.username || reseller.auspex_reseller_id || 'revendedor';
      text.textContent = `${label}: ${who} (solo lectura)`;
    }

    document.querySelectorAll('[data-v3-write="true"]').forEach((btn) => {
      btn.disabled = state.readOnlyImpersonation;
      btn.classList.toggle('opacity-50', state.readOnlyImpersonation);
      btn.classList.toggle('cursor-not-allowed', state.readOnlyImpersonation);
    });
  }

  function bindImpersonationControls() {
    const startBtn = document.getElementById('v3-impersonate-start-btn');
    const exitBtn = document.getElementById('v3-impersonate-exit');

    if (startBtn && !startBtn.dataset.v3Bound) {
      startBtn.dataset.v3Bound = '1';
      startBtn.addEventListener('click', async () => {
        const resellerId = document.getElementById('v3-override-reseller-id')?.value.trim();
        if (!resellerId) {
          showToast('Ingresa un auspex_reseller_id o usuario.', 'warning');
          return;
        }
        try {
          const data = await fetchJson(`/api/admin/v3/impersonate/${encodeURIComponent(resellerId)}`, {
            method: 'POST'
          });
          setImpersonationMode(data.reseller || { auspex_reseller_id: resellerId });
          showToast('Vista soporte solo lectura activada.', 'info');
        } catch (err) {
          showToast(err.message || 'No se pudo iniciar vista de soporte.', 'error');
        }
      });
    }

    if (exitBtn && !exitBtn.dataset.v3Bound) {
      exitBtn.dataset.v3Bound = '1';
      exitBtn.addEventListener('click', () => {
        setImpersonationMode(null);
        showToast('Saliste del modo soporte solo lectura.', 'success');
      });
    }
  }

  // --- Banner Preview Aislado ---
  const ALLOWED_BANNER_TAGS = new Set([
    'div', 'h1', 'h2', 'h3', 'h4', 'p', 'span', 'b', 'strong', 'small', 'br', 'a', 'font'
  ]);
  const DANGEROUS_BANNER_BLOCK_RE =
    /<(script|style|iframe|svg|math|object|embed|applet|template|textarea|title|noscript|noembed)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;
  const DANGEROUS_BANNER_OPEN_RE =
    /<\/?(script|style|iframe|svg|math|object|embed|applet|template|textarea|title|noscript|noembed)\b[^>]*>?/gi;
  const BANNER_ATTR_RE =
    /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  const SAFE_BANNER_COLOR_RE = /^(?:#[0-9a-f]{3}|#[0-9a-f]{6}|#[0-9a-f]{8}|[a-z]{3,20})$/i;
  const FORBIDDEN_BANNER_STYLE_RE =
    /(?:expression\s*\(|url\s*\(|javascript\s*:|vbscript\s*:|data\s*:|@import|-moz-binding|behavior\s*:|binding\s*:)/i;

  function sanitizeBannerHtmlLocal(raw) {
    if (raw === null || raw === undefined) return '';
    let html = String(raw)
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
      .trim()
      .slice(0, 4096);
    if (!html) return '';

    for (let pass = 0; pass < 4; pass++) {
      const prev = html;
      html = html
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<!--[\s\S]*$/g, '')
        .replace(DANGEROUS_BANNER_BLOCK_RE, '')
        .replace(DANGEROUS_BANNER_OPEN_RE, '');

      html = html.replace(/<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>/g, (_m, slash, rawTag, rawAttrs) => {
        const tag = rawTag.toLowerCase();
        if (!ALLOWED_BANNER_TAGS.has(tag)) return '';
        if (slash === '/') return tag === 'br' ? '' : `</${tag}>`;
        if (tag === 'br') return '<br>';

        const safeAttrs = [];
        const seen = new Set();
        BANNER_ATTR_RE.lastIndex = 0;
        let match;
        while ((match = BANNER_ATTR_RE.exec(rawAttrs || '')) !== null) {
          const name = match[1].toLowerCase();
          if (seen.has(name) || name.startsWith('on') || name === 'src' || name === 'srcdoc') continue;
          const val = match[2] ?? match[3] ?? match[4] ?? '';

          if (name === 'style') {
            const safeStyle = String(val)
              .replace(/\/\*[\s\S]*?\*\//g, '')
              .replace(/["'<>\\]/g, '')
              .replace(/\s+/g, ' ')
              .trim()
              .slice(0, 512);
            if (safeStyle && !FORBIDDEN_BANNER_STYLE_RE.test(safeStyle)) {
              seen.add('style');
              safeAttrs.push(`style="${safeStyle}"`);
            }
          } else if (tag === 'a' && name === 'href') {
            const trimmedHref = String(val).trim();
            if (/^https:\/\//i.test(trimmedHref) && !/[\s"'<>`\\]/.test(trimmedHref)) {
              try {
                const parsed = new URL(trimmedHref);
                if (parsed.protocol === 'https:' && parsed.hostname) {
                  seen.add('href');
                  safeAttrs.push(`href="${parsed.toString().slice(0, 512)}"`);
                }
              } catch {}
            }
          } else if (tag === 'font' && name === 'color') {
            const c = String(val).trim();
            if (SAFE_BANNER_COLOR_RE.test(c)) {
              seen.add('color');
              safeAttrs.push(`color="${c}"`);
            }
          }
        }
        return safeAttrs.length > 0 ? `<${tag} ${safeAttrs.join(' ')}>` : `<${tag}>`;
      });

      if (html === prev) break;
    }
    return html.replace(/<[a-zA-Z/][^>]*$/g, '').trim();
  }

  function sanitizeBannerHtml(raw) {
    if (typeof global.sanitizeBannerHtmlClient === 'function') {
      return global.sanitizeBannerHtmlClient(raw);
    }
    return sanitizeBannerHtmlLocal(raw);
  }

  function bindBannerPreview() {
    const input = document.getElementById('v3-banner-html-input');
    const frame = document.getElementById('v3-banner-preview-frame');
    if (!input || !frame || input.dataset.v3Bound) return;
    input.dataset.v3Bound = '1';
    frame.setAttribute('sandbox', '');
    const update = () => {
      const cleanHtml = sanitizeBannerHtml(input.value);
      frame.srcdoc = cleanHtml || '<p style="color:#94a3b8;font-family:sans-serif;font-size:12px;padding:12px;">Vista previa de banner (sandbox aislado)</p>';
    };
    input.addEventListener('input', update);
    update();
  }

  // --- Macros & Preview Universal Payloads ---
  function insertMacro(textareaId, macro) {
    const el = document.getElementById(textareaId);
    if (!el) return;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? el.value.length;
    el.value = el.value.slice(0, start) + macro + el.value.slice(end);
    el.focus();
    const pos = start + macro.length;
    el.setSelectionRange(pos, pos);
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function resolveUniversalPayloadPreview(template, node, bugHost) {
    const hostVal = bugHost || node?.direct_host || node?.host || '';
    return String(template || '')
      .replace(/\[host\]/g, hostVal)
      .replace(/\[path\]/g, node?.ws_path || '/')
      .replace(/\[cloudfront\]/g, node?.cloudfront_host || '')
      .replace(/\[cloudflare\]/g, node?.cloudflare_host || '')
      .replace(/\[server_host\]/g, node?.direct_host || node?.host || '')
      .replace(/\[crlf\]/g, '\r\n')
      .replace(/\[split\]/g, '\n---SPLIT---\n')
      .replace(/\[delay_split\]/g, '\n---DELAY_SPLIT---\n');
  }

  function populatePreviewNodes(nodes) {
    const select = document.getElementById('methodPayloadPreviewNode');
    if (!select) return;
    const cleanNodes = Array.isArray(nodes) && nodes.length
      ? nodes.map((n, idx) => ({
        id: n.id || `node_${idx}`,
        name: n.name || n.direct_host || n.host || `Nodo ${idx + 1}`,
        direct_host: n.direct_host || n.host || n.server || '',
        cloudfront_host: n.cloudfront_host || n.sni || '',
        cloudflare_host: n.cloudflare_host || '',
        ws_path: n.ws_path || '/'
      }))
      : state.previewNodes;
    state.previewNodes = cleanNodes;
    select.textContent = '';
    cleanNodes.forEach((n) => {
      const opt = createEl('option', { value: n.id }, `${n.name} (${n.direct_host || n.cloudfront_host || 'sin host'})`);
      select.appendChild(opt);
    });
  }

  function updateMethodPayloadPreview() {
    const ta = document.getElementById('methodEditPayload');
    const pre = document.getElementById('methodPayloadResolvedPreview');
    const select = document.getElementById('methodPayloadPreviewNode');
    const bugInput = document.getElementById('methodEditBugHost');
    if (!ta || !pre) return;
    const nodeId = select ? select.value : '';
    const node = state.previewNodes.find((n) => n.id === nodeId) || state.previewNodes[0] || {};
    const resolved = resolveUniversalPayloadPreview(ta.value, node, bugInput ? bugInput.value.trim() : '');
    pre.textContent = resolved || 'Escribe un payload para ver cómo se resuelve por nodo.';
  }

  function bindMethodUniversalMacros() {
    document.querySelectorAll('[data-v3-macro]').forEach((btn) => {
      if (btn.dataset.v3Bound) return;
      btn.dataset.v3Bound = '1';
      btn.addEventListener('click', () => {
        insertMacro('methodEditPayload', btn.getAttribute('data-v3-macro') || '');
        updateMethodPayloadPreview();
      });
    });
    const ta = document.getElementById('methodEditPayload');
    const select = document.getElementById('methodPayloadPreviewNode');
    const bugInput = document.getElementById('methodEditBugHost');
    if (ta && !ta.dataset.v3PreviewBound) {
      ta.dataset.v3PreviewBound = '1';
      ta.addEventListener('input', updateMethodPayloadPreview);
    }
    if (select && !select.dataset.v3PreviewBound) {
      select.dataset.v3PreviewBound = '1';
      select.addEventListener('change', updateMethodPayloadPreview);
    }
    if (bugInput && !bugInput.dataset.v3PreviewBound) {
      bugInput.dataset.v3PreviewBound = '1';
      bugInput.addEventListener('input', updateMethodPayloadPreview);
    }
    updateMethodPayloadPreview();
  }

  // --- Theme Studio Propuesta 2 (snake_case) ---
  function readThemeFromForm() {
    return {
      app_name: document.getElementById('v3-theme-app-name')?.value.trim() || 'Mi VPN Pro',
      primary_color: document.getElementById('v3-theme-primary-color')?.value || '#00D4FF',
      secondary_color: document.getElementById('v3-theme-secondary-color')?.value || '#0A1628',
      background_color: document.getElementById('v3-theme-background-color')?.value || '#050B18',
      surface_color: document.getElementById('v3-theme-surface-color')?.value || '#0F1A2E',
      text_color: document.getElementById('v3-theme-text-color')?.value || '#F8FAFC',
      accent_color: document.getElementById('v3-theme-accent-color')?.value || '#10B981',
      support_url: document.getElementById('v3-theme-support-url')?.value.trim() || '',
      telegram_url: document.getElementById('v3-theme-telegram-url')?.value.trim() || '',
      website_url: document.getElementById('v3-theme-website-url')?.value.trim() || ''
    };
  }

  function renderThemeStudioPreview(theme) {
    const preview = document.getElementById('v3-theme-studio-preview');
    if (!preview) return;
    const t = theme || readThemeFromForm();
    const primary = t.primary_color || t.primaryColor || '#00D4FF';
    const secondary = t.secondary_color || '#0A1628';
    const bg = t.background_color || t.bgColor || '#050B18';
    const surface = t.surface_color || '#0F1A2E';
    const textCol = t.text_color || '#F8FAFC';
    const accent = t.accent_color || '#10B981';
    const appName = t.app_name || 'Mi VPN Pro';

    preview.style.backgroundColor = bg;
    preview.style.color = textCol;
    preview.style.borderColor = surface;
    preview.textContent = '';

    // Top bar: app_name + [Activar VIP] [Logs]
    const header = createEl('div', { className: 'flex items-center justify-between gap-2 mb-4' });
    header.appendChild(createEl('span', { className: 'font-extrabold text-xs truncate' }, appName));
    const chips = createEl('div', { className: 'flex items-center gap-1.5' });
    const vipChip = createEl('span', { className: 'px-2 py-1 rounded-lg text-[10px] font-bold' }, 'Activar VIP');
    vipChip.style.backgroundColor = surface;
    vipChip.style.color = accent;
    const logsChip = createEl('span', { className: 'px-2 py-1 rounded-lg text-[10px] font-semibold' }, 'Logs');
    logsChip.style.backgroundColor = secondary;
    logsChip.style.color = textCol;
    chips.appendChild(vipChip);
    if (!t || t.showLogsButton !== false) chips.appendChild(logsChip);
    header.appendChild(chips);
    preview.appendChild(header);

    // Optional in_app_notice preview
    const noticeEnabled = document.getElementById('v3-notice-enabled')?.checked;
    const noticeTitle = document.getElementById('v3-notice-title')?.value.trim();
    if (noticeEnabled && noticeTitle) {
      const noticeBox = createEl('div', { className: 'rounded-lg px-2.5 py-1.5 mb-3 text-[10px] border' }, noticeTitle);
      noticeBox.style.backgroundColor = surface;
      noticeBox.style.borderColor = accent;
      preview.appendChild(noticeBox);
    }

    // Center octagonal connect button with double aura (Propuesta 2)
    const auraOuter = createEl('div', { className: 'v3-octagon-aura-outer' });
    auraOuter.style.setProperty('--v3-primary', primary);
    auraOuter.style.setProperty('--v3-accent', accent);
    const auraInner = createEl('div', { className: 'v3-octagon-aura-inner' });
    const octBtn = createEl('button', { type: 'button', className: 'v3-octagon-btn' }, 'CONECTAR');
    octBtn.style.backgroundColor = primary;
    octBtn.style.color = bg;
    auraInner.appendChild(octBtn);
    auraOuter.appendChild(auraInner);
    preview.appendChild(auraOuter);

    // Dock 4 tabs: Túnel · Servidores · WiFi · Menú
    const dock = createEl('div', { className: 'grid grid-cols-4 gap-1 text-[10px] text-center pt-3 mt-4 border-t' });
    dock.style.borderColor = surface;
    ['Túnel', 'Servidores', 'WiFi', 'Menú'].forEach((label, idx) => {
      const item = createEl('span', { className: idx === 0 ? 'font-bold' : 'opacity-70' }, label);
      if (idx === 0) item.style.color = primary;
      dock.appendChild(item);
    });
    preview.appendChild(dock);
  }

  function refreshTierPriceHints() {
    const tbody = document.getElementById('v3-tiers-tbody');
    if (!tbody || !global.JoifI18n) return;
    tbody.querySelectorAll('[data-tier-price-ars]').forEach((input) => {
      const hint = input.parentElement?.querySelector('.v3-tier-currency-hint');
      if (hint) {
        const rate = state.fx ? state.fx.rate_ars_per_usdt : 0;
        hint.textContent = global.JoifI18n.formatMoney(input.value, rate);
      }
    });
  }

  // --- Admin V3 Loaders & Handlers ---
  async function loadAdminTiers() {
    const tbody = document.getElementById('v3-tiers-tbody');
    if (!tbody) return;
    try {
      const data = await fetchJson('/api/admin/v3/tiers');
      const tiers = data.tiers || [];
      state.tiers = tiers;
      tbody.textContent = '';
      if (!tiers.length) {
        const tr = createEl('tr');
        tr.appendChild(createEl('td', { colspan: '9', className: 'py-4 text-center text-slate-500' }, 'Sin planes registrados.'));
        tbody.appendChild(tr);
        return;
      }
      tiers.forEach((tier) => {
        const tr = createEl('tr', {
          className: 'hover:bg-slate-900/50',
          'data-tier-row': tier.tier_code
        });
        tr.appendChild(createEl('td', { className: 'py-2 pr-2 font-mono font-bold text-amber-300' }, tier.tier_code));

        const priceTd = createEl('td', { className: 'py-2 pr-2' });
        const priceIn = createEl('input', {
          type: 'number',
          value: String(tier.price_ars ?? 0),
          min: '0',
          'data-tier-price-ars': tier.tier_code,
          'data-tier-field': 'price_ars',
          className: 'v3-tier-input-price bg-slate-900 border border-slate-700 rounded-lg px-2 py-1 text-white font-mono text-[11px]'
        });
        const hint = createEl('div', { className: 'v3-tier-currency-hint text-[10px] text-emerald-400 mt-0.5' });
        priceIn.addEventListener('input', refreshTierPriceHints);
        priceTd.appendChild(priceIn);
        priceTd.appendChild(hint);
        tr.appendChild(priceTd);

        const mkNum = (val, widthClass, field) => createEl('input', {
          type: 'number',
          value: String(val ?? 0),
          min: '0',
          'data-tier-field': field,
          className: `${widthClass} bg-slate-900 border border-slate-700 rounded-lg px-2 py-1 text-white font-mono text-[11px]`
        });
        const seatsIn = mkNum(tier.included_seats, 'v3-tier-input-num', 'included_seats');
        const buildsIn = mkNum(tier.build_quota ?? tier.builds_per_month ?? 0, 'v3-tier-input-num', 'builds_per_month');
        const extraIn = mkNum(tier.extra_build_jcr ?? 2, 'v3-tier-input-num', 'extra_build_jcr');
        extraIn.step = '0.1';
        const trialsIn = mkNum(tier.daily_trials ?? tier.daily_trial_limit ?? 5, 'v3-tier-input-num', 'daily_trial_limit');
        const d3In = mkNum(tier.discount_3m_pct ?? 0, 'v3-tier-input-pct', 'discount_3m_pct');
        const d6In = mkNum(tier.discount_6m_pct ?? 0, 'v3-tier-input-pct', 'discount_6m_pct');

        const tdSeats = createEl('td', { className: 'py-2 pr-2' }); tdSeats.appendChild(seatsIn); tr.appendChild(tdSeats);
        const tdBuilds = createEl('td', { className: 'py-2 pr-2' }); tdBuilds.appendChild(buildsIn); tr.appendChild(tdBuilds);
        const tdExtra = createEl('td', { className: 'py-2 pr-2' }); tdExtra.appendChild(extraIn); tr.appendChild(tdExtra);
        const tdTrials = createEl('td', { className: 'py-2 pr-2' }); tdTrials.appendChild(trialsIn); tr.appendChild(tdTrials);

        const tdDisc = createEl('td', { className: 'py-2 pr-2' });
        const discWrap = createEl('div', { className: 'flex items-center gap-1' });
        discWrap.appendChild(d3In);
        discWrap.appendChild(createEl('span', { className: 'text-slate-500' }, '/'));
        discWrap.appendChild(d6In);
        tdDisc.appendChild(discWrap);
        tr.appendChild(tdDisc);

        const powTd = createEl('td', { className: 'py-2 pr-2 text-center' });
        const powCb = createEl('input', {
          type: 'checkbox',
          'data-tier-field': 'powered_by_joif',
          className: 'w-4 h-4 accent-cyan-500'
        });
        powCb.checked = Boolean(tier.powered_by_joif);
        powTd.appendChild(powCb);
        tr.appendChild(powTd);

        const saveTd = createEl('td', { className: 'py-2 text-right' });
        const saveBtn = createEl('button', {
          type: 'button',
          'data-v3-write': 'true',
          className: 'px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[11px]'
        }, 'Guardar');
        saveBtn.addEventListener('click', async () => {
          try {
            await fetchJson(`/api/admin/v3/tiers/${encodeURIComponent(tier.tier_code)}`, {
              method: 'PUT',
              body: JSON.stringify({
                price_ars: Number(priceIn.value || 0),
                included_seats: Number(seatsIn.value || 0),
                builds_per_month: Number(buildsIn.value || 0),
                extra_build_jcr: Number(extraIn.value || 2),
                daily_trial_limit: Number(trialsIn.value || 0),
                discount_3m_pct: Number(d3In.value || 0),
                discount_6m_pct: Number(d6In.value || 0),
                show_powered_by_joif: powCb.checked
              })
            });
            showToast(`Plan ${tier.tier_code} actualizado.`, 'success');
          } catch (err) {
            showToast(err.message || `Error al guardar ${tier.tier_code}`, 'error');
          }
        });
        saveTd.appendChild(saveBtn);
        tr.appendChild(saveTd);
        tbody.appendChild(tr);
      });
      refreshTierPriceHints();
    } catch {
      tbody.textContent = '';
      const tr = createEl('tr');
      tr.appendChild(createEl('td', { colspan: '9', className: 'py-4 text-center text-slate-500' }, 'Requiere sesión admin para cargar planes V3.'));
      tbody.appendChild(tr);
    }
  }

  async function loadAdminCoupons() {
    const tbody = document.getElementById('v3-coupons-tbody');
    if (!tbody) return;
    try {
      const data = await fetchJson('/api/admin/v3/coupons');
      const coupons = data.coupons || [];
      tbody.textContent = '';
      if (!coupons.length) {
        const tr = createEl('tr');
        tr.appendChild(createEl('td', { colspan: '6', className: 'py-4 text-center text-slate-500' }, 'Sin cupones creados.'));
        tbody.appendChild(tr);
        return;
      }
      coupons.forEach((cpn) => {
        const tr = createEl('tr', { className: 'hover:bg-slate-900/50' });
        tr.appendChild(createEl('td', { className: 'py-2 pr-3 font-mono font-bold text-amber-300' }, cpn.code));
        tr.appendChild(createEl('td', { className: 'py-2 pr-3 text-slate-300' }, cpn.type));
        tr.appendChild(createEl('td', { className: 'py-2 pr-3 font-mono text-white' }, String(cpn.value)));
        tr.appendChild(createEl('td', { className: 'py-2 pr-3 font-mono text-slate-400' }, `${cpn.used_count ?? 0} / ${cpn.max_uses ?? 1}`));
        const active = Boolean(cpn.is_active);
        tr.appendChild(createEl('td', {
          className: `py-2 pr-3 font-bold ${active ? 'text-emerald-400' : 'text-rose-400'}`
        }, active ? 'Activo' : 'Inactivo'));
        const actionTd = createEl('td', { className: 'py-2 text-right' });
        const toggleBtn = createEl('button', {
          type: 'button',
          'data-v3-write': 'true',
          className: 'px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-bold text-slate-200'
        }, active ? 'Desactivar' : 'Activar');
        toggleBtn.addEventListener('click', async () => {
          try {
            await fetchJson(`/api/admin/v3/coupons/${encodeURIComponent(cpn.code)}`, {
              method: 'PATCH',
              body: JSON.stringify({ is_active: !active })
            });
            showToast(`Cupón ${cpn.code} ${active ? 'desactivado' : 'activado'}.`, 'success');
            loadAdminCoupons();
          } catch (err) {
            showToast(err.message || 'Error al actualizar cupón.', 'error');
          }
        });
        actionTd.appendChild(toggleBtn);
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      });
    } catch {
      tbody.textContent = '';
      const tr = createEl('tr');
      tr.appendChild(createEl('td', { colspan: '6', className: 'py-4 text-center text-slate-500' }, 'Requiere sesión admin para ver cupones.'));
      tbody.appendChild(tr);
    }
  }

  async function loadAdminRechargeConfig() {
    const form = document.getElementById('v3-recharge-config-form');
    if (!form) return;
    try {
      const data = await fetchJson('/api/admin/v3/recharge-config');
      const cfg = data.config || {};
      const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v || ''; };
      setVal('v3-rcg-cbu', cfg.recharge_cbu_alias);
      setVal('v3-rcg-bep20', cfg.recharge_usdt_bep20);
      setVal('v3-rcg-trc20', cfg.recharge_usdt_trc20);
      setVal('v3-rcg-qr-url', cfg.recharge_qr_url);
      setVal('v3-rcg-instructions', cfg.recharge_instructions);
      setVal('v3-rcg-android-ver', cfg.android_base_version);
    } catch {
      // Silencioso cuando no está logueado como admin
    }
  }

  function formatArgentinaDateTime(ms) {
    if (!ms) return '—';
    try {
      const d = new Date(Number(ms));
      const fmt = new Intl.DateTimeFormat('es-AR', {
        timeZone: 'America/Argentina/Buenos_Aires',
        day: '2-digit',
        month: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false
      });
      return `${fmt.format(d)} (UTC-3)`;
    } catch {
      if (global.JoifI18n && typeof global.JoifI18n.formatArgentinaTime === 'function') {
        return `${global.JoifI18n.formatArgentinaTime(ms)} (UTC-3)`;
      }
      return '—';
    }
  }

  function updateEmergencyBadge(enabled) {
    const badge = document.getElementById('v3-emg-status-badge');
    if (!badge) return;
    if (enabled) {
      badge.textContent = 'Activo';
      badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold border border-rose-500/40 bg-rose-500/20 text-rose-200';
    } else {
      badge.textContent = 'Desactivado';
      badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold border border-slate-700 bg-slate-800 text-slate-300';
    }
  }

  async function loadAdminEmergencyNotice() {
    const card = document.getElementById('v3-emergency-notice-card');
    if (!card) return;
    try {
      const data = await fetchJson('/api/admin/v3/emergency-notice');
      const n = data.notice || {};
      const enabledEl = document.getElementById('v3-emg-enabled');
      const scopeEl = document.getElementById('v3-emg-scope');
      const titleEl = document.getElementById('v3-emg-title');
      const bodyEl = document.getElementById('v3-emg-body');
      const ctaLabelEl = document.getElementById('v3-emg-cta-label');
      const ctaUrlEl = document.getElementById('v3-emg-cta-url');

      if (enabledEl) enabledEl.checked = Boolean(n.enabled);
      if (scopeEl) scopeEl.value = n.scope === 'JOIF_ONLY' ? 'JOIF_ONLY' : 'ALL_APKS';
      if (titleEl) titleEl.value = n.title || '';
      if (bodyEl) bodyEl.value = n.body || n.message || '';
      if (ctaLabelEl) ctaLabelEl.value = n.cta_label || '';
      if (ctaUrlEl) ctaUrlEl.value = n.cta_url || '';
      updateEmergencyBadge(Boolean(n.enabled));
    } catch {
      // Silencioso cuando no está logueado como admin
    }
  }

  async function loadResellerRechargeInfo() {
    const box = document.getElementById('v3-recharge-box');
    if (!box) return;
    try {
      const data = await fetchJson('/api/reseller/v3/recharge-info');
      const cfg = data.config || {};
      const fx = data.fx || null;
      const setTxt = (id, v) => {
        const el = document.getElementById(id);
        if (el) el.textContent = v || '—';
      };
      setTxt('v3-rcg-info-cbu', cfg.recharge_cbu_alias);
      setTxt('v3-rcg-info-bep20', cfg.recharge_usdt_bep20);
      setTxt('v3-rcg-info-trc20', cfg.recharge_usdt_trc20);

      const qrWrap = document.getElementById('v3-rcg-info-qr-wrap');
      const qrImg = document.getElementById('v3-rcg-info-qr-img');
      const qrUrl = String(cfg.recharge_qr_url || '').trim();
      if (qrWrap && qrImg) {
        if (/^https:\/\/[^\s"'<>`]+$/i.test(qrUrl)) {
          qrImg.src = qrUrl;
          qrWrap.classList.remove('hidden');
        } else {
          qrImg.removeAttribute('src');
          qrWrap.classList.add('hidden');
        }
      }

      const instEl = document.getElementById('v3-rcg-info-instructions');
      if (instEl) instEl.textContent = cfg.recharge_instructions || '';

      const fxInfo = document.getElementById('v3-recharge-fx-info');
      if (fxInfo && fx && Number(fx.rate_ars_per_usdt) > 0) {
        fxInfo.textContent = `Tasa actual: 1 USDT = $${Number(fx.rate_ars_per_usdt).toLocaleString('es-AR')} ARS (${fx.is_manual ? 'Manual' : (fx.source || 'FX')})`;
      } else if (fxInfo) {
        fxInfo.textContent = 'Cotización lista para congelar por 30 minutos.';
      }
    } catch {
      const fxInfo = document.getElementById('v3-recharge-fx-info');
      if (fxInfo) fxInfo.textContent = 'No se pudieron cargar los datos de recarga.';
    }
  }

  const TIER_ORDER = ['BASE', 'TYRO', 'CUSTOS', 'QUAESITOR', 'PRAETOR'];

  function readCurrentTiersForPromo() {
    const tbody = document.getElementById('v3-tiers-tbody');
    const rows = tbody ? Array.from(tbody.querySelectorAll('tr[data-tier-row]')) : [];
    let list = [];
    if (rows.length) {
      list = rows.map((tr) => {
        const getNum = (field) => {
          const el = tr.querySelector(`[data-tier-field="${field}"]`);
          return Number(el ? el.value : 0) || 0;
        };
        const powEl = tr.querySelector('[data-tier-field="powered_by_joif"]');
        return {
          tier_code: tr.getAttribute('data-tier-row') || '',
          price_ars: getNum('price_ars'),
          included_seats: getNum('included_seats'),
          builds_per_month: getNum('builds_per_month'),
          extra_build_jcr: getNum('extra_build_jcr'),
          daily_trial_limit: getNum('daily_trial_limit'),
          discount_3m_pct: getNum('discount_3m_pct'),
          discount_6m_pct: getNum('discount_6m_pct'),
          powered_by_joif: Boolean(powEl && powEl.checked)
        };
      });
    } else if (Array.isArray(state.tiers) && state.tiers.length) {
      list = state.tiers.map((t) => ({
        tier_code: t.tier_code || '',
        price_ars: Number(t.price_ars ?? 0) || 0,
        included_seats: Number(t.included_seats ?? 0) || 0,
        builds_per_month: Number(t.build_quota ?? t.builds_per_month ?? 0) || 0,
        extra_build_jcr: Number(t.extra_build_jcr ?? 2) || 0,
        daily_trial_limit: Number(t.daily_trials ?? t.daily_trial_limit ?? 5) || 0,
        discount_3m_pct: Number(t.discount_3m_pct ?? 0) || 0,
        discount_6m_pct: Number(t.discount_6m_pct ?? 0) || 0,
        powered_by_joif: Boolean(t.powered_by_joif)
      }));
    }

    return list.sort((a, b) => {
      const ia = TIER_ORDER.indexOf(a.tier_code);
      const ib = TIER_ORDER.indexOf(b.tier_code);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
  }

  function buildPlansPromoMessage(tiers) {
    const lines = [
      '🚀 *PLANES REVENDEDORES JOIF VPN*',
      'Tu propia app VPN con panel de gestión y actualizaciones OTA.',
      ''
    ];
    tiers.forEach((t) => {
      const priceStr = `$${Number(t.price_ars || 0).toLocaleString('es-AR')} ARS/mes`;
      const brandLabel = t.powered_by_joif ? 'Incluye Powered by JOIF' : '100% Marca Blanca';
      lines.push(`*${t.tier_code}* — ${priceStr}`);
      lines.push(`• Asientos incluidos: ${t.included_seats}`);
      lines.push(`• Builds/mes: ${t.builds_per_month} (extra: ${t.extra_build_jcr} JCr)`);
      lines.push(`• Trials/día: ${t.daily_trial_limit}`);
      if (t.discount_3m_pct > 0 || t.discount_6m_pct > 0) {
        lines.push(`• Descuentos: 3m -${t.discount_3m_pct}% | 6m -${t.discount_6m_pct}%`);
      }
      lines.push(`• Marca: ${brandLabel}`);
      lines.push('');
    });
    lines.push('💬 Escribinos para activar tu plan o pedir demo.');
    return lines.join('\n');
  }

  async function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fallback seguro abajo
      }
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      ta.style.pointerEvents = 'none';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return Boolean(ok);
    } catch {
      return false;
    }
  }

  function bindAdminPanel() {
    const copyPlansBtn = document.getElementById('v3-copy-plans-msg-btn');
    if (copyPlansBtn && !copyPlansBtn.dataset.v3Bound) {
      copyPlansBtn.dataset.v3Bound = '1';
      copyPlansBtn.addEventListener('click', async () => {
        const tiers = readCurrentTiersForPromo();
        if (!tiers.length) {
          showToast('No hay planes V3 cargados todavía. Presiona "Recargar V3".', 'warning');
          return;
        }
        const msg = buildPlansPromoMessage(tiers);
        const copied = await copyTextToClipboard(msg);
        if (copied) {
          showToast('Mensaje de planes copiado al portapapeles', 'success');
        } else {
          showToast('No se pudo copiar al portapapeles en este navegador.', 'error');
        }
      });
    }

    const reloadBtn = document.getElementById('v3-admin-reload-btn');
    if (reloadBtn && !reloadBtn.dataset.v3Bound) {
      reloadBtn.dataset.v3Bound = '1';
      reloadBtn.addEventListener('click', () => {
        loadAdminTiers();
        loadAdminCoupons();
        loadAdminRechargeConfig();
        loadAdminEmergencyNotice();
      });
    }

    const loadOvrBtn = document.getElementById('v3-override-load-btn');
    if (loadOvrBtn && !loadOvrBtn.dataset.v3Bound) {
      loadOvrBtn.dataset.v3Bound = '1';
      loadOvrBtn.addEventListener('click', async () => {
        const resellerId = document.getElementById('v3-override-reseller-id')?.value.trim();
        if (!resellerId) return showToast('Ingresa un auspex_reseller_id.', 'warning');
        try {
          const data = await fetchJson(`/api/admin/v3/resellers/${encodeURIComponent(resellerId)}/override`);
          const o = data.override || {};
          const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v ?? ''; };
          setVal('v3-ovr-tier-code', o.tier_code || 'BASE');
          setVal('v3-ovr-seats', o.custom_seats);
          setVal('v3-ovr-price', o.custom_price_ars);
          setVal('v3-ovr-builds', o.custom_build_quota);
          setVal('v3-ovr-trials', o.custom_daily_trials);
          setVal('v3-ovr-hwid', o.custom_hwid_resets);
          const pow = document.getElementById('v3-ovr-powered');
          const up = document.getElementById('v3-ovr-userpass');
          if (pow) pow.checked = Boolean(o.powered_by_joif);
          if (up) up.checked = Boolean(o.can_create_userpass);
          showToast(data.override ? 'Override cargado.' : 'Sin override previo para este revendedor.', 'info');
        } catch (err) {
          showToast(err.message || 'Error al cargar override.', 'error');
        }
      });
    }

    const ovrForm = document.getElementById('v3-override-form');
    if (ovrForm && !ovrForm.dataset.v3Bound) {
      ovrForm.dataset.v3Bound = '1';
      ovrForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const resellerId = document.getElementById('v3-override-reseller-id')?.value.trim();
        if (!resellerId) return showToast('Ingresa un auspex_reseller_id.', 'warning');
        const numOrNull = (id) => {
          const raw = document.getElementById(id)?.value.trim();
          return raw === '' || raw === undefined ? null : Number(raw);
        };
        try {
          await fetchJson(`/api/admin/v3/resellers/${encodeURIComponent(resellerId)}/override`, {
            method: 'PUT',
            body: JSON.stringify({
              tier_code: document.getElementById('v3-ovr-tier-code')?.value || 'BASE',
              override_included_seats: numOrNull('v3-ovr-seats'),
              override_plan_price_ars: numOrNull('v3-ovr-price'),
              override_builds_per_month: numOrNull('v3-ovr-builds'),
              override_daily_trial_limit: numOrNull('v3-ovr-trials'),
              override_hwid_reset_limit: numOrNull('v3-ovr-hwid'),
              override_show_powered_by_joif: Boolean(document.getElementById('v3-ovr-powered')?.checked),
              can_create_userpass: Boolean(document.getElementById('v3-ovr-userpass')?.checked)
            })
          });
          showToast(`Override guardado para ${resellerId}.`, 'success');
        } catch (err) {
          showToast(err.message || 'Error al guardar override.', 'error');
        }
      });
    }

    const cpnForm = document.getElementById('v3-coupon-form');
    if (cpnForm && !cpnForm.dataset.v3Bound) {
      cpnForm.dataset.v3Bound = '1';
      cpnForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        try {
          const code = document.getElementById('v3-cpn-code')?.value.trim().toUpperCase();
          await fetchJson('/api/admin/v3/coupons', {
            method: 'POST',
            body: JSON.stringify({
              code,
              type: document.getElementById('v3-cpn-type')?.value || 'PLAN_DISCOUNT',
              value: Number(document.getElementById('v3-cpn-value')?.value || 0),
              max_uses: Number(document.getElementById('v3-cpn-max-uses')?.value || 1)
            })
          });
          cpnForm.reset();
          showToast(`Cupón ${code} creado.`, 'success');
          loadAdminCoupons();
        } catch (err) {
          showToast(err.message || 'Error al crear cupón.', 'error');
        }
      });
    }

    const rcgForm = document.getElementById('v3-recharge-config-form');
    if (rcgForm && !rcgForm.dataset.v3Bound) {
      rcgForm.dataset.v3Bound = '1';
      rcgForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        try {
          await fetchJson('/api/admin/v3/recharge-config', {
            method: 'PUT',
            body: JSON.stringify({
              recharge_cbu_alias: document.getElementById('v3-rcg-cbu')?.value.trim() || '',
              recharge_usdt_bep20: document.getElementById('v3-rcg-bep20')?.value.trim() || '',
              recharge_usdt_trc20: document.getElementById('v3-rcg-trc20')?.value.trim() || '',
              recharge_qr_url: document.getElementById('v3-rcg-qr-url')?.value.trim() || '',
              recharge_instructions: document.getElementById('v3-rcg-instructions')?.value.trim() || '',
              android_base_version: document.getElementById('v3-rcg-android-ver')?.value.trim() || ''
            })
          });
          showToast('Configuración del Centro de Recargas guardada.', 'success');
        } catch (err) {
          showToast(err.message || 'Error al guardar configuración.', 'error');
        }
      });
    }

    const emgForm = document.getElementById('v3-emergency-notice-form');
    if (emgForm && !emgForm.dataset.v3Bound) {
      emgForm.dataset.v3Bound = '1';
      emgForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (state.readOnlyImpersonation) {
          showToast(global.JoifI18n ? global.JoifI18n.t('read_only_blocked') : 'Solo lectura', 'warning');
          return;
        }
        const enabled = Boolean(document.getElementById('v3-emg-enabled')?.checked);
        const scope = document.getElementById('v3-emg-scope')?.value === 'JOIF_ONLY' ? 'JOIF_ONLY' : 'ALL_APKS';
        const title = document.getElementById('v3-emg-title')?.value.trim() || '';
        const body = document.getElementById('v3-emg-body')?.value.trim() || '';
        const ctaLabel = document.getElementById('v3-emg-cta-label')?.value.trim() || '';
        const ctaUrl = document.getElementById('v3-emg-cta-url')?.value.trim() || '';
        try {
          const res = await fetchJson('/api/admin/v3/emergency-notice', {
            method: 'PUT',
            body: JSON.stringify({
              enabled,
              scope,
              title,
              body,
              message: body,
              cta_label: ctaLabel,
              cta_url: ctaUrl
            })
          });
          updateEmergencyBadge(Boolean(res.notice ? res.notice.enabled : enabled));
          showToast('Aviso global de emergencia guardado.', 'success');
        } catch (err) {
          showToast(err.message || 'Error al guardar aviso de emergencia.', 'error');
        }
      });
    }

    const panel = document.getElementById('v3-admin-panel');
    if (panel) {
      loadAdminTiers();
      loadAdminCoupons();
      loadAdminRechargeConfig();
      loadAdminEmergencyNotice();
    }
  }

  // --- Workspace Revendedor ---
  function updateCnameGuide() {
    const slug = document.getElementById('v3-brand-slug')?.value.trim().toLowerCase() || 'mi-vpn';
    const guide = document.getElementById('v3-cname-guide');
    if (guide) guide.textContent = `CNAME app.tudominio.com → portal.joif.net (/app/${slug})`;
  }

  function parseCsvList(id) {
    const raw = document.getElementById(id)?.value || '';
    return raw.split(',').map((s) => s.trim()).filter(Boolean);
  }

  function parseJsonIdList(raw) {
    if (Array.isArray(raw)) {
      return raw.map((x) => String(x || '').trim()).filter(Boolean);
    }
    try {
      const parsed = JSON.parse(raw || '[]');
      return Array.isArray(parsed)
        ? parsed.map((x) => String(x || '').trim()).filter(Boolean)
        : [];
    } catch {
      return [];
    }
  }

  function injectCatalogDropdownStyles() {
    if (document.getElementById('v3-catalog-dropdown-styles')) return;
    const style = document.createElement('style');
    style.id = 'v3-catalog-dropdown-styles';
    style.textContent = [
      '.v3-ms-wrap { position: relative; width: 100%; }',
      '.v3-ms-trigger { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: 12px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 12px; font-weight: 600; text-align: left; cursor: pointer; transition: border-color 150ms ease, background-color 150ms ease, box-shadow 150ms ease; }',
      '.v3-ms-trigger:hover { border-color: #475569; background: #111c33; }',
      '.v3-ms-trigger:focus-visible { outline: none; border-color: #06b6d4; box-shadow: 0 0 0 2px rgba(6, 182, 212, 0.25); }',
      '.v3-ms-trigger[aria-expanded="true"] { border-color: #06b6d4; background: #0b1426; }',
      '.v3-ms-trigger-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }',
      '.v3-ms-trigger-text.is-empty { color: #94a3b8; font-weight: 500; }',
      '.v3-ms-caret { flex-shrink: 0; font-size: 11px; color: #94a3b8; transition: transform 150ms ease; }',
      '.v3-ms-trigger[aria-expanded="true"] .v3-ms-caret { transform: rotate(180deg); color: #22d3ee; }',
      '.v3-ms-panel { position: absolute; left: 0; right: 0; top: calc(100% + 6px); z-index: 60; border-radius: 12px; border: 1px solid #334155; background: #0b1220; box-shadow: 0 18px 40px rgba(0, 0, 0, 0.55); padding: 8px; display: none; }',
      '.v3-ms-panel.is-open { display: block; }',
      '.v3-ms-search { width: 100%; padding: 7px 10px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 12px; margin-bottom: 6px; outline: none; }',
      '.v3-ms-search::placeholder { color: #64748b; }',
      '.v3-ms-search:focus { border-color: #06b6d4; box-shadow: 0 0 0 2px rgba(6, 182, 212, 0.2); }',
      '.v3-ms-actions { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 0 2px 6px; margin-bottom: 4px; border-bottom: 1px solid #1e293b; }',
      '.v3-ms-count-hint { font-size: 10px; color: #64748b; }',
      '.v3-ms-btn-group { display: flex; align-items: center; gap: 4px; }',
      '.v3-ms-quick-btn { padding: 3px 8px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #e2e8f0; font-size: 10px; font-weight: 700; cursor: pointer; transition: background-color 150ms ease, border-color 150ms ease; }',
      '.v3-ms-quick-btn:hover { background: #334155; border-color: #475569; }',
      '.v3-ms-list { max-height: 220px; overflow-y: auto; display: flex; flex-direction: column; gap: 2px; padding-right: 2px; }',
      '.v3-ms-list::-webkit-scrollbar { width: 6px; }',
      '.v3-ms-list::-webkit-scrollbar-track { background: #0f172a; border-radius: 999px; }',
      '.v3-ms-list::-webkit-scrollbar-thumb { background: #334155; border-radius: 999px; }',
      '.v3-ms-list::-webkit-scrollbar-thumb:hover { background: #475569; }',
      '.v3-ms-group-title { font-size: 10px; font-weight: 800; letter-spacing: 0.05em; text-transform: uppercase; color: #38bdf8; padding: 6px 6px 2px; }',
      '.v3-ms-option { display: flex; align-items: flex-start; gap: 8px; padding: 6px 8px; border-radius: 8px; cursor: pointer; transition: background-color 120ms ease; user-select: none; }',
      '.v3-ms-option:hover { background: #1e293b; }',
      '.v3-ms-option input[type="checkbox"] { margin-top: 2px; width: 14px; height: 14px; accent-color: #06b6d4; flex-shrink: 0; cursor: pointer; }',
      '.v3-ms-opt-body { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 2px; }',
      '.v3-ms-opt-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; }',
      '.v3-ms-opt-name { font-size: 12px; font-weight: 600; color: #f1f5f9; word-break: break-word; }',
      '.v3-ms-badges { display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0; }',
      '.v3-ms-badge { display: inline-flex; align-items: center; padding: 1px 5px; border-radius: 999px; font-size: 9px; font-weight: 800; letter-spacing: 0.03em; border: 1px solid transparent; }',
      '.v3-ms-badge-vip { background: rgba(245, 158, 11, 0.14); color: #fcd34d; border-color: rgba(245, 158, 11, 0.35); }',
      '.v3-ms-badge-free { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.35); }',
      '.v3-ms-badge-proto { background: rgba(56, 189, 248, 0.12); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.3); }',
      '.v3-ms-badge-route { background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.25); }',
      '.v3-ms-opt-id { font-size: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; color: #64748b; }',
      '.v3-ms-empty { padding: 14px 8px; text-align: center; font-size: 11px; color: #94a3b8; }',
      '.v3-ms-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }',
      '.v3-ms-chip { display: inline-flex; align-items: center; gap: 4px; max-width: 100%; padding: 2px 7px; border-radius: 999px; border: 1px solid #334155; background: #1e293b; color: #e2e8f0; font-size: 10px; font-weight: 600; }',
      '.v3-ms-chip-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 140px; }',
      '.v3-ms-chip-rm { background: transparent; border: none; color: #94a3b8; cursor: pointer; font-size: 12px; line-height: 1; padding: 0 1px; }',
      '.v3-ms-chip-rm:hover { color: #fda4af; }',
      '.v3-ms-chip-more { background: rgba(6, 182, 212, 0.12); border-color: rgba(6, 182, 212, 0.35); color: #67e8f9; }',
      '.v3-ms-fallback { margin-top: 6px; padding: 8px 10px; border-radius: 10px; border: 1px solid rgba(245, 158, 11, 0.35); background: rgba(120, 53, 15, 0.25); }',
      '.v3-ms-fallback-msg { font-size: 10px; font-weight: 600; color: #fde68a; margin-bottom: 6px; }'
    ].join('\n');
    document.head.appendChild(style);
  }

  function normalizeCatalogServer(item) {
    if (!item || typeof item !== 'object') return null;
    const id = String(item.id || item.server_id || item.code || item.slug || '').trim();
    const name = String(item.name || item.label || item.display_name || id).trim();
    if (!id) return null;
    const region = String(item.region || item.country || item.group || 'General').trim() || 'General';
    const rawTier = String(item.tier || item.access || item.plan || item.type || '').trim().toUpperCase();
    const isFree = item.is_free === true || item.isFree === true || item.is_vip === false || rawTier === 'FREE';
    return {
      id,
      name,
      region,
      tier: isFree ? 'FREE' : 'VIP',
      isFree
    };
  }

  function normalizeCatalogMethod(item) {
    if (!item || typeof item !== 'object') return null;
    const id = String(item.id || item.method_id || item.code || item.slug || '').trim();
    const name = String(item.name || item.label || item.display_name || id).trim();
    if (!id) return null;
    const region = String(item.region || item.country || item.carrier || item.group || 'General').trim() || 'General';
    const protocol = String(item.protocol || item.transport || '').trim();
    const requiresRoute = String(item.requires_route || item.route || '').trim();
    return {
      id,
      name,
      region,
      protocol,
      requiresRoute
    };
  }

  function createCatalogDropdown(config) {
    const hiddenInput = document.getElementById(config.inputId);
    if (!hiddenInput) return null;
    const container = hiddenInput.parentElement;
    if (!container) return null;

    if (state.dropdowns[config.key]) return state.dropdowns[config.key];

    injectCatalogDropdownStyles();

    // Preservar compatibilidad 100% con parseCsvList(config.inputId)
    hiddenInput.type = 'hidden';

    const labelEl = container.querySelector('label');
    if (labelEl && config.labelText) {
      labelEl.textContent = config.labelText;
    }

    let items = [];
    let selected = new Set(parseCsvList(config.inputId));
    let searchQuery = '';
    let isOpen = false;
    let isLoading = false;
    let isFallback = false;
    let fallbackMessage = '';

    const wrap = createEl('div', { className: 'v3-ms-wrap', 'data-v3-ms': config.key });

    const trigger = createEl('button', {
      type: 'button',
      className: 'v3-ms-trigger',
      'aria-expanded': 'false',
      'aria-haspopup': 'listbox'
    });
    const triggerText = createEl('span', { className: 'v3-ms-trigger-text is-empty' }, config.placeholder);
    const caret = createEl('span', { className: 'v3-ms-caret', 'aria-hidden': 'true' }, '▾');
    trigger.appendChild(triggerText);
    trigger.appendChild(caret);

    const panel = createEl('div', { className: 'v3-ms-panel', role: 'dialog', 'aria-label': config.labelText });
    const searchInput = createEl('input', {
      type: 'text',
      className: 'v3-ms-search',
      placeholder: config.searchPlaceholder || 'Buscar por nombre, región o ID...',
      autocomplete: 'off'
    });

    const actions = createEl('div', { className: 'v3-ms-actions' });
    const countHint = createEl('span', { className: 'v3-ms-count-hint' }, '0 visibles');
    const btnGroup = createEl('div', { className: 'v3-ms-btn-group' });
    const btnAll = createEl('button', { type: 'button', className: 'v3-ms-quick-btn' }, 'Todos');
    const btnNone = createEl('button', { type: 'button', className: 'v3-ms-quick-btn' }, 'Ninguno');
    btnGroup.appendChild(btnAll);
    btnGroup.appendChild(btnNone);
    actions.appendChild(countHint);
    actions.appendChild(btnGroup);

    const listEl = createEl('div', { className: 'v3-ms-list', role: 'group' });

    panel.appendChild(searchInput);
    panel.appendChild(actions);
    panel.appendChild(listEl);

    const chipsEl = createEl('div', { className: 'v3-ms-chips' });

    const fallbackBox = createEl('div', { className: 'v3-ms-fallback hidden' });
    const fallbackMsgEl = createEl(
      'div',
      { className: 'v3-ms-fallback-msg' },
      'No se pudieron cargar las opciones desde el Worker — modo manual disponible'
    );
    const manualInput = createEl('input', {
      type: 'text',
      className: 'w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-white font-mono text-xs',
      placeholder: config.manualPlaceholder || 'id1, id2',
      value: Array.from(selected).join(', ')
    });
    fallbackBox.appendChild(fallbackMsgEl);
    fallbackBox.appendChild(manualInput);

    wrap.appendChild(trigger);
    wrap.appendChild(panel);
    wrap.appendChild(chipsEl);
    wrap.appendChild(fallbackBox);
    container.appendChild(wrap);

    function syncHiddenAndManual(skipManual) {
      const csv = Array.from(selected).join(', ');
      hiddenInput.value = csv;
      if (!skipManual && manualInput.value !== csv) {
        manualInput.value = csv;
      }
    }

    function getFilteredItems() {
      const q = searchQuery.trim().toLowerCase();
      if (!q) return items;
      return items.filter((it) => (
        it.name.toLowerCase().includes(q)
        || it.region.toLowerCase().includes(q)
        || it.id.toLowerCase().includes(q)
      ));
    }

    function getLabelForId(id) {
      const found = items.find((it) => it.id === id);
      return found ? found.name : id;
    }

    function renderTrigger() {
      const count = selected.size;
      if (isLoading && !items.length) {
        triggerText.textContent = 'Cargando opciones...';
        triggerText.classList.add('is-empty');
        return;
      }
      if (count > 0) {
        triggerText.textContent = `${config.selectedLabelPrefix} (${count})`;
        triggerText.classList.remove('is-empty');
      } else {
        triggerText.textContent = config.placeholder;
        triggerText.classList.add('is-empty');
      }
    }

    function renderChips() {
      chipsEl.textContent = '';
      const ids = Array.from(selected);
      if (!ids.length) return;
      const maxVisible = 6;
      ids.slice(0, maxVisible).forEach((id) => {
        const chip = createEl('span', { className: 'v3-ms-chip', title: `${getLabelForId(id)} (${id})` });
        chip.appendChild(createEl('span', { className: 'v3-ms-chip-label' }, getLabelForId(id)));
        const rmBtn = createEl('button', {
          type: 'button',
          className: 'v3-ms-chip-rm',
          'aria-label': `Quitar ${id}`
        }, '×');
        rmBtn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          selected.delete(id);
          syncHiddenAndManual(false);
          renderTrigger();
          renderChips();
          renderList();
        });
        chip.appendChild(rmBtn);
        chipsEl.appendChild(chip);
      });
      if (ids.length > maxVisible) {
        chipsEl.appendChild(
          createEl('span', { className: 'v3-ms-chip v3-ms-chip-more' }, `+${ids.length - maxVisible} más`)
        );
      }
    }

    function renderList() {
      listEl.textContent = '';
      if (isLoading) {
        countHint.textContent = 'Cargando...';
        listEl.appendChild(createEl('div', { className: 'v3-ms-empty' }, 'Cargando catálogo...'));
        return;
      }
      const filtered = getFilteredItems();
      countHint.textContent = `${filtered.length} ${filtered.length === 1 ? 'opción' : 'opciones'}`;

      if (!items.length) {
        listEl.appendChild(
          createEl('div', { className: 'v3-ms-empty' }, fallbackMessage || 'No hay opciones disponibles. Usa el modo manual abajo.')
        );
        return;
      }
      if (!filtered.length) {
        listEl.appendChild(createEl('div', { className: 'v3-ms-empty' }, 'Sin resultados para tu búsqueda.'));
        return;
      }

      const groups = new Map();
      filtered.forEach((it) => {
        const g = it.region || 'General';
        if (!groups.has(g)) groups.set(g, []);
        groups.get(g).push(it);
      });

      groups.forEach((groupItems, regionName) => {
        listEl.appendChild(createEl('div', { className: 'v3-ms-group-title' }, regionName));
        groupItems.forEach((it) => {
          const lbl = createEl('label', { className: 'v3-ms-option' });
          const cb = createEl('input', { type: 'checkbox', 'data-id': it.id });
          cb.checked = selected.has(it.id);
          cb.addEventListener('change', () => {
            if (cb.checked) selected.add(it.id);
            else selected.delete(it.id);
            syncHiddenAndManual(false);
            renderTrigger();
            renderChips();
          });

          const body = createEl('div', { className: 'v3-ms-opt-body' });
          const top = createEl('div', { className: 'v3-ms-opt-top' });
          top.appendChild(createEl('span', { className: 'v3-ms-opt-name' }, it.name));

          const badges = createEl('span', { className: 'v3-ms-badges' });
          if (config.kind === 'server') {
            badges.appendChild(
              createEl(
                'span',
                { className: `v3-ms-badge ${it.isFree ? 'v3-ms-badge-free' : 'v3-ms-badge-vip'}` },
                it.tier || (it.isFree ? 'FREE' : 'VIP')
              )
            );
          } else {
            if (it.protocol) {
              badges.appendChild(createEl('span', { className: 'v3-ms-badge v3-ms-badge-proto' }, it.protocol));
            }
            if (it.requiresRoute) {
              badges.appendChild(createEl('span', { className: 'v3-ms-badge v3-ms-badge-route' }, it.requiresRoute));
            }
          }
          if (badges.childNodes.length) top.appendChild(badges);

          body.appendChild(top);
          body.appendChild(createEl('span', { className: 'v3-ms-opt-id' }, it.id));

          lbl.appendChild(cb);
          lbl.appendChild(body);
          listEl.appendChild(lbl);
        });
      });
    }

    function open() {
      Object.values(state.dropdowns).forEach((ctrl) => {
        if (ctrl && ctrl !== api) ctrl.close();
      });
      isOpen = true;
      panel.classList.add('is-open');
      trigger.setAttribute('aria-expanded', 'true');
      renderList();
      setTimeout(() => searchInput.focus(), 0);
    }

    function close() {
      if (!isOpen) return;
      isOpen = false;
      panel.classList.remove('is-open');
      trigger.setAttribute('aria-expanded', 'false');
    }

    trigger.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (isOpen) close();
      else open();
    });

    panel.addEventListener('click', (ev) => {
      ev.stopPropagation();
    });

    searchInput.addEventListener('input', () => {
      searchQuery = searchInput.value || '';
      renderList();
    });

    btnAll.addEventListener('click', () => {
      getFilteredItems().forEach((it) => selected.add(it.id));
      syncHiddenAndManual(false);
      renderTrigger();
      renderChips();
      renderList();
    });

    btnNone.addEventListener('click', () => {
      selected.clear();
      syncHiddenAndManual(false);
      renderTrigger();
      renderChips();
      renderList();
    });

    manualInput.addEventListener('input', () => {
      const ids = String(manualInput.value || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      selected = new Set(ids);
      syncHiddenAndManual(true);
      renderTrigger();
      renderChips();
      if (isOpen) renderList();
    });

    const api = {
      key: config.key,
      wrap,
      open,
      close,
      isOpen: () => isOpen,
      setSelected(ids) {
        selected = new Set((Array.isArray(ids) ? ids : []).map((x) => String(x || '').trim()).filter(Boolean));
        syncHiddenAndManual(false);
        renderTrigger();
        renderChips();
        renderList();
      },
      getSelected() {
        return Array.from(selected);
      },
      setLoading(loading) {
        isLoading = Boolean(loading);
        renderTrigger();
        renderList();
      },
      setItems(nextItems, opts) {
        items = Array.isArray(nextItems) ? nextItems : [];
        isLoading = false;
        isFallback = Boolean(opts && opts.fallback);
        fallbackMessage = (opts && opts.errorMessage) || 'No se pudieron cargar las opciones desde el Worker — modo manual disponible';
        fallbackMsgEl.textContent = fallbackMessage;
        fallbackBox.classList.toggle('hidden', !isFallback);
        renderTrigger();
        renderChips();
        renderList();
      }
    };

    state.dropdowns[config.key] = api;
    renderTrigger();
    renderChips();
    renderList();
    return api;
  }

  function initCatalogDropdowns() {
    createCatalogDropdown({
      key: 'countries',
      inputId: 'v3-brand-countries',
      labelText: 'Servidores visibles en tu app',
      placeholder: 'Todos / Ninguno — Seleccionar servidores...',
      selectedLabelPrefix: 'Servidores seleccionados',
      searchPlaceholder: 'Buscar servidor por nombre, región o ID...',
      manualPlaceholder: 'vip-ar-01, vip-br-01',
      kind: 'server'
    });
    createCatalogDropdown({
      key: 'methods',
      inputId: 'v3-brand-methods',
      labelText: 'Métodos / Payloads permitidos',
      placeholder: 'Todos / Ninguno — Seleccionar métodos...',
      selectedLabelPrefix: 'Métodos seleccionados',
      searchPlaceholder: 'Buscar método por nombre, región o ID...',
      manualPlaceholder: 'mtd_personal_cf, mtd_claro_ws',
      kind: 'method'
    });

    if (!document.body.dataset.v3CatalogGlobalBound) {
      document.body.dataset.v3CatalogGlobalBound = '1';
      document.addEventListener('click', (ev) => {
        Object.values(state.dropdowns).forEach((ctrl) => {
          if (ctrl && ctrl.isOpen() && !ctrl.wrap.contains(ev.target)) {
            ctrl.close();
          }
        });
      });
      document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') {
          Object.values(state.dropdowns).forEach((ctrl) => {
            if (ctrl && ctrl.isOpen()) ctrl.close();
          });
        }
      });
    }
  }

  async function loadResellerCatalogOptions(modeOverride) {
    initCatalogDropdowns();
    const countriesCtrl = state.dropdowns.countries;
    const methodsCtrl = state.dropdowns.methods;
    if (!countriesCtrl && !methodsCtrl) return;

    const mode = String(
      modeOverride || document.getElementById('v3-service-mode')?.value || 'vip_only'
    ).trim().toLowerCase() === 'hybrid' ? 'hybrid' : 'vip_only';

    state.catalog.loading = true;
    state.catalog.lastMode = mode;
    if (countriesCtrl) countriesCtrl.setLoading(true);
    if (methodsCtrl) methodsCtrl.setLoading(true);

    const fallbackMsg = 'No se pudieron cargar las opciones desde el Worker — modo manual disponible';
    try {
      const data = await fetchJson(`/api/reseller/v3/catalog-options?mode=${encodeURIComponent(mode)}`);
      const payload = (data && data.data && typeof data.data === 'object') ? data.data : (data || {});
      const rawServers = Array.isArray(payload.servers)
        ? payload.servers
        : (Array.isArray(payload.countries) ? payload.countries : []);
      const rawMethods = Array.isArray(payload.methods)
        ? payload.methods
        : (Array.isArray(payload.payloads) ? payload.payloads : []);

      let servers = rawServers.map(normalizeCatalogServer).filter(Boolean);
      if (mode === 'vip_only') {
        servers = servers.filter((s) => !s.isFree);
      }
      const methods = rawMethods.map(normalizeCatalogMethod).filter(Boolean);

      state.catalog.loaded = true;
      state.catalog.error = '';
      state.catalog.servers = servers;
      state.catalog.methods = methods;

      if (countriesCtrl) {
        countriesCtrl.setItems(servers, {
          fallback: servers.length === 0,
          errorMessage: servers.length === 0 ? fallbackMsg : ''
        });
      }
      if (methodsCtrl) {
        methodsCtrl.setItems(methods, {
          fallback: methods.length === 0,
          errorMessage: methods.length === 0 ? fallbackMsg : ''
        });
      }
    } catch {
      state.catalog.loaded = false;
      state.catalog.error = fallbackMsg;
      if (countriesCtrl) countriesCtrl.setItems([], { fallback: true, errorMessage: fallbackMsg });
      if (methodsCtrl) methodsCtrl.setItems([], { fallback: true, errorMessage: fallbackMsg });
    } finally {
      state.catalog.loading = false;
    }
  }

  let apkBuildsPollTimer = null;

  function ensureApkBuildWidgets() {
    const compileBtn = document.getElementById('v3-compile-apk-btn');
    if (!compileBtn || !compileBtn.parentNode) return null;

    let versionInput = document.getElementById('v3-apk-version-name');
    if (!versionInput) {
      const wrap = document.createElement('div');
      wrap.className = 'mb-2 flex items-center gap-2';

      const label = document.createElement('label');
      label.htmlFor = 'v3-apk-version-name';
      label.textContent = 'Versión APK:';
      label.style.fontSize = '12px';
      label.style.color = '#94a3b8';

      versionInput = document.createElement('input');
      versionInput.id = 'v3-apk-version-name';
      versionInput.type = 'text';
      versionInput.value = '1.0.0';
      versionInput.maxLength = 20;
      versionInput.placeholder = 'ej. 1.0.1';
      versionInput.style.width = '110px';
      versionInput.style.padding = '4px 8px';
      versionInput.style.fontSize = '12px';
      versionInput.style.borderRadius = '6px';
      versionInput.style.border = '1px solid rgba(148,163,184,0.35)';
      versionInput.style.background = 'rgba(15,23,42,0.65)';
      versionInput.style.color = '#f8fafc';

      wrap.appendChild(label);
      wrap.appendChild(versionInput);
      compileBtn.parentNode.insertBefore(wrap, compileBtn);
    }

    let statusContainer = document.getElementById('v3-apk-builds-status');
    if (!statusContainer) {
      statusContainer = document.createElement('div');
      statusContainer.id = 'v3-apk-builds-status';
      statusContainer.style.marginTop = '10px';
      statusContainer.style.display = 'flex';
      statusContainer.style.flexDirection = 'column';
      statusContainer.style.gap = '6px';
      compileBtn.parentNode.insertBefore(statusContainer, compileBtn.nextSibling);
    }

    return { versionInput, statusContainer };
  }

  function clearApkBuildsPoll() {
    if (apkBuildsPollTimer) {
      clearTimeout(apkBuildsPollTimer);
      apkBuildsPollTimer = null;
    }
  }

  function getBuildBadgeStyle(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'SUCCESS') {
      return { bg: 'rgba(16,185,129,0.18)', border: 'rgba(16,185,129,0.5)', color: '#6ee7b7' };
    }
    if (s === 'FAILED') {
      return { bg: 'rgba(239,68,68,0.18)', border: 'rgba(239,68,68,0.5)', color: '#fca5a5' };
    }
    return { bg: 'rgba(245,158,11,0.18)', border: 'rgba(245,158,11,0.5)', color: '#fcd34d' };
  }

  function renderApkBuildsStatus(builds) {
    const widgets = ensureApkBuildWidgets();
    if (!widgets || !widgets.statusContainer) return;
    const container = widgets.statusContainer;
    container.textContent = '';

    const list = Array.isArray(builds) ? builds.slice(0, 3) : [];
    if (!list.length) return;

    const title = document.createElement('div');
    title.textContent = 'Últimas compilaciones:';
    title.style.fontSize = '11px';
    title.style.color = '#94a3b8';
    title.style.fontWeight = '600';
    container.appendChild(title);

    const slugVal = (document.getElementById('v3-brand-slug')?.value || '').trim();

    list.forEach((job) => {
      const row = document.createElement('div');
      row.style.display = 'flex';
      row.style.alignItems = 'center';
      row.style.justifyContent = 'space-between';
      row.style.gap = '8px';
      row.style.padding = '6px 10px';
      row.style.borderRadius = '8px';
      row.style.background = 'rgba(15,23,42,0.55)';
      row.style.border = '1px solid rgba(148,163,184,0.2)';
      row.style.fontSize = '12px';

      const left = document.createElement('div');
      left.style.display = 'flex';
      left.style.alignItems = 'center';
      left.style.gap = '8px';
      left.style.minWidth = '0';

      const status = String(job.status || 'QUEUED').toUpperCase();
      const colors = getBuildBadgeStyle(status);
      const badge = document.createElement('span');
      badge.textContent = status;
      badge.style.padding = '2px 7px';
      badge.style.borderRadius = '999px';
      badge.style.fontSize = '10px';
      badge.style.fontWeight = '700';
      badge.style.background = colors.bg;
      badge.style.border = `1px solid ${colors.border}`;
      badge.style.color = colors.color;
      left.appendChild(badge);

      const meta = document.createElement('span');
      const ver = job.version_name ? `v${job.version_name}` : 'v1.0.0';
      const shortId = job.id ? String(job.id).slice(0, 8) : '';
      meta.textContent = shortId ? `${ver} · ${shortId}` : ver;
      meta.style.color = '#e2e8f0';
      left.appendChild(meta);

      row.appendChild(left);

      if (status === 'SUCCESS') {
        const href = job.apk_url || (slugVal ? `/app/${encodeURIComponent(slugVal)}` : '');
        if (href) {
          const link = document.createElement('a');
          link.href = href;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = 'Descargar';
          link.style.color = '#38bdf8';
          link.style.fontWeight = '600';
          link.style.textDecoration = 'none';
          row.appendChild(link);
        }
      }

      container.appendChild(row);
    });
  }

  async function loadResellerApkBuilds() {
    const workspace = document.getElementById('v3-reseller-workspace');
    if (!workspace) return;
    ensureApkBuildWidgets();
    clearApkBuildsPoll();
    try {
      const data = await fetchJson('/api/reseller/v3/apk/builds');
      const builds = Array.isArray(data) ? data : (Array.isArray(data?.builds) ? data.builds : []);
      renderApkBuildsStatus(builds);
      const hasActive = builds.some((b) => {
        const s = String(b?.status || '').toUpperCase();
        return s === 'QUEUED' || s === 'BUILDING';
      });
      if (hasActive) {
        apkBuildsPollTimer = setTimeout(() => {
          loadResellerApkBuilds();
        }, 20000);
      }
    } catch {
      // Silencioso si el endpoint aún no responde
    }
  }

  async function saveResellerBrandPayload() {
    const theme = readThemeFromForm();
    const payload = {
      mode: document.getElementById('v3-service-mode')?.value || 'vip_only',
      slug: document.getElementById('v3-brand-slug')?.value.trim() || null,
      app_name: theme.app_name,
      package_name: document.getElementById('v3-brand-package-name')?.value.trim() || '',
      countries: parseCsvList('v3-brand-countries'),
      methods: parseCsvList('v3-brand-methods'),
      banner_html: document.getElementById('v3-banner-html-input')?.value || '',
      ui_theme: theme,
      in_app_notice: {
        enabled: Boolean(document.getElementById('v3-notice-enabled')?.checked),
        title: document.getElementById('v3-notice-title')?.value.trim() || '',
        body: document.getElementById('v3-notice-body')?.value.trim() || '',
        cta_label: document.getElementById('v3-notice-cta-label')?.value.trim() || '',
        cta_url: document.getElementById('v3-notice-cta-url')?.value.trim() || ''
      }
    };
    if (state.logoBase64) payload.logo_base64 = state.logoBase64;
    return fetchJson('/api/reseller/v3/brand', {
      method: 'PUT',
      body: JSON.stringify(payload)
    });
  }

  async function loadResellerBrand() {
    const workspace = document.getElementById('v3-reseller-workspace');
    if (!workspace) return;
    try {
      const data = await fetchJson('/api/reseller/v3/brand');
      const b = data.brand || {};
      const tier = data.effective_tier || {};
      let uiTheme = {};
      try { uiTheme = JSON.parse(b.ui_theme_json || '{}'); } catch { uiTheme = {}; }

      const setVal = (id, v) => { const el = document.getElementById(id); if (el && v !== undefined && v !== null) el.value = String(v); };
      initCatalogDropdowns();
      const serviceMode = b.service_mode === 'VIP_AND_FREE' ? 'hybrid' : 'vip_only';
      setVal('v3-service-mode', serviceMode);
      setVal('v3-brand-slug', b.slug || '');
      setVal('v3-theme-app-name', uiTheme.app_name || b.app_name || '');
      setVal('v3-brand-package-name', b.package_name || '');

      const pkgInput = document.getElementById('v3-brand-package-name');
      const pkgBadge = document.getElementById('v3-package-locked-badge');
      const locked = Boolean(b.package_locked);
      if (pkgInput) pkgInput.readOnly = locked;
      if (pkgBadge) pkgBadge.classList.toggle('hidden', !locked);

      const savedCountries = parseJsonIdList(b.countries_json);
      const savedMethods = parseJsonIdList(b.methods_json);
      setVal('v3-brand-countries', savedCountries.join(', '));
      setVal('v3-brand-methods', savedMethods.join(', '));
      if (state.dropdowns.countries) state.dropdowns.countries.setSelected(savedCountries);
      if (state.dropdowns.methods) state.dropdowns.methods.setSelected(savedMethods);
      await loadResellerCatalogOptions(serviceMode);

      setVal('v3-theme-primary-color', uiTheme.primary_color || '#00D4FF');
      setVal('v3-theme-secondary-color', uiTheme.secondary_color || '#0A1628');
      setVal('v3-theme-background-color', uiTheme.background_color || '#050B18');
      setVal('v3-theme-surface-color', uiTheme.surface_color || '#0F1A2E');
      setVal('v3-theme-text-color', uiTheme.text_color || '#F8FAFC');
      setVal('v3-theme-accent-color', uiTheme.accent_color || '#10B981');
      setVal('v3-theme-support-url', uiTheme.support_url || '');
      setVal('v3-theme-telegram-url', uiTheme.telegram_url || '');
      setVal('v3-theme-website-url', uiTheme.website_url || '');

      const bannerInput = document.getElementById('v3-banner-html-input');
      if (bannerInput) {
        bannerInput.value = b.banner_html_sanitized || '';
        bannerInput.dispatchEvent(new Event('input', { bubbles: true }));
      }

      if (b.logo_png_base64) {
        const img = document.getElementById('v3-logo-preview-img');
        if (img) {
          img.src = `data:image/png;base64,${b.logo_png_base64}`;
          img.classList.remove('hidden');
        }
      }

      const costEl = document.getElementById('v3-build-cost-notice');
      if (costEl) {
        const used = Number(b.builds_used_month || 0);
        const quota = Number(tier.build_quota || 0);
        const extraCost = Number(tier.extra_build_jcr || 2);
        costEl.textContent = used >= quota
          ? `Cuota mensual agotada (${used}/${quota}). Este build extra descontará ${extraCost} JCr.`
          : `Builds usados este mes: ${used}/${quota}. Próximo build incluido gratis.`;
      }

      updateCnameGuide();
      renderThemeStudioPreview();
      ensureApkBuildWidgets();
      loadResellerApkBuilds();
    } catch {
      renderThemeStudioPreview();
    }
  }

  function bindResellerWorkspace() {
    const workspace = document.getElementById('v3-reseller-workspace');
    if (!workspace) return;

    const previewInputIds = [
      'v3-theme-app-name',
      'v3-theme-primary-color',
      'v3-theme-secondary-color',
      'v3-theme-background-color',
      'v3-theme-surface-color',
      'v3-theme-text-color',
      'v3-theme-accent-color',
      'v3-notice-enabled',
      'v3-notice-title'
    ];
    previewInputIds.forEach((id) => {
      const el = document.getElementById(id);
      if (el && !el.dataset.v3Bound) {
        el.dataset.v3Bound = '1';
        el.addEventListener('input', () => renderThemeStudioPreview());
        el.addEventListener('change', () => renderThemeStudioPreview());
      }
    });

    const slugInput = document.getElementById('v3-brand-slug');
    if (slugInput && !slugInput.dataset.v3Bound) {
      slugInput.dataset.v3Bound = '1';
      slugInput.addEventListener('input', updateCnameGuide);
    }

    initCatalogDropdowns();
    const serviceModeSelect = document.getElementById('v3-service-mode');
    if (serviceModeSelect && !serviceModeSelect.dataset.v3Bound) {
      serviceModeSelect.dataset.v3Bound = '1';
      serviceModeSelect.addEventListener('change', () => {
        loadResellerCatalogOptions(serviceModeSelect.value);
      });
    }

    const logoInput = document.getElementById('v3-logo-file-input');
    if (logoInput && !logoInput.dataset.v3Bound) {
      logoInput.dataset.v3Bound = '1';
      logoInput.addEventListener('change', () => {
        const file = logoInput.files && logoInput.files[0];
        if (!file) return;
        if (file.type === 'image/svg+xml' || /\.svg$/i.test(file.name)) {
          logoInput.value = '';
          showToast('SVG no permitido. Sube PNG, JPEG o WebP.', 'error');
          return;
        }
        if (file.size > 2 * 1024 * 1024) {
          logoInput.value = '';
          showToast('El logo supera 2 MB.', 'error');
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          state.logoBase64 = String(reader.result || '');
          const img = document.getElementById('v3-logo-preview-img');
          if (img) {
            img.src = state.logoBase64;
            img.classList.remove('hidden');
          }
        };
        reader.readAsDataURL(file);
      });
    }

    const saveBtn = document.getElementById('v3-brand-save-btn');
    if (saveBtn && !saveBtn.dataset.v3Bound) {
      saveBtn.dataset.v3Bound = '1';
      saveBtn.addEventListener('click', async () => {
        try {
          const res = await saveResellerBrandPayload();
          showToast(`Marca blanca guardada. Versiones para deshacer: ${res.rollback_available ?? 0}.`, 'success');
        } catch (err) {
          showToast(err.message || 'Error al guardar marca blanca.', 'error');
        }
      });
    }

    const rollbackBtn = document.getElementById('v3-brand-rollback-btn');
    if (rollbackBtn && !rollbackBtn.dataset.v3Bound) {
      rollbackBtn.dataset.v3Bound = '1';
      rollbackBtn.addEventListener('click', async () => {
        try {
          await fetchJson('/api/reseller/v3/brand/rollback', { method: 'POST' });
          showToast('Diseño revertido a la versión anterior.', 'success');
          loadResellerBrand();
        } catch (err) {
          showToast(err.message || 'No hay versiones previas para deshacer.', 'error');
        }
      });
    }

    const compileBtn = document.getElementById('v3-compile-apk-btn');
    if (compileBtn && !compileBtn.dataset.v3Bound) {
      compileBtn.dataset.v3Bound = '1';
      ensureApkBuildWidgets();
      compileBtn.addEventListener('click', async () => {
        compileBtn.disabled = true;
        try {
          if (saveBtn && !saveBtn.disabled) {
            await saveResellerBrandPayload();
          }
          const versionInput = document.getElementById('v3-apk-version-name');
          const versionName = (versionInput?.value || '').trim() || '1.0.0';
          const body = { version_name: versionName };
          if (state.logoBase64) body.logo_base64 = state.logoBase64;
          const res = await fetchJson('/api/reseller/v3/apk/build', {
            method: 'POST',
            body: JSON.stringify(body)
          });
          showToast(`Compilación en cola (${res.job_id}). Package bloqueado.`, 'success');
          loadResellerBrand();
        } catch (err) {
          showToast(err.message || 'No se pudo iniciar la compilación APK.', 'error');
        } finally {
          compileBtn.disabled = state.readOnlyImpersonation;
        }
      });
    }

    const redeemForm = document.getElementById('v3-redeem-coupon-form');
    if (redeemForm && !redeemForm.dataset.v3Bound) {
      redeemForm.dataset.v3Bound = '1';
      redeemForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const code = document.getElementById('v3-redeem-coupon-code')?.value.trim().toUpperCase();
        if (!code) return;
        try {
          const res = await fetchJson('/api/reseller/v3/coupons/redeem', {
            method: 'POST',
            body: JSON.stringify({ code })
          });
          redeemForm.reset();
          showToast(`Cupón ${res.code} canjeado (${res.type}: ${res.value}).`, 'success');
        } catch (err) {
          showToast(err.message || 'No se pudo canjear el cupón.', 'error');
        }
      });
    }

    const quoteForm = document.getElementById('v3-topup-quote-form');
    if (quoteForm && !quoteForm.dataset.v3Bound) {
      quoteForm.dataset.v3Bound = '1';
      quoteForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (state.readOnlyImpersonation) {
          showToast(global.JoifI18n ? global.JoifI18n.t('read_only_blocked') : 'Solo lectura', 'warning');
          return;
        }
        const currency = document.getElementById('v3-quote-currency')?.value || 'ARS';
        const amount = Number(document.getElementById('v3-quote-amount')?.value || 0);
        if (!Number.isFinite(amount) || amount <= 0) {
          showToast('Ingresa un monto válido mayor a 0.', 'warning');
          return;
        }
        const btn = document.getElementById('v3-quote-submit-btn');
        if (btn) btn.disabled = true;
        try {
          const data = await fetchJson('/api/reseller/v3/topups/quote', {
            method: 'POST',
            body: JSON.stringify({ currency, amount })
          });
          state.activeQuote = data;
          const rateEl = document.getElementById('v3-quote-rate');
          const jcrEl = document.getElementById('v3-quote-jcr');
          const expEl = document.getElementById('v3-quote-expires');
          const resultEl = document.getElementById('v3-quote-result');
          if (rateEl) rateEl.textContent = `1 USDT = $${Number(data.rate_ars_per_usdt || 0).toLocaleString('es-AR')} ARS`;
          if (jcrEl) jcrEl.textContent = `${Number(data.amount_jcr || 0).toFixed(4)} JCr`;
          if (expEl) expEl.textContent = formatArgentinaDateTime(data.rate_locked_until_ms);
          if (resultEl) resultEl.classList.remove('hidden');
          showToast('Cotización congelada por 30 minutos.', 'success');
        } catch (err) {
          showToast(err.message || 'No se pudo cotizar la recarga.', 'error');
        } finally {
          if (btn) btn.disabled = state.readOnlyImpersonation;
        }
      });
    }

    const confirmForm = document.getElementById('v3-topup-confirm-form');
    if (confirmForm && !confirmForm.dataset.v3Bound) {
      confirmForm.dataset.v3Bound = '1';
      confirmForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (state.readOnlyImpersonation) {
          showToast(global.JoifI18n ? global.JoifI18n.t('read_only_blocked') : 'Solo lectura', 'warning');
          return;
        }
        const quote = state.activeQuote;
        if (!quote || !quote.request_id) {
          showToast('Primero cotizá el monto para bloquear la tasa.', 'warning');
          return;
        }
        const receiptRef = document.getElementById('v3-confirm-receipt-ref')?.value.trim() || '';
        if (!receiptRef) {
          showToast('Ingresa el número de comprobante o referencia.', 'warning');
          return;
        }
        const btn = document.getElementById('v3-confirm-submit-btn');
        if (btn) btn.disabled = true;
        try {
          const data = await fetchJson('/api/reseller/v3/topups/confirm', {
            method: 'POST',
            body: JSON.stringify({
              request_id: quote.request_id,
              external_receipt_ref: receiptRef
            })
          });
          state.activeQuote = null;
          confirmForm.reset();
          document.getElementById('v3-quote-result')?.classList.add('hidden');
          const msg = data.recalculated
            ? `Solicitud ${data.request_id} enviada (tasa recalculada por vencimiento de cotización).`
            : `Solicitud ${data.request_id} confirmada en revisión.`;
          showToast(msg, 'success');
        } catch (err) {
          showToast(err.message || 'No se pudo confirmar la solicitud.', 'error');
        } finally {
          if (btn) btn.disabled = state.readOnlyImpersonation;
        }
      });
    }

    const extractBtn = document.getElementById('v3-download-extract-btn');
    if (extractBtn && !extractBtn.dataset.v3Bound) {
      extractBtn.dataset.v3Bound = '1';
      extractBtn.addEventListener('click', async () => {
        extractBtn.disabled = true;
        try {
          const res = await fetch('/api/reseller/v3/extract.csv', { credentials: 'same-origin' });
          if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.error || `Error HTTP ${res.status}`);
          }
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'extracto-joif.csv';
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          showToast('Extracto CSV descargado.', 'success');
        } catch (err) {
          showToast(err.message || 'No se pudo descargar el extracto CSV.', 'error');
        } finally {
          extractBtn.disabled = false;
        }
      });
    }

    renderThemeStudioPreview();
    loadResellerBrand();
    loadResellerRechargeInfo();
  }

  function onTabActivated(tab) {
    if (tab === 'resellerAdmin') {
      loadAdminTiers();
      loadAdminCoupons();
      loadAdminRechargeConfig();
      loadAdminEmergencyNotice();
      renderFxBar();
    } else if (tab === 'resellerPortal') {
      loadResellerBrand();
      loadResellerRechargeInfo();
      renderFxBar();
    }
  }

  function refreshAll() {
    const role = global.currentAuthSession && global.currentAuthSession.role
      ? global.currentAuthSession.role
      : 'admin';
    renderFxBar();
    if (role === 'admin') {
      loadAdminTiers();
      loadAdminCoupons();
      loadAdminRechargeConfig();
      loadAdminEmergencyNotice();
    } else {
      loadResellerBrand();
      loadResellerRechargeInfo();
    }
  }

  function init() {
    applyI18n();
    renderFxBar();
    bindImpersonationControls();
    bindBannerPreview();
    bindMethodUniversalMacros();
    bindAdminPanel();
    bindResellerWorkspace();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  global.JoifV3UI = {
    createEl,
    fetchJson,
    renderFxBar,
    bindBannerPreview,
    insertMacro,
    resolveUniversalPayloadPreview,
    populatePreviewNodes,
    updateMethodPayloadPreview,
    renderThemeStudioPreview,
    setImpersonationMode,
    loadAdminTiers,
    loadAdminCoupons,
    loadAdminRechargeConfig,
    loadAdminEmergencyNotice,
    loadResellerBrand,
    loadResellerCatalogOptions,
    loadResellerRechargeInfo,
    onTabActivated,
    refreshAll
  };
})(window);
