/* ============================================================================
 * JOIF VPN — Panel Unificado de Catálogo Edge (Etapa 1C)
 * Archivo: public/catalog-ui.js
 * Seguridad: escapeHtml en todo texto dinámico, <iframe sandbox=""> para
 *            vista previa de tunnel_banner, cero secretos en DOM (solo
 *            fingerprints 12 chars), confirmación explícita/doble en acciones
 *            críticas.
 * ============================================================================ */
(function () {
  'use strict';

  const PROTOCOLS = [
    'ssh-proxy',
    'ssh-ssl',
    'ssh-ssl-payload',
    'ssh-direct',
    'udpcustom',
    'hysteria2',
    'slowdns'
  ];

  const ROUTING_TYPES = [
    { value: '', label: 'Sin clasificar' },
    { value: 'CLOUDFRONT_CDN', label: 'CloudFront CDN' },
    { value: 'CLOUDFLARE_WS', label: 'Cloudflare WebSocket' },
    { value: 'HOST_BUG', label: 'Host / Bug Operadora' },
    { value: 'SSL_SNI', label: 'SSL / TLS SNI' },
    { value: 'SSH_DIRECT', label: 'SSH Directo' }
  ];

  const COUNTRY_PRESETS = [
    { code: 'ALL', label: 'ALL — Global' },
    { code: 'AR', label: 'AR — Argentina' },
    { code: 'BR', label: 'BR — Brasil' },
    { code: 'CL', label: 'CL — Chile' },
    { code: 'MX', label: 'MX — México' },
    { code: 'CO', label: 'CO — Colombia' },
    { code: 'PE', label: 'PE — Perú' },
    { code: 'UY', label: 'UY — Uruguay' },
    { code: 'PY', label: 'PY — Paraguay' },
    { code: 'BO', label: 'BO — Bolivia' },
    { code: 'EC', label: 'EC — Ecuador' },
    { code: 'US', label: 'US — Estados Unidos' },
    { code: 'ES', label: 'ES — España' },
    { code: 'DE', label: 'DE — Alemania' }
  ];

  const OPERATOR_PRESETS = [
    'Universal',
    'Personal',
    'Claro',
    'Movistar',
    'Tuenti',
    'Vivo',
    'Tim',
    'Entel',
    'Telcel',
    'Tigo'
  ];

  const DNS_BADGE_CLASSES = [
    { value: 'recommended', label: 'Recomendado (Cian)' },
    { value: 'popular', label: 'Popular (Violeta)' },
    { value: 'security', label: 'Seguridad (Esmeralda)' },
    { value: '', label: 'Neutro (Sin color)' }
  ];

  const DNS_ICON_OPTIONS = [
    { value: 'fa-solid fa-bolt', label: 'Rayo (fa-solid fa-bolt)' },
    { value: 'fa-brands fa-google', label: 'Google (fa-brands fa-google)' },
    { value: 'fa-solid fa-shield-halved', label: 'Escudo (fa-solid fa-shield-halved)' },
    { value: 'fa-solid fa-shield-virus', label: 'Antivirus (fa-solid fa-shield-virus)' },
    { value: 'fa-solid fa-ban', label: 'Anti-Anuncios (fa-solid fa-ban)' },
    { value: 'fa-solid fa-globe', label: 'Globo (fa-solid fa-globe)' },
    { value: 'fa-solid fa-server', label: 'Servidor (fa-solid fa-server)' },
    { value: 'fa-solid fa-network-wired', label: 'Red (fa-solid fa-network-wired)' }
  ];

  const METHOD_TEMPLATES = {
    cloudfront: {
      name: 'CloudFront Multi-Split',
      routing_type: 'CLOUDFRONT_CDN',
      protocol: 'ssh-proxy',
      proxy_port: 80,
      ssh_port: 22,
      ssl_port: 443,
      sni: '',
      payload:
        'GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf][split]GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Keep-Alive[crlf]Upgrade: websocket[crlf][crlf]'
    },
    cloudflare_ws: {
      name: 'Cloudflare WebSocket 80',
      routing_type: 'CLOUDFLARE_WS',
      protocol: 'ssh-proxy',
      proxy_port: 80,
      ssh_port: 22,
      ssl_port: 443,
      sni: '',
      payload:
        'GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf][crlf]'
    },
    ssl_sni: {
      name: 'SSL/TLS SNI 443',
      routing_type: 'SSL_SNI',
      protocol: 'ssh-ssl',
      proxy_port: 443,
      ssh_port: 22,
      ssl_port: 443,
      sni: 'cdnjs.cloudflare.com',
      payload: ''
    },
    ssh_direct: {
      name: 'SSH Directo',
      routing_type: 'SSH_DIRECT',
      protocol: 'ssh-direct',
      proxy_port: 80,
      ssh_port: 22,
      ssl_port: 443,
      sni: '',
      payload: ''
    }
  };

  const MAX_APK_BYTES = 60 * 1024 * 1024;
  const OTA_LEGACY_CLIENT_WARN_BYTES = 40 * 1024 * 1024; // Límite de AppUpdateManager.kt en v1.1.0-alpha
  const KV_DAILY_BUDGET = 1000;

  // =========================================================================
  // ESTADO CENTRAL DEL MÓDULO
  // =========================================================================
  const store = {
    initialized: false,
    loaded: false,
    loading: false,
    unavailableError: null,
    activeTab: 'auspexOverview',

    draft: null,
    draftRevision: 0,
    published: null,
    publishedVersion: 0,
    publishedUpdatedAt: '',
    hasUnpublishedChanges: false,
    localDirty: false,
    liveStatus: null,
    history: [],
    kvWritesToday: 0,
    keyFingerprints: {},
    otaSlots: { r2_bound: false, prod: {}, beta: {} },
    edgeHealth: null,
    auspexSync: null,

    auditEvents: [],
    auditLoading: false,
    auditSearch: '',
    auditActionFilter: '',

    // Filtros Nodos
    nodeSearch: '',
    nodeCountryFilter: 'ALL',
    nodeTierFilter: 'ALL',
    nodeStatusFilter: 'ALL',

    // Filtros Métodos
    methodSearch: '',
    methodCountryFilter: 'ALL',
    methodOperatorFilter: 'ALL',
    methodRoutingFilter: 'ALL',

    // Contexto de edición de modales
    editingNodeCtx: null, // { regionIdx, serverIdx, isNew }
    editingMethodCtx: null, // { regionIdx, methodIdx, isNew }
    editingDnsIdx: -1, // -1 = nuevo

    // OTA
    otaLockUnlocked: false,
    otaUploading: false,

    // Confirm modal callback
    confirmResolve: null,
    confirmOpts: null
  };

  // =========================================================================
  // UTILIDADES SEGURAS (XSS-SAFE)
  // =========================================================================
  function esc(val) {
    if (typeof window.escapeHtml === 'function') return window.escapeHtml(val);
    if (val === null || val === undefined) return '';
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
      .replace(/`/g, '&#96;');
  }

  function toast(msg, type) {
    if (typeof window.showAdminToast === 'function') {
      window.showAdminToast(msg, type || 'info');
    }
  }

  function getCsrfToken() {
    if (typeof window.getAdminCsrfToken === 'function') return window.getAdminCsrfToken();
    const m = document.cookie.match(/(?:^|;\s*)joif_csrf=([^;]+)/);
    if (!m) return '';
    try {
      return decodeURIComponent(m[1]);
    } catch {
      return m[1];
    }
  }

  function deepClone(obj) {
    return obj ? JSON.parse(JSON.stringify(obj)) : obj;
  }

  function fmtDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('es-AR', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function fmtBytes(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function isValidIpv4(value) {
    const s = String(value || '').trim();
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return false;
    return s.split('.').every((part) => {
      if (part.length > 1 && part.startsWith('0')) return false;
      const n = Number(part);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }

  function slugId(prefix, raw) {
    const clean = String(raw || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '_')
      .replace(/^[_-]+|[_-]+$/g, '')
      .slice(0, 32);
    const rnd = Math.floor(100 + Math.random() * 900);
    return clean ? `${prefix}_${clean}` : `${prefix}_${Date.now().toString(36)}_${rnd}`;
  }

  // Sanitizador estricto espejo de joif-vpn-panel/src/schema.js para vista previa en <iframe sandbox="">
  const ALLOWED_BANNER_TAGS = new Set([
    'div', 'h1', 'h2', 'h3', 'h4', 'p', 'span', 'b', 'strong', 'small', 'br', 'a', 'font'
  ]);
  const DANGEROUS_BLOCK_RE =
    /<(script|style|iframe|svg|math|object|embed|applet|template|textarea|title|noscript|noembed)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;
  const DANGEROUS_OPEN_RE =
    /<\/?(script|style|iframe|svg|math|object|embed|applet|template|textarea|title|noscript|noembed)\b[^>]*>?/gi;
  const BANNER_ATTR_RE =
    /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  const SAFE_COLOR_RE = /^(?:#[0-9a-f]{3}|#[0-9a-f]{6}|#[0-9a-f]{8}|[a-z]{3,20})$/i;
  const FORBIDDEN_STYLE_RE =
    /(?:expression\s*\(|url\s*\(|javascript\s*:|vbscript\s*:|data\s*:|@import|-moz-binding|behavior\s*:|binding\s*:)/i;

  function sanitizeBannerHtmlClient(raw) {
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
        .replace(DANGEROUS_BLOCK_RE, '')
        .replace(DANGEROUS_OPEN_RE, '');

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
            if (safeStyle && !FORBIDDEN_STYLE_RE.test(safeStyle)) {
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
            if (SAFE_COLOR_RE.test(c)) {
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

  function buildSandboxedBannerSrcdoc(rawHtml, nodeTitle) {
    const clean = sanitizeBannerHtmlClient(rawHtml);
    const titleSafe = esc(nodeTitle || 'JOIF VPN');
    const bodyContent = clean
      ? clean
      : '<span style="color:#64748b;font-style:italic;">Sin banner configurado (se mostrará el banner global o texto estándar de conexión).</span>';

    return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: #060b16;
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 12px;
    line-height: 1.45;
    overflow-x: hidden;
  }
  .phone-bar {
    display: flex; align-items: center; justify-content: space-between;
    padding: 6px 10px;
    background: #0b1224;
    border-bottom: 1px solid rgba(34,211,238,0.18);
    font-size: 10px; color: #94a3b8;
  }
  .pill { color: #10b981; font-weight: 700; }
  .console {
    padding: 10px 12px;
    font-size: 12px;
    word-break: break-word;
  }
  .log-line {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 10px;
    color: #64748b;
    margin-bottom: 6px;
  }
  .banner-box {
    background: rgba(15, 23, 42, 0.9);
    border: 1px solid rgba(34, 211, 238, 0.22);
    border-radius: 10px;
    padding: 10px;
  }
  a { color: #22d3ee; pointer-events: none; }
  h1,h2,h3,h4,p { margin: 0 0 6px 0; }
</style>
</head>
<body>
  <div class="phone-bar">
    <span>JOIF VPN · ${titleSafe}</span>
    <span class="pill">● CONECTADO</span>
  </div>
  <div class="console">
    <div class="log-line">[12:04:11] SSH Tunnel establecido · UDPGW OK</div>
    <div class="banner-box">${bodyContent}</div>
  </div>
</body>
</html>`;
  }

  function updateBannerIframe(iframeId, rawHtml, nodeTitle) {
    const iframe = document.getElementById(iframeId);
    if (!iframe) return;
    // Refuerzo defensivo: sandbox siempre vacío (sin scripts, sin same-origin, sin top-nav)
    iframe.setAttribute('sandbox', '');
    iframe.srcdoc = buildSandboxedBannerSrcdoc(rawHtml, nodeTitle);
  }

  // =========================================================================
  // PETICIONES AUTENTICADAS AL BACKEND DE CENTRAL-PORTAL
  // =========================================================================
  async function apiJson(url, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const csrfToken = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' ? getCsrfToken() : '';
    const headers = {
      Accept: 'application/json',
      ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    const res = await fetch(url, { ...options, headers, credentials: 'same-origin' });
    if (res.status === 401 || res.status === 403) {
      if (typeof window.adminLogout === 'function' && url.startsWith('/api/admin/')) {
        // Solo cerrar sesión si el error es del propio portal y no un 403 upstream de read-only
        const cloneData = await res.clone().json().catch(() => ({}));
        if (cloneData?.code !== 'LEGACY_ADMIN_READONLY') {
          window.adminLogout();
        }
      }
    }
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function ensureDraftShape(cat) {
    const base = cat && typeof cat === 'object' ? deepClone(cat) : {};
    if (!Array.isArray(base.node_regions)) {
      base.node_regions = Array.isArray(base.regions) ? deepClone(base.regions) : [];
    }
    base.node_regions = base.node_regions.map((r, i) => ({
      name: String(r?.name || `Región ${i + 1}`),
      servers: Array.isArray(r?.servers) ? r.servers : []
    }));
    if (!Array.isArray(base.method_regions)) {
      base.method_regions = [];
    }
    base.method_regions = base.method_regions.map((r, i) => ({
      name: String(r?.name || `Operadora ${i + 1}`),
      servers: Array.isArray(r?.servers) ? r.servers : []
    }));
    if (!Array.isArray(base.dns_presets)) {
      base.dns_presets = [];
    }
    if (!base.app_update || typeof base.app_update !== 'object') {
      base.app_update = {
        enabled: false,
        latest_version_code: 1,
        latest_version_name: '1.0.0-alpha',
        min_version_code: 1,
        apk_url: '',
        sha256: '',
        changelog: ''
      };
    }
    base.regions = base.node_regions;
    return base;
  }

  function markDraftDirty() {
    store.localDirty = true;
    store.hasUnpublishedChanges = true;
    if (store.draft) {
      store.draft.regions = store.draft.node_regions;
    }
    renderDraftBar();
    syncRawJsonEditor();
  }

  // =========================================================================
  // CARGA DE ESTADO DEL CATÁLOGO
  // =========================================================================
  async function loadState(opts = {}) {
    if (store.loading && !opts.force) return;
    store.loading = true;
    renderDashboardEdgeBlock();

    try {
      const { ok, status, data } = await apiJson('/api/admin/catalog/state');
      if (!ok) {
        store.unavailableError = data?.error || `No se pudo cargar el estado del catálogo (HTTP ${status}).`;
        store.edgeHealth = data?.edge_health || { ok: false, status, latency_ms: 0, url: 'https://api.joif.net' };
        renderDashboardEdgeBlock();
        renderUnavailableAlerts();
        return;
      }

      store.unavailableError = null;
      store.loaded = true;

      if (!opts.preserveLocal || !store.localDirty) {
        store.draft = ensureDraftShape(data.draft || data.published);
        store.localDirty = false;
      }
      store.draftRevision = Number(data.draft_revision ?? 0);
      store.published = ensureDraftShape(data.published);
      store.publishedVersion = Number(data.published_version ?? data.published?.version ?? 0);
      store.publishedUpdatedAt = data.published_updated_at || data.published?.updated_at || '';
      store.hasUnpublishedChanges = Boolean(data.has_unpublished_changes) || store.localDirty;
      store.liveStatus = data.live_status || null;
      store.history = Array.isArray(data.history) ? data.history : [];
      store.kvWritesToday = Number(data.kv_writes_today ?? 0);
      store.keyFingerprints = data.key_fingerprints || {};
      store.otaSlots = data.ota_slots || { r2_bound: false, prod: {}, beta: {} };
      store.edgeHealth = data.edge_health || null;
      store.auspexSync = data.auspex_sync || null;

      renderUnavailableAlerts();
      renderDraftBar();
      renderDashboardEdgeBlock();
      renderActiveTab();
    } catch (err) {
      store.unavailableError = err?.message || 'Error de red consultando el catálogo.';
      renderDashboardEdgeBlock();
      renderUnavailableAlerts();
    } finally {
      store.loading = false;
    }
  }

  function renderUnavailableAlerts() {
    const ids = [
      'catalogNodesAlert',
      'catalogMethodsAlert',
      'catalogDnsAlert',
      'catalogOtaAlert',
      'catalogSettingsAlert',
      'catalogAuditAlert'
    ];
    ids.forEach((id) => {
      const el = document.getElementById(id);
      if (!el) return;
      if (store.unavailableError) {
        el.classList.remove('hidden');
        const msgEl = el.querySelector('[data-alert-msg]');
        if (msgEl) msgEl.textContent = store.unavailableError;
      } else {
        el.classList.add('hidden');
      }
    });
  }

  // =========================================================================
  // BARRA PERSISTENTE DE BORRADOR (has_unpublished_changes / localDirty)
  // =========================================================================
  function renderDraftBar() {
    const bar = document.getElementById('catalogDraftBar');
    if (!bar) return;

    const shouldShow = store.loaded && (store.hasUnpublishedChanges || store.localDirty);
    if (!shouldShow) {
      bar.classList.add('hidden');
      return;
    }

    bar.classList.remove('hidden');
    const titleEl = document.getElementById('draftBarStatusText');
    const subEl = document.getElementById('draftBarSubText');
    const saveBtn = document.getElementById('btnDraftBarSave');

    if (titleEl) {
      titleEl.textContent = store.localDirty
        ? `Borrador Rev #${store.draftRevision} — Cambios locales sin guardar`
        : `Borrador Rev #${store.draftRevision} (sin publicar)`;
    }
    if (subEl) {
      subEl.textContent = store.localDirty
        ? `Publicada en App: v${store.publishedVersion}. Guarda el borrador o publica directo para aplicar en api.joif.net.`
        : `Guardado en Cloudflare KV. Publicada actualmente en App: v${store.publishedVersion}.`;
    }
    if (saveBtn) {
      saveBtn.className = store.localDirty
        ? 'px-3.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-extrabold text-xs transition flex items-center gap-1.5 shadow-lg shadow-amber-500/20'
        : 'px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 font-bold text-xs transition flex items-center gap-1.5';
    }
  }

  // =========================================================================
  // GUARDAR BORRADOR (CON CONTROL OPTIMISTA 409 CONFLICT)
  // =========================================================================
  async function saveDraft(opts = {}) {
    if (!store.draft) {
      toast('Aún no se ha cargado el borrador del catálogo.', 'warning');
      return { ok: false };
    }
    const saveBtn = document.getElementById('btnDraftBarSave');
    if (saveBtn) saveBtn.disabled = true;

    try {
      const payload = {
        draft_revision: store.draftRevision,
        catalog: store.draft
      };
      const { ok, status, data } = await apiJson('/api/admin/catalog/draft', {
        method: 'PUT',
        body: JSON.stringify(payload)
      });

      if (status === 409) {
        openConflictModal(data?.current_revision);
        return { ok: false, conflict: true, current_revision: data?.current_revision };
      }

      if (!ok) {
        const errMsg = data?.error || `Error guardando borrador (HTTP ${status})`;
        if (!opts.silentError) toast(errMsg, 'error');
        return { ok: false, error: errMsg, data };
      }

      store.draftRevision = Number(data?.draft_revision ?? store.draftRevision + 1);
      if (data?.draft) {
        store.draft = ensureDraftShape(data.draft);
      }
      store.localDirty = false;
      store.hasUnpublishedChanges = true;
      renderDraftBar();
      syncRawJsonEditor();
      if (!opts.silentSuccess) {
        toast(`Borrador guardado en servidor (Rev #${store.draftRevision}).`, 'success');
      }
      return { ok: true, draft_revision: store.draftRevision };
    } catch (err) {
      toast('Error guardando borrador: ' + err.message, 'error');
      return { ok: false, error: err.message };
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  function openConflictModal(serverRev) {
    openConfirmModal({
      tone: 'warning',
      icon: 'fa-code-branch',
      title: 'Conflicto de Edición Concurrente (409)',
      bodyHtml: `
        <p class="text-slate-300 text-xs leading-relaxed">
          Otro administrador (u otra pestaña) guardó cambios en el borrador mientras editabas.
          Para evitar pisar cambios a ciegas, el servidor bloqueó el guardado.
        </p>
        <div class="grid grid-cols-2 gap-3 text-xs font-mono mt-3">
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-slate-500 block text-[10px]">TU REVISIÓN LOCAL</span>
            <span class="text-amber-300 font-bold text-sm">Rev #${Number(store.draftRevision)}</span>
          </div>
          <div class="p-3 rounded-xl bg-slate-900 border border-amber-500/30">
            <span class="text-slate-500 block text-[10px]">REVISIÓN EN SERVIDOR</span>
            <span class="text-emerald-300 font-bold text-sm">Rev #${esc(serverRev ?? '?')}</span>
          </div>
        </div>
        <p class="text-[11px] text-slate-400 mt-3">
          Recarga el estado actual desde el servidor para revisar la última revisión antes de volver a editar.
        </p>
      `,
      confirmLabel: 'Recargar Estado del Servidor',
      confirmClass: 'bg-amber-500 hover:bg-amber-400 text-slate-950',
      onConfirm: async () => {
        store.localDirty = false;
        await loadState({ force: true });
        toast('Estado recargado desde el servidor sin sobrescribir.', 'info');
      }
    });
  }

  // =========================================================================
  // PUBLICACIÓN ATÓMICA (POST /api/admin/catalog/publish)
  // =========================================================================
  function countNodesAndMethods(cat) {
    const nodeRegions = Array.isArray(cat?.node_regions) ? cat.node_regions : [];
    const methodRegions = Array.isArray(cat?.method_regions) ? cat.method_regions : [];
    let totalNodes = 0;
    let prodNodes = 0;
    let betaNodes = 0;
    nodeRegions.forEach((r) => {
      (r.servers || []).forEach((s) => {
        totalNodes += 1;
        if (s.beta_only) betaNodes += 1;
        else prodNodes += 1;
      });
    });
    let totalMethods = 0;
    let activeProdMethods = 0;
    methodRegions.forEach((r) => {
      (r.servers || []).forEach((m) => {
        totalMethods += 1;
        if (m.enabled !== false && !m.beta_only) activeProdMethods += 1;
      });
    });
    return { totalNodes, prodNodes, betaNodes, totalMethods, activeProdMethods };
  }

  function openPublishConfirm() {
    if (!store.draft) {
      toast('Carga el catálogo antes de publicar.', 'warning');
      return;
    }

    const stats = countNodesAndMethods(store.draft);
    const nextVer = Math.max(store.publishedVersion, Number(store.liveStatus?.effective_version || 0)) + 1;
    const draftOta = store.draft.app_update || {};
    const pubOta = store.published?.app_update || {};
    const otaActivating = Boolean(draftOta.enabled) && !Boolean(pubOta.enabled);
    const minCodeRaised =
      Boolean(draftOta.enabled) && Number(draftOta.min_version_code || 1) > Number(pubOta.min_version_code || 1);
    const requiresDouble = otaActivating || minCodeRaised;

    const otaWarningHtml = requiresDouble
      ? `
        <div class="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-200 text-xs mt-3 space-y-1">
          <p class="font-bold text-rose-300 flex items-center gap-1.5">
            <i class="fa-solid fa-shield-exclamation"></i>
            Atención: Cambio Crítico de OTA en Producción
          </p>
          <p class="text-[11px] text-rose-200/90">
            ${minCodeRaised
              ? `Estás elevando <b>min_version_code</b> de <code>${Number(pubOta.min_version_code || 1)}</code> a <code>${Number(draftOta.min_version_code || 1)}</code>. Las apps antiguas quedarán obligadas a actualizar.`
              : `Estás activando <b>app_update.enabled = true</b> en producción (v${esc(draftOta.latest_version_name)} · code ${Number(draftOta.latest_version_code || 1)}).`}
          </p>
        </div>`
      : '';

    openConfirmModal({
      tone: requiresDouble ? 'danger' : 'cyan',
      icon: 'fa-rocket',
      title: `Publicar Cambios en App (v${nextVer})`,
      bodyHtml: `
        <p class="text-xs text-slate-300 leading-relaxed">
          Se publicará atómicamente el borrador en <code class="text-cyan-300 font-mono">api.joif.net</code>,
          cifrando los canales <b>prod</b> y <b>beta</b> en AES-256-GCM y guardando un snapshot inmutable en R2.
        </p>
        <div class="grid grid-cols-3 gap-2.5 text-xs font-mono mt-3">
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">NODOS PROD / BETA</span>
            <span class="text-white font-bold">${stats.prodNodes} / ${stats.betaNodes}</span>
          </div>
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">MÉTODOS ACTIVOS</span>
            <span class="text-emerald-300 font-bold">${stats.activeProdMethods}</span>
          </div>
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">OTA PROD</span>
            <span class="${draftOta.enabled ? 'text-amber-300' : 'text-slate-400'} font-bold">${draftOta.enabled ? `v${esc(draftOta.latest_version_name)}` : 'Inactiva'}</span>
          </div>
        </div>
        ${store.localDirty ? '<p class="text-[11px] text-amber-300 mt-2.5"><i class="fa-solid fa-floppy-disk mr-1"></i>Tus cambios locales se guardarán automáticamente como borrador antes de publicar.</p>' : ''}
        ${otaWarningHtml}
      `,
      requireCheckbox: true,
      checkboxLabel: 'Confirmo que revisé los cambios y deseo publicarlos en la App.',
      requireKeyword: minCodeRaised ? 'PUBLICAR' : '',
      confirmLabel: `Publicar v${nextVer} en App`,
      confirmClass: requiresDouble
        ? 'bg-rose-600 hover:bg-rose-500 text-white'
        : 'bg-gradient-to-r from-cyan-500 to-emerald-500 hover:from-cyan-400 hover:to-emerald-400 text-white',
      keepOpenOnError: true,
      onConfirm: async (setModalError) => {
        if (store.localDirty || store.draftRevision === 0) {
          const saveRes = await saveDraft({ silentSuccess: true, silentError: true });
          if (!saveRes.ok) {
            if (saveRes.conflict) return false;
            setModalError(saveRes.error || 'No se pudo guardar el borrador antes de publicar.');
            return false;
          }
        }

        const { ok, status, data } = await apiJson('/api/admin/catalog/publish', {
          method: 'POST',
          body: JSON.stringify({
            expected_draft_revision: store.draftRevision,
            reason: 'PORTAL_PUBLISH'
          })
        });

        if (status === 409) {
          closeConfirmModal();
          openConflictModal(data?.current_revision);
          return false;
        }

        if (!ok) {
          const errList = Array.isArray(data?.errors) && data.errors.length > 0 ? data.errors : [data?.error || `Error publicando (HTTP ${status})`];
          const html = `
            <p class="font-bold text-rose-300 mb-1.5">
              <i class="fa-solid fa-ban mr-1"></i>
              ${data?.code === 'PRE_PUBLISH_GUARD_FAILED' ? 'Guardia Pre-Publicación bloqueó la publicación:' : 'Error al publicar:'}
            </p>
            <ul class="list-disc pl-4 space-y-1 text-[11px] text-rose-200">
              ${errList.map((e) => `<li>${esc(e)}</li>`).join('')}
            </ul>
          `;
          setModalError(html, true);
          return false;
        }

        toast(`Catálogo v${data?.version ?? nextVer} publicado en api.joif.net.`, 'success');
        store.localDirty = false;
        store.hasUnpublishedChanges = false;
        await loadState({ force: true });
        return true;
      }
    });
  }

  // =========================================================================
  // DASHBOARD & SEMÁFORO — BLOQUE ESTADO DEL CATÁLOGO EDGE (api.joif.net)
  // =========================================================================
  function renderDashboardEdgeBlock() {
    const container = document.getElementById('dashboardEdgeCatalogCard');
    if (!container) return;

    const eh = store.edgeHealth;
    const sync = store.auspexSync;
    const pubVer = store.publishedVersion;
    const pubAt = store.publishedUpdatedAt;
    const ota = store.published?.app_update || store.draft?.app_update || {};
    const kvWrites = Number(store.kvWritesToday || 0);
    const kvPct = Math.min(100, Math.round((kvWrites / KV_DAILY_BUDGET) * 100));
    const kvHigh = kvPct >= 75;
    const kvCrit = kvPct >= 90;

    let healthBadge = '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-800 text-slate-400 border border-slate-700">Consultando...</span>';
    if (eh) {
      if (eh.ok) {
        healthBadge = `<span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"><span class="w-2 h-2 rounded-full bg-emerald-400 pulse-dot"></span>ONLINE · ${Number(eh.latency_ms || 0)} ms</span>`;
      } else {
        healthBadge = `<span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-rose-500/15 text-rose-300 border border-rose-500/35"><span class="w-2 h-2 rounded-full bg-rose-400"></span>OFFLINE (${esc(eh.error || eh.status || 'ERR')})</span>`;
      }
    }

    let syncBadge = '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-800 text-slate-400 border border-slate-700">Sin verificar</span>';
    let syncDetail = 'Sincronía entre flota Auspex y catálogo publicado.';
    if (sync) {
      if (!sync.configured) {
        syncBadge = '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-800 text-slate-300 border border-slate-700">Auspex no configurado</span>';
      } else if (!sync.reachable) {
        syncBadge = '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/35">Auspex inaccesible</span>';
      } else if (sync.in_sync) {
        syncBadge = '<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"><i class="fa-solid fa-check"></i> Sincronizado</span>';
        syncDetail = `${Number(sync.auspex_online_count || 0)} online · ${Number(sync.auspex_draining_count || 0)} draining reflejados en Edge.`;
      } else {
        const miss = Array.isArray(sync.missing_in_catalog) ? sync.missing_in_catalog : [];
        const extra = Array.isArray(sync.extra_in_catalog) ? sync.extra_in_catalog : [];
        syncBadge = '<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/35"><i class="fa-solid fa-triangle-exclamation"></i> Desfasado</span>';
        const parts = [];
        if (miss.length > 0) parts.push(`Faltan en catálogo: ${miss.join(', ')}`);
        if (extra.length > 0) parts.push(`Sobrantes en catálogo: ${extra.join(', ')}`);
        syncDetail = parts.join(' · ') || 'Diferencia detectada entre Auspex y el catálogo publicado.';
      }
    }

    const otaLabel = ota.latest_version_name ? `v${esc(ota.latest_version_name)}` : 'Sin OTA';
    const otaStateBadge = ota.enabled
      ? '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">ACTIVA</span>'
      : '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">INACTIVA</span>';

    const kvBarColor = kvCrit ? 'bg-rose-500' : (kvHigh ? 'bg-amber-400' : 'bg-cyan-500');
    const kvTextColor = kvCrit ? 'text-rose-300' : (kvHigh ? 'text-amber-300' : 'text-slate-300');

    const errorBanner = store.unavailableError
      ? `<div class="rounded-xl p-3 bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex items-center justify-between gap-2">
           <span><i class="fa-solid fa-triangle-exclamation text-amber-400 mr-1.5"></i>${esc(store.unavailableError)}</span>
           <button type="button" data-catalog-action="reload-state" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 font-bold text-[11px]">Reintentar</button>
         </div>`
      : '';

    container.innerHTML = `
      <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-500/25 to-teal-400/25 border border-cyan-500/35 flex items-center justify-center text-cyan-300 shrink-0">
            <i class="fa-solid fa-cloud-bolt text-base"></i>
          </div>
          <div>
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="text-sm sm:text-base font-extrabold text-white">Estado del Catálogo Edge (<span class="font-mono text-cyan-300">api.joif.net</span>)</h3>
              ${healthBadge}
            </div>
            <p class="text-xs text-slate-400 mt-0.5">Catálogo cifrado AES-256-GCM en Cloudflare Workers + KV/R2.</p>
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" data-catalog-action="reload-state" class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold text-xs transition flex items-center gap-1.5">
            <i class="fa-solid fa-arrows-rotate ${store.loading ? 'fa-spin' : ''}"></i> Refrescar Edge
          </button>
          <button type="button" data-catalog-action="goto-tab" data-tab="catalogNodes" class="px-3 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 font-bold text-xs transition flex items-center gap-1.5">
            <i class="fa-solid fa-sliders"></i> Gestionar Catálogo
          </button>
        </div>
      </div>

      ${errorBanner}

      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div class="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800">
          <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Versión Publicada</span>
          <div class="flex items-baseline gap-2 mt-1">
            <span class="text-2xl font-extrabold font-mono text-white">${pubVer > 0 ? `v${pubVer}` : '—'}</span>
            ${store.hasUnpublishedChanges ? '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30">Borrador pendiente</span>' : ''}
          </div>
          <span class="text-[11px] text-slate-500 block mt-1">Última pub.: ${esc(fmtDate(pubAt))}</span>
        </div>

        <div class="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800">
          <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Actualización OTA App</span>
          <div class="flex items-center gap-2 mt-1.5">
            <span class="text-lg font-extrabold font-mono text-cyan-300 truncate">${otaLabel}</span>
            ${otaStateBadge}
          </div>
          <span class="text-[11px] text-slate-500 font-mono block mt-1">code ${Number(ota.latest_version_code || 0)} · min ${Number(ota.min_version_code || 0)}</span>
        </div>

        <div class="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800">
          <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Sincronía Auspex ↔ Catálogo</span>
          <div class="mt-1.5">${syncBadge}</div>
          <span class="text-[11px] text-slate-400 block mt-1.5 truncate" title="${esc(syncDetail)}">${esc(syncDetail)}</span>
        </div>

        <div class="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800">
          <div class="flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400">
            <span>Presupuesto KV Hoy</span>
            <span class="font-mono ${kvTextColor}">${kvWrites} / ${KV_DAILY_BUDGET}</span>
          </div>
          <div class="w-full h-2 bg-slate-900 rounded-full overflow-hidden border border-slate-800 mt-2.5">
            <div class="h-full ${kvBarColor} rounded-full transition-all duration-500" style="width:${kvPct}%"></div>
          </div>
          <span class="text-[11px] ${kvHigh ? 'text-amber-300 font-semibold' : 'text-slate-500'} block mt-1.5">
            ${kvCrit ? '⚠️ Cerca del tope diario gratuito (1000 escrituras/día)' : (kvHigh ? '⚠️ Uso elevado (>= 75% del cupo diario KV)' : `${kvPct}% del cupo diario gratuito Cloudflare KV`)}
          </span>
        </div>
      </div>
    `;
  }

  // =========================================================================
  // TAB 1: NODOS & REGIONES (VIP ARRIBA / FREE ABAJO + ENLACE FLOTA VPS)
  // =========================================================================
  function getAuspexFleetIndex() {
    const byId = new Map();
    const byHost = new Map();

    // 1. Telemetría live_status desde Worker
    const liveList = Array.isArray(store.liveStatus?.servers) ? store.liveStatus.servers : [];
    liveList.forEach((s) => {
      if (!s) return;
      const sid = String(s.id || s.server_id || '').trim();
      const shost = String(s.host || s.server || '').trim().toLowerCase();
      const entry = {
        id: sid,
        host: shost,
        tier: String(s.tier || '').toUpperCase(),
        online_count: Number(s.online_count ?? 0),
        max_capacity: Number(s.max_capacity ?? 0),
        draining: Boolean(s.draining),
        saturated: Boolean(s.saturated),
        status: s.draining ? 'DRAINING' : 'ONLINE',
        cpu_pct: null,
        ram_pct: null
      };
      if (sid) byId.set(sid, entry);
      if (shost) byHost.set(shost, entry);
    });

    // 2. Telemetría enriquecida en vivo desde Auspex Overview (incluye CPU/RAM y status exacto)
    const fleet = Array.isArray(window.auspexOverviewCache?.servers)
      ? window.auspexOverviewCache.servers
      : Array.isArray(window.auspexOverviewCache?.nodes)
        ? window.auspexOverviewCache.nodes
        : [];
    fleet.forEach((s) => {
      if (!s) return;
      const sid = String(s.server_id || s.id || '').trim();
      const shost = String(s.host || '').trim().toLowerCase();
      const existing = (sid && byId.get(sid)) || (shost && byHost.get(shost)) || {};
      const merged = {
        ...existing,
        id: sid || existing.id || '',
        host: shost || existing.host || '',
        tier: String(s.tier || existing.tier || '').toUpperCase(),
        online_count: Number(s.online_users ?? existing.online_count ?? 0),
        max_capacity: Number(s.max_capacity ?? existing.max_capacity ?? 0),
        status: String(s.status || existing.status || 'OFFLINE').toUpperCase(),
        draining: String(s.status || '').toUpperCase() === 'DRAINING' || Boolean(existing.draining),
        saturated: Boolean(existing.saturated) || (Number(s.max_capacity) > 0 && Number(s.online_users) >= Number(s.max_capacity)),
        cpu_pct: s.cpu_pct !== undefined && s.cpu_pct !== null ? Number(s.cpu_pct) : existing.cpu_pct,
        ram_pct: s.ram_pct !== undefined && s.ram_pct !== null ? Number(s.ram_pct) : existing.ram_pct,
        raw_auspex: s
      };
      if (sid) byId.set(sid, merged);
      if (shost) byHost.set(shost, merged);
    });

    return { byId, byHost };
  }

  function resolveTelemetryForNode(srv, idxMap) {
    const sid = String(srv?.id || '').trim();
    const shost = String(srv?.host || srv?.server || '').trim().toLowerCase();
    return (sid && idxMap.byId.get(sid)) || (shost && idxMap.byHost.get(shost)) || null;
  }

  function renderNodesTab() {
    const root = document.getElementById('catalogNodesContainer');
    if (!root) return;
    if (!store.draft) {
      root.innerHTML = '<div class="card-glass rounded-2xl p-8 text-center text-slate-400 text-xs"><i class="fa-solid fa-circle-notch fa-spin text-cyan-400 mr-2"></i>Cargando nodos del catálogo...</div>';
      return;
    }

    const idxMap = getAuspexFleetIndex();
    const allItems = [];
    const countries = new Set();

    (store.draft.node_regions || []).forEach((reg, rIdx) => {
      (reg.servers || []).forEach((srv, sIdx) => {
        const live = resolveTelemetryForNode(srv, idxMap);
        const isAuspex = String(srv.source || '').toLowerCase() === 'auspex' || Boolean(live);
        const effectiveTier = (isAuspex && live?.tier) ? live.tier : String(srv.tier || 'ALL').toUpperCase();
        const country = String(srv.country_code || 'AR').toUpperCase();
        countries.add(country);

        allItems.push({
          regionIdx: rIdx,
          serverIdx: sIdx,
          regionName: reg.name || 'Sin región',
          srv,
          live,
          isAuspex,
          effectiveTier,
          country
        });
      });
    });

    // Actualizar opciones de país en filtro
    const countrySelect = document.getElementById('catalogNodeCountryFilter');
    if (countrySelect) {
      const prev = store.nodeCountryFilter;
      const sortedCountries = [...countries].sort();
      countrySelect.innerHTML = `<option value="ALL">Todos los Países (${sortedCountries.length})</option>` +
        sortedCountries.map((c) => `<option value="${esc(c)}" ${c === prev ? 'selected' : ''}>${esc(c)}</option>`).join('');
    }

    const q = store.nodeSearch.trim().toLowerCase();
    const filtered = allItems.filter((item) => {
      if (store.nodeCountryFilter !== 'ALL' && item.country !== store.nodeCountryFilter) return false;
      if (store.nodeTierFilter !== 'ALL' && item.effectiveTier !== store.nodeTierFilter) return false;
      if (store.nodeStatusFilter === 'BETA' && !item.srv.beta_only) return false;
      if (store.nodeStatusFilter === 'DRAINING' && !(item.live?.draining || item.srv.draining)) return false;
      if (store.nodeStatusFilter === 'ONLINE') {
        const st = item.live?.status || (item.srv.draining ? 'DRAINING' : 'ONLINE');
        if (st !== 'ONLINE') return false;
      }
      if (q) {
        const hay = `${item.srv.name} ${item.srv.id} ${item.srv.host} ${item.regionName} ${item.country}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const vipNodes = filtered.filter((x) => x.effectiveTier === 'VIP');
    const freeNodes = filtered.filter((x) => x.effectiveTier === 'FREE');
    const allTierNodes = filtered.filter((x) => x.effectiveTier !== 'VIP' && x.effectiveTier !== 'FREE');

    const renderNodeCard = (item) => {
      const { srv, live, isAuspex, effectiveTier, regionName, regionIdx, serverIdx } = item;
      const sourceBadge = isAuspex
        ? '<span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">AUSPEX</span>'
        : '<span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-slate-800 text-slate-300 border border-slate-700">MANUAL</span>';

      const tierBadge = effectiveTier === 'VIP'
        ? '<span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-amber-500/15 text-amber-300 border border-amber-500/35">⭐ VIP</span>'
        : effectiveTier === 'FREE'
          ? '<span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-violet-500/15 text-violet-300 border border-violet-500/35">🎁 FREE</span>'
          : '<span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">🌐 ALL</span>';

      const betaBadge = srv.beta_only
        ? '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-500/35">Solo Beta</span>'
        : '';

      let liveChip = '<span class="text-[11px] text-slate-500 font-mono">Nodo estático / sin telemetría Auspex</span>';
      if (live) {
        const st = live.draining ? 'DRAINING' : (live.status || 'ONLINE');
        const stColor = st === 'ONLINE'
          ? 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30'
          : st === 'DRAINING'
            ? 'text-amber-300 bg-amber-500/10 border-amber-500/30'
            : 'text-rose-300 bg-rose-500/10 border-rose-500/30';
        const cpuPart = live.cpu_pct !== null && Number.isFinite(live.cpu_pct) ? ` · CPU ${Math.round(live.cpu_pct)}%` : '';
        liveChip = `
          <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-mono font-semibold ${stColor}">
            <span class="w-1.5 h-1.5 rounded-full ${st === 'ONLINE' ? 'bg-emerald-400' : (st === 'DRAINING' ? 'bg-amber-400' : 'bg-rose-400')}"></span>
            ${esc(st)} · ${Number(live.online_count || 0)}/${Number(live.max_capacity || 0)}${esc(cpuPart)}
          </span>
        `;
      }

      const hostDisplay = srv.host ? esc(srv.host) : '<span class="text-slate-500 italic">(vacío — CloudFront/Método)</span>';

      return `
        <div class="card-glass rounded-2xl p-4 border border-slate-800 hover:border-cyan-500/40 transition flex flex-col justify-between gap-3">
          <div class="space-y-2.5">
            <div class="flex items-start justify-between gap-2">
              <div class="min-w-0">
                <div class="flex flex-wrap items-center gap-1.5 mb-1">
                  ${tierBadge}
                  ${sourceBadge}
                  ${betaBadge}
                  <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-900 text-slate-400 border border-slate-800">${esc(item.country)}</span>
                </div>
                <h4 class="font-bold text-white text-sm truncate" title="${esc(srv.name)}">${esc(srv.name)}</h4>
                <span class="text-[11px] text-slate-400 flex items-center gap-1 mt-0.5">
                  <i class="fa-regular fa-folder text-cyan-400/80 text-[10px]"></i>
                  <span class="truncate">${esc(regionName)}</span>
                  <span class="text-slate-600">·</span>
                  <code class="text-slate-500 font-mono text-[10px]">${esc(srv.id)}</code>
                </span>
              </div>
            </div>

            <div>${liveChip}</div>

            <div class="bg-slate-950/70 rounded-xl p-2.5 border border-slate-800/80 text-[11px] font-mono space-y-1 text-slate-300">
              <div class="flex justify-between gap-2">
                <span class="text-slate-500">Host:</span>
                <span class="text-cyan-300 truncate">${hostDisplay}</span>
              </div>
              <div class="flex justify-between gap-2">
                <span class="text-slate-500">Proto / Puertos:</span>
                <span>${esc(srv.protocol || 'ssh-proxy')} · ${Number(srv.ssh_port || 22)}/${Number(srv.proxy_port || 80)}/${Number(srv.ssl_port || 443)}</span>
              </div>
              ${srv.tunnel_banner ? '<div class="text-[10px] text-emerald-400 flex items-center gap-1"><i class="fa-solid fa-window-maximize"></i> Banner HTML personalizado</div>' : ''}
            </div>
          </div>

          <div class="flex items-center justify-between gap-2 pt-2 border-t border-slate-800/80">
            <button type="button" data-node-action="edit" data-region-idx="${regionIdx}" data-server-idx="${serverIdx}" class="flex-1 py-2 px-3 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 font-bold text-xs transition flex items-center justify-center gap-1.5">
              <i class="fa-solid fa-pen-to-square"></i> Editar
            </button>
            <button type="button" data-node-action="delete" data-region-idx="${regionIdx}" data-server-idx="${serverIdx}" class="py-2 px-3 rounded-xl bg-rose-500/10 hover:bg-rose-500 border border-rose-500/25 text-rose-300 hover:text-white font-bold text-xs transition" title="Eliminar nodo del borrador">
              <i class="fa-solid fa-trash"></i>
            </button>
          </div>
        </div>
      `;
    };

    const renderSection = (title, subtitle, accentClass, items, emptyText) => `
      <section class="space-y-3">
        <div class="flex items-center justify-between border-b border-slate-800 pb-2">
          <div>
            <h4 class="text-sm font-extrabold ${accentClass} flex items-center gap-2">
              <span>${title}</span>
              <span class="px-2 py-0.5 rounded-full text-[11px] font-mono bg-slate-900 border border-slate-800 text-slate-300">${items.length}</span>
            </h4>
            <p class="text-[11px] text-slate-400">${subtitle}</p>
          </div>
        </div>
        ${items.length > 0
          ? `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">${items.map(renderNodeCard).join('')}</div>`
          : `<div class="rounded-2xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">${emptyText}</div>`
        }
      </section>
    `;

    const missingIds = Array.isArray(store.auspexSync?.missing_in_catalog)
      ? store.auspexSync.missing_in_catalog
      : [];
    const missingBanner = missingIds.length > 0
      ? `
        <div class="rounded-2xl p-4 bg-amber-500/10 border border-amber-500/30 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div class="text-amber-200">
            <span class="font-bold text-amber-300"><i class="fa-solid fa-triangle-exclamation mr-1.5"></i>Nodos Auspex aún no personalizados en el borrador:</span>
            <span class="font-mono ml-1">${missingIds.map((id) => esc(id)).join(', ')}</span>
          </div>
          <div class="flex flex-wrap gap-1.5 shrink-0">
            ${missingIds.slice(0, 4).map((id) => `<button type="button" data-fleet-action="edit-catalog" data-server-id="${esc(id)}" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 font-bold text-[11px]">Vincular ${esc(id)}</button>`).join('')}
          </div>
        </div>
      `
      : '';

    root.innerHTML =
      missingBanner +
      renderSection(
        '⭐ Nodos VIP',
        'Servidores comerciales de alta prioridad gestionados por Auspex o manuales.',
        'text-amber-300',
        vipNodes,
        'No hay nodos VIP que coincidan con los filtros actuales.'
      ) +
      renderSection(
        '🎁 Nodos FREE',
        'Servidores gratuitos / patrocinados con AdMob SSV.',
        'text-violet-300',
        freeNodes,
        'No hay nodos FREE que coincidan con los filtros actuales.'
      ) +
      (allTierNodes.length > 0
        ? renderSection(
            '🌐 Nodos ALL / Compartidos',
            'Visibles tanto para cuentas VIP como FREE.',
            'text-emerald-300',
            allTierNodes,
            ''
          )
        : '');
  }

  function populateRegionDatalist() {
    const dl = document.getElementById('catalogNodeRegionsDatalist');
    if (!dl || !store.draft) return;
    const names = [...new Set((store.draft.node_regions || []).map((r) => r.name).filter(Boolean))];
    dl.innerHTML = names.map((n) => `<option value="${esc(n)}"></option>`).join('');
  }

  function openNodeEditor(regionIdx, serverIdx, prefillManual = false, prefillFromAuspex = null) {
    if (!store.draft) {
      toast('Espera a que cargue el catálogo.', 'warning');
      return;
    }
    populateRegionDatalist();

    const isNew = regionIdx < 0 || serverIdx < 0;
    let srv;
    let regionName = 'Argentina';

    if (isNew) {
      if (prefillFromAuspex) {
        const sid = String(prefillFromAuspex.server_id || prefillFromAuspex.id || '');
        const cc = String(prefillFromAuspex.catalog_cfg?.country_code || 'AR').toUpperCase();
        regionName = prefillFromAuspex.catalog_cfg?.region || cc;
        srv = {
          id: sid,
          name: prefillFromAuspex.catalog_cfg?.name || sid,
          host: prefillFromAuspex.host || '',
          protocol: 'ssh-proxy',
          country_code: cc,
          ssh_port: 22,
          proxy_port: 80,
          ssl_port: 443,
          udpgw_port: 7300,
          udpgw_ports: '7300',
          checkuser_url: prefillFromAuspex.host ? `http://${prefillFromAuspex.host}:3000` : '',
          sni: '',
          payload: '',
          tunnel_banner: '',
          auth_user: '',
          auth_pass: '',
          beta_only: false,
          source: 'auspex',
          tier: String(prefillFromAuspex.tier || 'VIP').toUpperCase()
        };
      } else {
        regionName = store.draft.node_regions[0]?.name || 'Manual — Global';
        srv = {
          id: slugId('srv', 'manual'),
          name: 'Nuevo Nodo Manual',
          host: '',
          protocol: 'ssh-proxy',
          country_code: 'AR',
          ssh_port: 22,
          proxy_port: 80,
          ssl_port: 443,
          udpgw_port: 7300,
          udpgw_ports: '7300',
          checkuser_url: '',
          sni: '',
          payload: '',
          tunnel_banner: '',
          auth_user: '',
          auth_pass: '',
          beta_only: false,
          source: prefillManual ? 'manual' : 'manual',
          tier: 'VIP'
        };
      }
    } else {
      const reg = store.draft.node_regions[regionIdx];
      if (!reg || !reg.servers[serverIdx]) return;
      regionName = reg.name || 'Principal';
      srv = deepClone(reg.servers[serverIdx]);
    }

    store.editingNodeCtx = { regionIdx, serverIdx, isNew };

    const idxMap = getAuspexFleetIndex();
    const live = resolveTelemetryForNode(srv, idxMap);
    const isAuspex = String(srv.source || '').toLowerCase() === 'auspex' || Boolean(live);
    const effectiveTier = (isAuspex && live?.tier) ? live.tier : String(srv.tier || 'VIP').toUpperCase();

    document.getElementById('nodeEditorModalTitle').textContent = isNew
      ? (prefillFromAuspex ? `Vincular y Editar Nodo Auspex: ${srv.id}` : 'Agregar Nodo Manual')
      : `Editar Nodo: ${srv.name || srv.id}`;

    document.getElementById('nodeEditId').value = srv.id || '';
    document.getElementById('nodeEditName').value = srv.name || '';
    document.getElementById('nodeEditRegion').value = regionName;
    document.getElementById('nodeEditHost').value = srv.host || srv.server || '';
    document.getElementById('nodeEditProtocol').value = PROTOCOLS.includes(srv.protocol) ? srv.protocol : 'ssh-proxy';
    document.getElementById('nodeEditCountry').value = String(srv.country_code || 'AR').toUpperCase();
    document.getElementById('nodeEditSshPort').value = Number(srv.ssh_port ?? 22);
    document.getElementById('nodeEditProxyPort').value = Number(srv.proxy_port ?? 80);
    document.getElementById('nodeEditSslPort').value = Number(srv.ssl_port ?? 443);
    document.getElementById('nodeEditUdpgwPorts').value = String(srv.udpgw_ports || srv.udpgw_port || '7300');
    document.getElementById('nodeEditCheckuser').value = srv.checkuser_url || '';
    document.getElementById('nodeEditSni').value = srv.sni || srv.cloudfront_host || '';
    const elDirect = document.getElementById('nodeEditDirectHost');
    if (elDirect) elDirect.value = srv.direct_host || srv.host || srv.server || '';
    const elCf = document.getElementById('nodeEditCloudfrontHost');
    if (elCf) elCf.value = srv.cloudfront_host || '';
    const elCfl = document.getElementById('nodeEditCloudflareHost');
    if (elCfl) elCfl.value = srv.cloudflare_host || '';
    const elWs = document.getElementById('nodeEditWsPath');
    if (elWs) elWs.value = srv.ws_path || '/';
    document.getElementById('nodeEditPayload').value = srv.payload || '';
    document.getElementById('nodeEditBanner').value = srv.tunnel_banner || '';
    document.getElementById('nodeEditBetaOnly').checked = Boolean(srv.beta_only);
    document.getElementById('nodeEditSource').value = isAuspex ? 'auspex' : 'manual';
    document.getElementById('nodeEditTier').value = ['VIP', 'FREE', 'ALL'].includes(effectiveTier) ? effectiveTier : 'VIP';
    document.getElementById('nodeEditAuthUser').value = srv.auth_user || '';
    document.getElementById('nodeEditAuthPass').value = srv.auth_pass || '';

    const authDetails = document.getElementById('nodeEditAuthDetails');
    if (authDetails) authDetails.open = false;

    // Chips informativos de Tier & carga viva Auspex
    const chipsEl = document.getElementById('nodeEditTelemetryChips');
    if (chipsEl) {
      const tierChip = `<span class="px-2.5 py-1 rounded-lg text-[11px] font-bold border ${effectiveTier === 'VIP' ? 'bg-amber-500/15 text-amber-300 border-amber-500/35' : (effectiveTier === 'FREE' ? 'bg-violet-500/15 text-violet-300 border-violet-500/35' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35')}">Tier actual: ${esc(effectiveTier)}</span>`;
      const sourceChip = isAuspex
        ? '<span class="px-2.5 py-1 rounded-lg text-[11px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35"><i class="fa-solid fa-satellite-dish mr-1"></i>Gestionado por Auspex (el Tier operativo y carga vienen de Auspex Sync)</span>'
        : '<span class="px-2.5 py-1 rounded-lg text-[11px] font-bold bg-slate-800 text-slate-300 border border-slate-700"><i class="fa-solid fa-wrench mr-1"></i>Nodo Manual (independiente de Auspex)</span>';
      const liveInfo = live
        ? `<span class="px-2.5 py-1 rounded-lg text-[11px] font-mono bg-slate-900 text-emerald-300 border border-slate-700">${esc(live.status || 'ONLINE')} · ${Number(live.online_count || 0)}/${Number(live.max_capacity || 0)}${live.cpu_pct !== null && Number.isFinite(live.cpu_pct) ? ` · CPU ${Math.round(live.cpu_pct)}%` : ''}</span>`
        : '';
      chipsEl.innerHTML = `${tierChip}${liveInfo}${sourceChip}`;
    }

    const tierHint = document.getElementById('nodeEditTierAuspexHint');
    if (tierHint) {
      tierHint.classList.toggle('hidden', !isAuspex);
    }

    updateBannerIframe('nodeBannerPreviewIframe', srv.tunnel_banner || '', srv.name || srv.id);
    document.getElementById('catalogNodeEditorModal').classList.remove('hidden');
  }

  function closeNodeEditor() {
    document.getElementById('catalogNodeEditorModal')?.classList.add('hidden');
    store.editingNodeCtx = null;
  }

  function saveNodeFromModal(e) {
    e.preventDefault();
    if (!store.draft || !store.editingNodeCtx) return;

    const idVal = document.getElementById('nodeEditId').value.trim() || slugId('srv', 'node');
    const nameVal = document.getElementById('nodeEditName').value.trim();
    const targetRegionName = document.getElementById('nodeEditRegion').value.trim() || 'Principal';
    if (!nameVal) {
      toast('El nombre visible del nodo es obligatorio.', 'warning');
      return;
    }

    const udpgwRaw = document.getElementById('nodeEditUdpgwPorts').value.trim() || '7300';
    const firstUdp = Number(udpgwRaw.split(/[\s,;]+/)[0]) || 7300;
    const hostVal = document.getElementById('nodeEditHost').value.trim();
    const protoVal = document.getElementById('nodeEditProtocol').value;
    const sniVal = document.getElementById('nodeEditSni').value.trim();
    const proxyPortVal = Number(document.getElementById('nodeEditProxyPort').value) || 80;
    const tierVal = document.getElementById('nodeEditTier').value || 'VIP';
    const sourceVal = document.getElementById('nodeEditSource').value === 'auspex' ? 'auspex' : 'manual';

    const { regionIdx, serverIdx, isNew } = store.editingNodeCtx;
    const existing = !isNew ? (store.draft.node_regions[regionIdx]?.servers?.[serverIdx] || {}) : {};

    const updatedSrv = {
      ...existing,
      id: idVal,
      name: nameVal,
      host: hostVal,
      server: hostVal,
      protocol: protoVal,
      connection_type: protoVal,
      country_code: (document.getElementById('nodeEditCountry').value.trim().toUpperCase() || 'AR').slice(0, 4),
      ssh_port: Number(document.getElementById('nodeEditSshPort').value) || 22,
      proxy_port: proxyPortVal,
      payload_proxy_port: proxyPortVal,
      ssl_port: Number(document.getElementById('nodeEditSslPort').value) || 443,
      udpgw_port: firstUdp,
      udpgw_ports: udpgwRaw,
      checkuser_url: document.getElementById('nodeEditCheckuser').value.trim(),
      sni: sniVal,
      direct_host: (document.getElementById('nodeEditDirectHost')?.value.trim() || hostVal),
      cloudfront_host: (document.getElementById('nodeEditCloudfrontHost')?.value.trim() || sniVal),
      cloudflare_host: (document.getElementById('nodeEditCloudflareHost')?.value.trim() || ''),
      ws_path: (document.getElementById('nodeEditWsPath')?.value.trim() || '/'),
      payload: document.getElementById('nodeEditPayload').value,
      tunnel_banner: sanitizeBannerHtmlClient(document.getElementById('nodeEditBanner').value),
      beta_only: Boolean(document.getElementById('nodeEditBetaOnly').checked),
      source: sourceVal,
      tier: tierVal,
      access_type: tierVal === 'FREE' ? 'free' : 'vip',
      auth_user: document.getElementById('nodeEditAuthUser').value.trim(),
      auth_pass: document.getElementById('nodeEditAuthPass').value.trim()
    };

    const findOrCreateRegion = (rName) => {
      let idx = store.draft.node_regions.findIndex((r) => String(r.name || '').trim().toLowerCase() === rName.toLowerCase());
      if (idx === -1) {
        store.draft.node_regions.push({ name: rName, servers: [] });
        idx = store.draft.node_regions.length - 1;
      }
      return idx;
    };

    if (isNew) {
      const targetIdx = findOrCreateRegion(targetRegionName);
      store.draft.node_regions[targetIdx].servers.push(updatedSrv);
    } else {
      const origRegion = store.draft.node_regions[regionIdx];
      if (origRegion && String(origRegion.name || '').trim().toLowerCase() === targetRegionName.toLowerCase()) {
        origRegion.servers[serverIdx] = updatedSrv;
      } else {
        if (origRegion) {
          origRegion.servers.splice(serverIdx, 1);
          if (origRegion.servers.length === 0) {
            store.draft.node_regions.splice(regionIdx, 1);
          }
        }
        const targetIdx = findOrCreateRegion(targetRegionName);
        store.draft.node_regions[targetIdx].servers.push(updatedSrv);
      }
    }

    markDraftDirty();
    closeNodeEditor();
    renderNodesTab();
    toast(`Nodo "${nameVal}" actualizado en el borrador. Recuerda guardar o publicar.`, 'success');
  }

  function deleteNodeFromDraft(regionIdx, serverIdx) {
    if (!store.draft) return;
    const reg = store.draft.node_regions[regionIdx];
    const srv = reg?.servers?.[serverIdx];
    if (!srv) return;

    openConfirmModal({
      tone: 'danger',
      icon: 'fa-trash',
      title: `Eliminar Nodo del Borrador`,
      bodyHtml: `
        <p class="text-xs text-slate-300">
          ¿Quitar el nodo <b class="text-white">${esc(srv.name)}</b> (<code class="text-cyan-300 font-mono">${esc(srv.id)}</code>) del borrador del catálogo?
        </p>
        ${srv.source === 'auspex' ? '<p class="text-[11px] text-amber-300 mt-2">Nota: Este nodo es gestionado por Auspex. Si sigue activo en la flota Auspex, volverá a aparecer al sincronizarse su telemetría viva.</p>' : ''}
      `,
      confirmLabel: 'Eliminar del Borrador',
      confirmClass: 'bg-rose-600 hover:bg-rose-500 text-white',
      onConfirm: async () => {
        reg.servers.splice(serverIdx, 1);
        if (reg.servers.length === 0) {
          store.draft.node_regions.splice(regionIdx, 1);
        }
        markDraftDirty();
        renderNodesTab();
        toast(`Nodo "${srv.name}" quitado del borrador.`, 'info');
      }
    });
  }

  async function openNodeFromFleet(serverId) {
    if (typeof window.switchAdminTab === 'function') {
      window.switchAdminTab('catalogNodes');
    }
    if (!store.loaded) {
      await loadState({ force: true });
    }
    if (!store.draft) return;

    const fleet = Array.isArray(window.auspexOverviewCache?.servers)
      ? window.auspexOverviewCache.servers
      : Array.isArray(window.auspexOverviewCache?.nodes)
        ? window.auspexOverviewCache.nodes
        : [];
    const auspexNode = fleet.find((s) => String(s.server_id || s.id) === String(serverId));
    const hostLower = String(auspexNode?.host || '').trim().toLowerCase();

    for (let rIdx = 0; rIdx < store.draft.node_regions.length; rIdx++) {
      const servers = store.draft.node_regions[rIdx].servers || [];
      for (let sIdx = 0; sIdx < servers.length; sIdx++) {
        const s = servers[sIdx];
        if (
          String(s.id || '') === String(serverId) ||
          (hostLower && String(s.host || s.server || '').trim().toLowerCase() === hostLower)
        ) {
          openNodeEditor(rIdx, sIdx);
          return;
        }
      }
    }

    if (auspexNode) {
      toast(`El nodo "${serverId}" aún no está en el borrador; abriendo editor pre-cargado para vincularlo.`, 'info');
      openNodeEditor(-1, -1, false, auspexNode);
    } else {
      toast(`No se encontró el nodo "${serverId}" en el catálogo.`, 'warning');
    }
  }

  function insertBannerTag(snippet) {
    const ta = document.getElementById('nodeEditBanner');
    if (!ta) return;
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? ta.value.length;
    ta.value = ta.value.slice(0, start) + snippet + ta.value.slice(end);
    ta.focus();
    const pos = start + snippet.length;
    ta.setSelectionRange(pos, pos);
    const title = document.getElementById('nodeEditName')?.value || 'JOIF VPN';
    updateBannerIframe('nodeBannerPreviewIframe', ta.value, title);
  }

  // =========================================================================
  // TAB 2: OPERADORAS / PAYLOADS (TAXONOMÍA 3 NIVELES + PLANTILLAS + LINTER)
  // =========================================================================
  function getRoutingBadge(rt) {
    const map = {
      CLOUDFRONT_CDN: { label: 'CloudFront CDN', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
      CLOUDFLARE_WS: { label: 'Cloudflare WS', cls: 'bg-orange-500/15 text-orange-300 border-orange-500/35' },
      HOST_BUG: { label: 'Host / Bug', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
      SSL_SNI: { label: 'SSL / SNI', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' },
      SSH_DIRECT: { label: 'SSH Directo', cls: 'bg-violet-500/15 text-violet-300 border-violet-500/35' }
    };
    const info = map[String(rt || '').toUpperCase()];
    if (!info) return '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">General</span>';
    return `<span class="px-2 py-0.5 rounded text-[10px] font-bold border ${info.cls}">${info.label}</span>`;
  }

  function renderMethodsTab() {
    const root = document.getElementById('catalogMethodsContainer');
    if (!root) return;
    if (!store.draft) {
      root.innerHTML = '<div class="card-glass rounded-2xl p-8 text-center text-slate-400 text-xs"><i class="fa-solid fa-circle-notch fa-spin text-cyan-400 mr-2"></i>Cargando operadoras y payloads...</div>';
      return;
    }

    const regions = store.draft.method_regions || [];
    const countries = new Set(['AR', 'BR', 'CL', 'MX', 'ALL']);
    const operators = new Set(['Personal', 'Claro', 'Movistar', 'Universal']);

    regions.forEach((reg) => {
      (reg.servers || []).forEach((m) => {
        if (m.country) countries.add(String(m.country).toUpperCase());
        if (m.operator) operators.add(String(m.operator).trim());
      });
    });

    const cSel = document.getElementById('catalogMethodCountryFilter');
    if (cSel) {
      const cur = store.methodCountryFilter;
      cSel.innerHTML = `<option value="ALL">Todos los Países</option>` +
        [...countries].sort().map((c) => `<option value="${esc(c)}" ${c === cur ? 'selected' : ''}>${esc(c)}</option>`).join('');
    }
    const oSel = document.getElementById('catalogMethodOperatorFilter');
    if (oSel) {
      const cur = store.methodOperatorFilter;
      oSel.innerHTML = `<option value="ALL">Todas las Operadoras</option>` +
        [...operators].sort().map((o) => `<option value="${esc(o)}" ${o === cur ? 'selected' : ''}>${esc(o)}</option>`).join('');
    }

    const q = store.methodSearch.trim().toLowerCase();
    const hasFilter = Boolean(
      q ||
      store.methodCountryFilter !== 'ALL' ||
      store.methodOperatorFilter !== 'ALL' ||
      store.methodRoutingFilter !== 'ALL'
    );

    if (regions.length === 0) {
      root.innerHTML = `
        <div class="card-glass rounded-2xl p-10 text-center border border-dashed border-slate-800 space-y-3">
          <i class="fa-solid fa-sim-card text-3xl text-cyan-400/60"></i>
          <p class="text-sm font-bold text-white">No hay carpetas de operadoras configuradas</p>
          <p class="text-xs text-slate-400">Crea tu primera carpeta o método usando las 4 plantillas rápidas (CloudFront, Cloudflare WS, SSL SNI o SSH Directo).</p>
          <button type="button" data-method-action="new" data-region-idx="-1" class="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs transition">
            <i class="fa-solid fa-plus mr-1"></i> Nuevo Método
          </button>
        </div>
      `;
      return;
    }

    const htmlParts = [];
    regions.forEach((reg, rIdx) => {
      const methods = reg.servers || [];
      const matchingMethods = methods
        .map((m, mIdx) => ({ m, mIdx }))
        .filter(({ m }) => {
          const cc = String(m.country || 'ALL').toUpperCase();
          const op = String(m.operator || 'Universal').trim();
          const rt = String(m.routing_type || '').toUpperCase();
          if (store.methodCountryFilter !== 'ALL' && cc !== store.methodCountryFilter) return false;
          if (store.methodOperatorFilter !== 'ALL' && op.toLowerCase() !== store.methodOperatorFilter.toLowerCase()) return false;
          if (store.methodRoutingFilter !== 'ALL' && rt !== store.methodRoutingFilter) return false;
          if (q) {
            const hay = `${m.name} ${m.id} ${op} ${cc} ${rt} ${m.payload || ''} ${m.sni || ''} ${reg.name}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

      if (hasFilter && matchingMethods.length === 0) return;

      const rowsHtml = matchingMethods.length === 0
        ? '<div class="p-5 text-center text-xs text-slate-500">Carpeta vacía. Haz clic en "+ Método" para agregar una operadora o payload.</div>'
        : matchingMethods.map(({ m, mIdx }) => {
            const enabled = m.enabled !== false;
            return `
              <div class="p-3.5 rounded-xl bg-slate-950/75 border ${enabled ? 'border-slate-800 hover:border-cyan-500/35' : 'border-slate-800/50 opacity-65'} transition flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div class="min-w-0 space-y-1.5">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-200 border border-slate-700">${esc(String(m.country || 'ALL').toUpperCase())}</span>
                    <span class="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/10 text-cyan-300 border border-cyan-500/25">${esc(m.operator || 'Universal')}</span>
                    ${getRoutingBadge(m.routing_type)}
                    <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-800">${esc(m.protocol || 'ssh-proxy')}</span>
                    ${m.beta_only ? '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-500/35">Solo Beta</span>' : ''}
                    ${!enabled ? '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">OCULTO</span>' : ''}
                  </div>
                  <div class="flex items-center gap-2">
                    <span class="font-bold text-white text-xs sm:text-sm truncate">${esc(m.name)}</span>
                    <code class="text-[10px] font-mono text-slate-500">${esc(m.id)}</code>
                  </div>
                  <p class="text-[11px] font-mono text-slate-400 truncate max-w-2xl" title="${esc(m.payload || m.sni || '')}">
                    ${m.payload ? esc(m.payload) : (m.sni ? `SNI: ${esc(m.sni)}` : 'Sin payload / conexión directa')}
                  </p>
                </div>

                <div class="flex flex-wrap items-center gap-1.5 shrink-0">
                  <button type="button" data-method-action="toggle-enabled" data-region-idx="${rIdx}" data-method-idx="${mIdx}" class="px-2.5 py-1.5 rounded-lg border text-[11px] font-bold transition ${enabled ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/25' : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-white'}" title="Alternar Activo / Oculto">
                    <i class="fa-solid ${enabled ? 'fa-eye' : 'fa-eye-slash'} mr-1"></i>${enabled ? 'Activo' : 'Oculto'}
                  </button>
                  <button type="button" data-method-action="move-up" data-region-idx="${rIdx}" data-method-idx="${mIdx}" ${mIdx === 0 ? 'disabled' : ''} class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px] transition" title="Subir">
                    <i class="fa-solid fa-arrow-up"></i>
                  </button>
                  <button type="button" data-method-action="move-down" data-region-idx="${rIdx}" data-method-idx="${mIdx}" ${mIdx === methods.length - 1 ? 'disabled' : ''} class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px] transition" title="Bajar">
                    <i class="fa-solid fa-arrow-down"></i>
                  </button>
                  <button type="button" data-method-action="duplicate" data-region-idx="${rIdx}" data-method-idx="${mIdx}" class="px-2.5 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 font-bold text-[11px] transition" title="Duplicar método en 1 clic">
                    <i class="fa-regular fa-clone mr-1"></i>Duplicar
                  </button>
                  <button type="button" data-method-action="edit" data-region-idx="${rIdx}" data-method-idx="${mIdx}" class="px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-200 font-bold text-[11px] transition" title="Editar método">
                    <i class="fa-solid fa-pen"></i>
                  </button>
                  <button type="button" data-method-action="delete" data-region-idx="${rIdx}" data-method-idx="${mIdx}" class="px-2.5 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500 border border-rose-500/25 text-rose-300 hover:text-white font-bold text-[11px] transition" title="Eliminar método">
                    <i class="fa-solid fa-trash"></i>
                  </button>
                </div>
              </div>
            `;
          }).join('');

      htmlParts.push(`
        <div class="card-glass rounded-2xl border border-slate-800 overflow-hidden">
          <div class="px-4 py-3 bg-slate-900/80 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <i class="fa-solid fa-folder-open text-cyan-400 text-sm"></i>
              <h4 class="font-bold text-white text-sm">${esc(reg.name)}</h4>
              <span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-slate-950 border border-slate-800 text-slate-400">${methods.length} métodos</span>
            </div>
            <div class="flex items-center gap-1.5">
              <button type="button" data-method-folder-action="up" data-region-idx="${rIdx}" ${rIdx === 0 ? 'disabled' : ''} class="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px]" title="Subir carpeta">
                <i class="fa-solid fa-arrow-up"></i>
              </button>
              <button type="button" data-method-folder-action="down" data-region-idx="${rIdx}" ${rIdx === regions.length - 1 ? 'disabled' : ''} class="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px]" title="Bajar carpeta">
                <i class="fa-solid fa-arrow-down"></i>
              </button>
              <button type="button" data-method-folder-action="rename" data-region-idx="${rIdx}" class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-bold" title="Renombrar carpeta">
                <i class="fa-solid fa-i-cursor"></i>
              </button>
              <button type="button" data-method-action="new" data-region-idx="${rIdx}" class="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-[11px] font-bold">
                <i class="fa-solid fa-plus mr-1"></i>Método
              </button>
              <button type="button" data-method-folder-action="delete" data-region-idx="${rIdx}" class="px-2 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500 text-rose-300 hover:text-white text-[11px]" title="Eliminar carpeta">
                <i class="fa-solid fa-trash"></i>
              </button>
            </div>
          </div>
          <div class="p-3.5 space-y-2.5">${rowsHtml}</div>
        </div>
      `);
    });

    root.innerHTML = htmlParts.length > 0
      ? htmlParts.join('')
      : '<div class="card-glass rounded-2xl p-8 text-center text-xs text-slate-500">No hay métodos que coincidan con los filtros seleccionados.</div>';
  }

  function populateMethodFoldersDatalist() {
    const dl = document.getElementById('catalogMethodFoldersDatalist');
    if (!dl || !store.draft) return;
    const names = [...new Set((store.draft.method_regions || []).map((r) => r.name).filter(Boolean))];
    dl.innerHTML = names.map((n) => `<option value="${esc(n)}"></option>`).join('');
  }

  function openMethodEditor(regionIdx, methodIdx) {
    if (!store.draft) return;
    populateMethodFoldersDatalist();

    const isNew = methodIdx < 0;
    let mtd;
    let folderName = 'Argentina — Operadoras';

    if (isNew) {
      if (regionIdx >= 0 && store.draft.method_regions[regionIdx]) {
        folderName = store.draft.method_regions[regionIdx].name;
      } else if (store.draft.method_regions[0]) {
        folderName = store.draft.method_regions[0].name;
      }
      mtd = {
        id: slugId('mtd', 'metodo'),
        name: '',
        country: 'AR',
        operator: 'Personal',
        routing_type: 'CLOUDFRONT_CDN',
        protocol: 'ssh-proxy',
        host: '',
        proxy_ip: '',
        proxy_port: 80,
        ssh_port: 22,
        ssl_port: 443,
        udpgw_ports: '7300',
        sni: '',
        dns_server: '1.1.1.1',
        payload: '',
        enabled: true,
        beta_only: false
      };
    } else {
      const reg = store.draft.method_regions[regionIdx];
      if (!reg || !reg.servers[methodIdx]) return;
      folderName = reg.name;
      mtd = deepClone(reg.servers[methodIdx]);
    }

    store.editingMethodCtx = { regionIdx, methodIdx, isNew };

    document.getElementById('methodEditorModalTitle').textContent = isNew
      ? 'Nuevo Método / Payload de Operadora'
      : `Editar Método: ${mtd.name || mtd.id}`;

    document.getElementById('methodEditFolder').value = folderName;
    document.getElementById('methodEditId').value = mtd.id || '';
    document.getElementById('methodEditName').value = mtd.name || '';
    document.getElementById('methodEditCountry').value = String(mtd.country || 'ALL').toUpperCase();
    document.getElementById('methodEditOperator').value = mtd.operator || 'Universal';
    document.getElementById('methodEditRoutingType').value = String(mtd.routing_type || '').toUpperCase();
    document.getElementById('methodEditProtocol').value = PROTOCOLS.includes(mtd.protocol) ? mtd.protocol : 'ssh-proxy';
    document.getElementById('methodEditHost').value = mtd.host || mtd.server || '';
    document.getElementById('methodEditProxyIp').value = mtd.proxy_ip || '';
    document.getElementById('methodEditProxyPort').value = Number(mtd.proxy_port ?? 80);
    document.getElementById('methodEditSshPort').value = Number(mtd.ssh_port ?? 22);
    document.getElementById('methodEditSslPort').value = Number(mtd.ssl_port ?? 443);
    document.getElementById('methodEditUdpgw').value = String(mtd.udpgw_ports || mtd.udpgw_port || '7300');
    document.getElementById('methodEditSni').value = mtd.sni || mtd.cloudfront_host || '';
    const elReqRoute = document.getElementById('methodEditRequiresRoute');
    if (elReqRoute) elReqRoute.value = mtd.requires_route || 'any';
    const elBugHost = document.getElementById('methodEditBugHost');
    if (elBugHost) elBugHost.value = mtd.bug_host || '';
    document.getElementById('methodEditDns').value = mtd.dns_server || '1.1.1.1';
    document.getElementById('methodEditPayload').value = mtd.payload || '';
    document.getElementById('methodEditEnabled').checked = mtd.enabled !== false;
    document.getElementById('methodEditBetaOnly').checked = Boolean(mtd.beta_only);

    const valBox = document.getElementById('methodPayloadValidationBox');
    if (valBox) {
      valBox.classList.add('hidden');
      valBox.innerHTML = '';
    }

    document.getElementById('catalogMethodEditorModal').classList.remove('hidden');
    if (window.JoifV3UI && typeof window.JoifV3UI.populatePreviewNodes === 'function') {
      const nodes = [];
      (store.draft.node_regions || []).forEach((reg) => {
        (reg.servers || []).forEach((srv) => nodes.push(srv));
      });
      window.JoifV3UI.populatePreviewNodes(nodes);
    }
    if (window.JoifV3UI && typeof window.JoifV3UI.updateMethodPayloadPreview === 'function') {
      window.JoifV3UI.updateMethodPayloadPreview();
    }
  }

  function closeMethodEditor() {
    document.getElementById('catalogMethodEditorModal')?.classList.add('hidden');
    store.editingMethodCtx = null;
  }

  function applyMethodTemplate(key) {
    const tpl = METHOD_TEMPLATES[key];
    if (!tpl) return;
    if (!document.getElementById('methodEditName').value.trim()) {
      document.getElementById('methodEditName').value = tpl.name;
    }
    document.getElementById('methodEditRoutingType').value = tpl.routing_type;
    document.getElementById('methodEditProtocol').value = tpl.protocol;
    document.getElementById('methodEditProxyPort').value = tpl.proxy_port;
    document.getElementById('methodEditSshPort').value = tpl.ssh_port;
    document.getElementById('methodEditSslPort').value = tpl.ssl_port;
    document.getElementById('methodEditSni').value = tpl.sni;
    document.getElementById('methodEditPayload').value = tpl.payload;
    toast(`Plantilla "${tpl.name}" aplicada.`, 'info');
  }

  function insertPayloadMacro(macro) {
    const ta = document.getElementById('methodEditPayload');
    if (!ta) return;
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? ta.value.length;
    ta.value = ta.value.slice(0, start) + macro + ta.value.slice(end);
    ta.focus();
    const pos = start + macro.length;
    ta.setSelectionRange(pos, pos);
  }

  async function validateMethodPayload() {
    const payload = document.getElementById('methodEditPayload')?.value || '';
    const box = document.getElementById('methodPayloadValidationBox');
    const btn = document.getElementById('btnValidateMethodPayload');
    if (!box) return;

    if (btn) btn.disabled = true;
    try {
      const { ok, status, data } = await apiJson('/api/admin/catalog/validate-payload', {
        method: 'POST',
        body: JSON.stringify({ payload })
      });
      if (!ok) {
        box.className = 'rounded-xl p-3 border border-rose-500/35 bg-rose-500/10 text-xs text-rose-200';
        box.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1"></i>${esc(data?.error || `Error HTTP ${status}`)}`;
        box.classList.remove('hidden');
        return;
      }

      const errs = Array.isArray(data.errors) ? data.errors : [];
      const warns = Array.isArray(data.warnings) ? data.warnings : [];
      const placeholders = Array.isArray(data.placeholders_found) ? data.placeholders_found : [];

      const tone = !data.valid
        ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
        : warns.length > 0
          ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
          : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200';

      box.className = `rounded-xl p-3 border text-xs space-y-2 ${tone}`;
      box.innerHTML = `
        <div class="flex items-center justify-between gap-2 font-bold">
          <span>
            <i class="fa-solid ${data.valid ? (warns.length ? 'fa-triangle-exclamation text-amber-400' : 'fa-circle-check text-emerald-400') : 'fa-circle-xmark text-rose-400'} mr-1.5"></i>
            ${data.valid ? (warns.length ? 'Payload válido con advertencias' : 'Payload válido y listo') : 'Payload con errores de sintaxis'}
          </span>
          <span class="font-mono text-[10px] opacity-80">${payload.length} chars</span>
        </div>
        ${errs.length > 0 ? `<ul class="list-disc pl-4 space-y-0.5 text-[11px] text-rose-200">${errs.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
        ${warns.length > 0 ? `<ul class="list-disc pl-4 space-y-0.5 text-[11px] text-amber-200">${warns.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
        ${placeholders.length > 0 ? `<div class="flex flex-wrap gap-1 pt-1"><span class="text-[10px] text-slate-400 mr-1">Placeholders:</span>${placeholders.map((p) => `<code class="px-1.5 py-0.5 rounded bg-slate-900/90 border border-slate-700 text-cyan-300 font-mono text-[10px]">${esc(p)}</code>`).join('')}</div>` : ''}
      `;
      box.classList.remove('hidden');
    } catch (err) {
      toast('Error validando payload: ' + err.message, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function saveMethodFromModal(e) {
    e.preventDefault();
    if (!store.draft || !store.editingMethodCtx) return;

    const folderName = document.getElementById('methodEditFolder').value.trim() || 'Operadoras';
    const nameVal = document.getElementById('methodEditName').value.trim();
    if (!nameVal) {
      toast('El nombre del método es obligatorio.', 'warning');
      return;
    }

    const udpgwRaw = document.getElementById('methodEditUdpgw').value.trim() || '7300';
    const firstUdp = Number(udpgwRaw.split(/[\s,;]+/)[0]) || 7300;
    const hostVal = document.getElementById('methodEditHost').value.trim();
    const sniVal = document.getElementById('methodEditSni').value.trim();
    const protoVal = document.getElementById('methodEditProtocol').value;
    const proxyPortVal = Number(document.getElementById('methodEditProxyPort').value) || 80;

    const { regionIdx, methodIdx, isNew } = store.editingMethodCtx;
    const existing = !isNew ? (store.draft.method_regions[regionIdx]?.servers?.[methodIdx] || {}) : {};

    const updatedMtd = {
      ...existing,
      id: document.getElementById('methodEditId').value.trim() || slugId('mtd', nameVal),
      name: nameVal,
      country: (document.getElementById('methodEditCountry').value.trim().toUpperCase() || 'ALL').slice(0, 4),
      operator: document.getElementById('methodEditOperator').value.trim() || 'Universal',
      routing_type: document.getElementById('methodEditRoutingType').value.trim().toUpperCase(),
      protocol: protoVal,
      connection_type: protoVal,
      host: hostVal,
      server: hostVal,
      proxy_ip: document.getElementById('methodEditProxyIp').value.trim(),
      proxy_port: proxyPortVal,
      payload_proxy_port: proxyPortVal,
      ssh_port: Number(document.getElementById('methodEditSshPort').value) || 22,
      ssl_port: Number(document.getElementById('methodEditSslPort').value) || 443,
      udpgw_port: firstUdp,
      udpgw_ports: udpgwRaw,
      sni: sniVal,
      cloudfront_host: sniVal,
      requires_route: (document.getElementById('methodEditRequiresRoute')?.value || 'any'),
      bug_host: (document.getElementById('methodEditBugHost')?.value.trim() || ''),
      dns_server: document.getElementById('methodEditDns').value.trim() || '1.1.1.1',
      payload: document.getElementById('methodEditPayload').value,
      enabled: Boolean(document.getElementById('methodEditEnabled').checked),
      beta_only: Boolean(document.getElementById('methodEditBetaOnly').checked)
    };

    const findOrCreateFolder = (fName) => {
      let idx = store.draft.method_regions.findIndex((r) => String(r.name || '').trim().toLowerCase() === fName.toLowerCase());
      if (idx === -1) {
        store.draft.method_regions.push({ name: fName, servers: [] });
        idx = store.draft.method_regions.length - 1;
      }
      return idx;
    };

    if (isNew) {
      const targetIdx = findOrCreateFolder(folderName);
      store.draft.method_regions[targetIdx].servers.push(updatedMtd);
    } else {
      const origFolder = store.draft.method_regions[regionIdx];
      if (origFolder && String(origFolder.name || '').trim().toLowerCase() === folderName.toLowerCase()) {
        origFolder.servers[methodIdx] = updatedMtd;
      } else {
        if (origFolder) origFolder.servers.splice(methodIdx, 1);
        const targetIdx = findOrCreateFolder(folderName);
        store.draft.method_regions[targetIdx].servers.push(updatedMtd);
      }
    }

    markDraftDirty();
    closeMethodEditor();
    renderMethodsTab();
    toast(`Método "${nameVal}" guardado en el borrador.`, 'success');
  }

  function handleMethodAction(action, rIdx, mIdx) {
    if (!store.draft) return;
    if (action === 'new') {
      openMethodEditor(rIdx, -1);
      return;
    }
    const reg = store.draft.method_regions[rIdx];
    if (!reg || !reg.servers[mIdx]) return;
    const mtd = reg.servers[mIdx];

    if (action === 'edit') {
      openMethodEditor(rIdx, mIdx);
    } else if (action === 'toggle-enabled') {
      mtd.enabled = mtd.enabled === false;
      markDraftDirty();
      renderMethodsTab();
      toast(`Método "${mtd.name}" marcado como ${mtd.enabled ? 'Activo' : 'Oculto'}.`, 'info');
    } else if (action === 'duplicate') {
      const clone = deepClone(mtd);
      clone.id = slugId('mtd', `${mtd.id || 'copy'}_dup`);
      clone.name = `${mtd.name} (Copia)`;
      reg.servers.splice(mIdx + 1, 0, clone);
      markDraftDirty();
      renderMethodsTab();
      toast(`Método duplicado: "${clone.name}".`, 'success');
    } else if (action === 'move-up' && mIdx > 0) {
      const tmp = reg.servers[mIdx - 1];
      reg.servers[mIdx - 1] = reg.servers[mIdx];
      reg.servers[mIdx] = tmp;
      markDraftDirty();
      renderMethodsTab();
    } else if (action === 'move-down' && mIdx < reg.servers.length - 1) {
      const tmp = reg.servers[mIdx + 1];
      reg.servers[mIdx + 1] = reg.servers[mIdx];
      reg.servers[mIdx] = tmp;
      markDraftDirty();
      renderMethodsTab();
    } else if (action === 'delete') {
      openConfirmModal({
        tone: 'danger',
        icon: 'fa-trash',
        title: 'Eliminar Método / Payload',
        bodyHtml: `<p class="text-xs text-slate-300">¿Eliminar el método <b class="text-white">${esc(mtd.name)}</b> de la carpeta <b class="text-cyan-300">${esc(reg.name)}</b>?</p>`,
        confirmLabel: 'Eliminar',
        confirmClass: 'bg-rose-600 hover:bg-rose-500 text-white',
        onConfirm: async () => {
          reg.servers.splice(mIdx, 1);
          markDraftDirty();
          renderMethodsTab();
          toast(`Método "${mtd.name}" eliminado del borrador.`, 'info');
        }
      });
    }
  }

  function handleMethodFolderAction(action, rIdx) {
    if (!store.draft) return;
    const regions = store.draft.method_regions;
    if (action === 'create') {
      const name = prompt('Nombre de la nueva carpeta de Operadoras / Payloads:', 'Argentina — Claro / Personal');
      if (!name || !name.trim()) return;
      regions.push({ name: name.trim(), servers: [] });
      markDraftDirty();
      renderMethodsTab();
      return;
    }
    const reg = regions[rIdx];
    if (!reg) return;
    if (action === 'up' && rIdx > 0) {
      const tmp = regions[rIdx - 1];
      regions[rIdx - 1] = regions[rIdx];
      regions[rIdx] = tmp;
      markDraftDirty();
      renderMethodsTab();
    } else if (action === 'down' && rIdx < regions.length - 1) {
      const tmp = regions[rIdx + 1];
      regions[rIdx + 1] = regions[rIdx];
      regions[rIdx] = tmp;
      markDraftDirty();
      renderMethodsTab();
    } else if (action === 'rename') {
      const next = prompt('Nuevo nombre para la carpeta:', reg.name);
      if (!next || !next.trim()) return;
      reg.name = next.trim();
      markDraftDirty();
      renderMethodsTab();
    } else if (action === 'delete') {
      openConfirmModal({
        tone: 'danger',
        icon: 'fa-folder-minus',
        title: 'Eliminar Carpeta de Operadoras',
        bodyHtml: `<p class="text-xs text-slate-300">¿Eliminar la carpeta <b class="text-white">${esc(reg.name)}</b> junto con sus <b>${(reg.servers || []).length}</b> métodos?</p>`,
        confirmLabel: 'Eliminar Carpeta',
        confirmClass: 'bg-rose-600 hover:bg-rose-500 text-white',
        onConfirm: async () => {
          regions.splice(rIdx, 1);
          markDraftDirty();
          renderMethodsTab();
        }
      });
    }
  }

  // =========================================================================
  // TAB 3: SERVIDORES DNS (CRUD COMPLETO + default_dns_id)
  // =========================================================================
  function getDnsBadgeStyle(cls) {
    if (cls === 'recommended') return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35';
    if (cls === 'popular') return 'bg-violet-500/15 text-violet-300 border-violet-500/35';
    if (cls === 'security') return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  }

  function renderDnsTab() {
    const root = document.getElementById('catalogDnsContainer');
    const defaultSel = document.getElementById('catalogDefaultDnsSelect');
    if (!root) return;
    if (!store.draft) {
      root.innerHTML = '<div class="card-glass rounded-2xl p-8 text-center text-slate-400 text-xs">Cargando servidores DNS...</div>';
      return;
    }

    const presets = store.draft.dns_presets || [];
    const defaultId = String(store.draft.default_dns_id || 'cloudflare');

    if (defaultSel) {
      defaultSel.innerHTML = presets
        .filter((p) => p.enabled !== false)
        .map((p) => `<option value="${esc(p.id)}" ${p.id === defaultId ? 'selected' : ''}>${esc(p.name)} (${esc(p.primary)})</option>`)
        .join('');
    }

    if (presets.length === 0) {
      root.innerHTML = '<div class="col-span-full card-glass rounded-2xl p-8 text-center text-xs text-slate-500">No hay presets DNS. Agrega uno o restaura los presets por defecto.</div>';
      return;
    }

    root.innerHTML = presets.map((p, idx) => {
      const isDef = p.id === defaultId;
      const enabled = p.enabled !== false;
      const safeIcon = /^fa-(?:solid|regular|brands)\s+fa-[a-z0-9-]+$/.test(String(p.icon || '')) ? p.icon : 'fa-solid fa-server';
      return `
        <div class="card-glass rounded-2xl p-4 border ${isDef ? 'border-cyan-500/50 shadow-lg shadow-cyan-500/10' : 'border-slate-800'} ${enabled ? '' : 'opacity-60'} flex flex-col justify-between gap-3">
          <div class="space-y-2.5">
            <div class="flex items-start justify-between gap-2">
              <div class="flex items-center gap-3 min-w-0">
                <div class="w-10 h-10 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-center text-cyan-400 shrink-0">
                  <i class="${esc(safeIcon)} text-base"></i>
                </div>
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <h4 class="font-bold text-white text-sm truncate">${esc(p.name)}</h4>
                    ${isDef ? '<span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"><i class="fa-solid fa-star mr-1"></i>DEFAULT</span>' : ''}
                  </div>
                  <code class="text-[10px] font-mono text-slate-500">${esc(p.id)}</code>
                </div>
              </div>
              ${p.badge ? `<span class="px-2 py-0.5 rounded text-[10px] font-bold border shrink-0 ${getDnsBadgeStyle(p.badge_class)}">${esc(p.badge)}</span>` : ''}
            </div>

            <div class="bg-slate-950/75 rounded-xl p-2.5 border border-slate-800/80 font-mono text-xs flex items-center justify-between gap-2">
              <div>
                <span class="text-slate-500 text-[10px] block">PRIMARIO / SECUNDARIO</span>
                <span class="text-emerald-300 font-bold">${esc(p.primary)}</span>
                ${p.secondary ? `<span class="text-slate-500"> · </span><span class="text-slate-300">${esc(p.secondary)}</span>` : ''}
              </div>
              ${p.hide_ip ? '<span class="px-2 py-0.5 rounded text-[10px] font-sans font-bold bg-slate-800 text-slate-400 border border-slate-700"><i class="fa-solid fa-eye-slash mr-1"></i>IP Oculta</span>' : ''}
            </div>

            ${p.tag ? `<p class="text-[11px] text-slate-400">${esc(p.tag)}</p>` : ''}
          </div>

          <div class="flex flex-wrap items-center justify-between gap-1.5 pt-2 border-t border-slate-800/80">
            <div class="flex items-center gap-1">
              <button type="button" data-dns-action="toggle-enabled" data-dns-idx="${idx}" class="px-2 py-1.5 rounded-lg border text-[11px] font-bold ${enabled ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300' : 'bg-slate-800 border-slate-700 text-slate-400'}">
                ${enabled ? 'Activo' : 'Oculto'}
              </button>
              ${!isDef && enabled ? `<button type="button" data-dns-action="set-default" data-dns-idx="${idx}" class="px-2 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 text-[11px] font-bold" title="Fijar como DNS por defecto">Default</button>` : ''}
            </div>
            <div class="flex items-center gap-1">
              <button type="button" data-dns-action="up" data-dns-idx="${idx}" ${idx === 0 ? 'disabled' : ''} class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px]"><i class="fa-solid fa-arrow-up"></i></button>
              <button type="button" data-dns-action="down" data-dns-idx="${idx}" ${idx === presets.length - 1 ? 'disabled' : ''} class="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-slate-300 text-[11px]"><i class="fa-solid fa-arrow-down"></i></button>
              <button type="button" data-dns-action="edit" data-dns-idx="${idx}" class="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-bold"><i class="fa-solid fa-pen"></i></button>
              <button type="button" data-dns-action="delete" data-dns-idx="${idx}" class="px-2.5 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500 text-rose-300 hover:text-white text-[11px] font-bold"><i class="fa-solid fa-trash"></i></button>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  function openDnsEditor(idx) {
    if (!store.draft) return;
    store.editingDnsIdx = idx;
    const isNew = idx < 0;
    const preset = isNew
      ? { id: '', name: '', primary: '', secondary: '', tag: '', badge: '', badge_class: 'recommended', icon: 'fa-solid fa-bolt', hide_ip: false, enabled: true }
      : deepClone(store.draft.dns_presets[idx]);

    document.getElementById('dnsEditorModalTitle').textContent = isNew ? 'Agregar Servidor DNS' : `Editar DNS: ${preset.name}`;
    document.getElementById('dnsEditId').value = preset.id || '';
    document.getElementById('dnsEditName').value = preset.name || '';
    document.getElementById('dnsEditPrimary').value = preset.primary || '';
    document.getElementById('dnsEditSecondary').value = preset.secondary || '';
    document.getElementById('dnsEditTag').value = preset.tag || '';
    document.getElementById('dnsEditBadge').value = preset.badge || '';
    document.getElementById('dnsEditBadgeClass').value = preset.badge_class || '';
    document.getElementById('dnsEditIcon').value = DNS_ICON_OPTIONS.some((o) => o.value === preset.icon) ? preset.icon : 'fa-solid fa-server';
    document.getElementById('dnsEditHideIp').checked = Boolean(preset.hide_ip);
    document.getElementById('dnsEditEnabled').checked = preset.enabled !== false;

    document.getElementById('catalogDnsEditorModal').classList.remove('hidden');
  }

  function closeDnsEditor() {
    document.getElementById('catalogDnsEditorModal')?.classList.add('hidden');
    store.editingDnsIdx = -1;
  }

  function saveDnsFromModal(e) {
    e.preventDefault();
    if (!store.draft) return;

    const name = document.getElementById('dnsEditName').value.trim();
    const primary = document.getElementById('dnsEditPrimary').value.trim();
    const secondary = document.getElementById('dnsEditSecondary').value.trim();
    const rawId = document.getElementById('dnsEditId').value.trim() || name;

    if (!name) {
      toast('Ingresa un nombre para el servidor DNS.', 'warning');
      return;
    }
    if (!isValidIpv4(primary)) {
      toast('La IP Primaria debe ser una dirección IPv4 válida (ej. 1.1.1.1).', 'warning');
      return;
    }
    if (secondary && !isValidIpv4(secondary)) {
      toast('La IP Secundaria debe ser una dirección IPv4 válida o quedar vacía.', 'warning');
      return;
    }

    const cleanId = rawId
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '_')
      .replace(/^[_-]+|[_-]+$/g, '')
      .slice(0, 48) || `dns_${store.draft.dns_presets.length + 1}`;

    const item = {
      id: cleanId === 'custom' ? `dns_${Date.now().toString(36)}` : cleanId,
      name,
      primary,
      secondary: secondary && secondary !== primary ? secondary : '',
      tag: document.getElementById('dnsEditTag').value.trim().slice(0, 120),
      badge: document.getElementById('dnsEditBadge').value.trim().slice(0, 32),
      badge_class: document.getElementById('dnsEditBadgeClass').value,
      icon: document.getElementById('dnsEditIcon').value || 'fa-solid fa-server',
      hide_ip: Boolean(document.getElementById('dnsEditHideIp').checked),
      enabled: Boolean(document.getElementById('dnsEditEnabled').checked)
    };

    if (store.editingDnsIdx < 0) {
      store.draft.dns_presets.push(item);
    } else {
      const prevId = store.draft.dns_presets[store.editingDnsIdx]?.id;
      store.draft.dns_presets[store.editingDnsIdx] = item;
      if (store.draft.default_dns_id === prevId) {
        store.draft.default_dns_id = item.id;
      }
    }

    markDraftDirty();
    closeDnsEditor();
    renderDnsTab();
    toast(`DNS "${name}" actualizado en borrador.`, 'success');
  }

  function handleDnsAction(action, idx) {
    if (!store.draft) return;
    const list = store.draft.dns_presets;
    const item = list[idx];
    if (!item) return;

    if (action === 'edit') {
      openDnsEditor(idx);
    } else if (action === 'set-default') {
      store.draft.default_dns_id = item.id;
      markDraftDirty();
      renderDnsTab();
      toast(`DNS por defecto fijado en "${item.name}".`, 'success');
    } else if (action === 'toggle-enabled') {
      item.enabled = item.enabled === false;
      if (!item.enabled && store.draft.default_dns_id === item.id) {
        const nextActive = list.find((p) => p.enabled !== false);
        if (nextActive) store.draft.default_dns_id = nextActive.id;
      }
      markDraftDirty();
      renderDnsTab();
    } else if (action === 'up' && idx > 0) {
      const tmp = list[idx - 1];
      list[idx - 1] = list[idx];
      list[idx] = tmp;
      markDraftDirty();
      renderDnsTab();
    } else if (action === 'down' && idx < list.length - 1) {
      const tmp = list[idx + 1];
      list[idx + 1] = list[idx];
      list[idx] = tmp;
      markDraftDirty();
      renderDnsTab();
    } else if (action === 'delete') {
      if (list.length <= 1) {
        toast('Debe quedar al menos 1 servidor DNS en el catálogo.', 'warning');
        return;
      }
      list.splice(idx, 1);
      if (store.draft.default_dns_id === item.id && list[0]) {
        store.draft.default_dns_id = list[0].id;
      }
      markDraftDirty();
      renderDnsTab();
      toast(`DNS "${item.name}" eliminado del borrador.`, 'info');
    }
  }

  // =========================================================================
  // TAB 4: ACTUALIZACIONES OTA (STREAMING APK + CANDADO + DOBLE CONFIRMACIÓN)
  // =========================================================================
  function renderOtaTab() {
    const slotsEl = document.getElementById('otaSlotsSummary');
    if (slotsEl) {
      const r2Bound = Boolean(store.otaSlots?.r2_bound);
      const renderSlotCard = (channelKey, label, accent) => {
        const slot = store.otaSlots?.[channelKey] || {};
        const exists = Boolean(slot.exists);
        return `
          <div class="p-4 rounded-xl bg-slate-950/75 border ${channelKey === 'prod' ? 'border-amber-500/25' : 'border-cyan-500/25'} space-y-2">
            <div class="flex items-center justify-between">
              <span class="text-xs font-extrabold ${accent}">${label}</span>
              <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${exists ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30' : 'bg-slate-800 text-slate-400 border border-slate-700'}">
                ${exists ? 'APK EN R2' : 'RANURA VACÍA'}
              </span>
            </div>
            ${exists ? `
              <div class="text-[11px] font-mono text-slate-300 space-y-1">
                <div class="flex justify-between"><span class="text-slate-500">versionCode:</span><span class="text-white font-bold">${Number(slot.version_code || 0)}</span></div>
                <div class="flex justify-between"><span class="text-slate-500">Tamaño:</span><span>${esc(fmtBytes(slot.size_bytes))}</span></div>
                <div class="flex justify-between"><span class="text-slate-500">Subido:</span><span>${esc(fmtDate(slot.uploaded_at))}</span></div>
                <div class="pt-1">
                  <span class="text-slate-500 block text-[10px]">SHA-256:</span>
                  <code class="text-[10px] text-cyan-300 break-all">${esc(slot.sha256 || '—')}</code>
                </div>
              </div>
            ` : `<p class="text-[11px] text-slate-500">${r2Bound ? 'Sin APK subida todavía en este canal.' : 'Cloudflare R2 (APK_BUCKET) no está vinculado.'}</p>`}
          </div>
        `;
      };
      slotsEl.innerHTML =
        renderSlotCard('prod', '🚀 Canal Producción (prod)', 'text-amber-300') +
        renderSlotCard('beta', '🧪 Canal Beta (beta)', 'text-cyan-300');
    }

    if (!store.draft) return;
    const upd = store.draft.app_update || {};
    const pubUpd = store.published?.app_update || {};
    const prodSlotCode = Number(store.otaSlots?.prod?.version_code || 0);
    const minProdNextCode = Math.max(prodSlotCode, pubUpd.enabled ? Number(pubUpd.latest_version_code || 0) : 0) + 1;

    const hintEl = document.getElementById('otaVersionCodeHint');
    if (hintEl) {
      hintEl.textContent = `En canal prod, versionCode debe ser estrictamente mayor que el actual (mínimo sugerido: ${minProdNextCode}).`;
    }

    const setIfIdle = (id, val) => {
      const el = document.getElementById(id);
      if (el && document.activeElement !== el) el.value = val;
    };

    setIfIdle('otaLatestCode', Number(upd.latest_version_code || 1));
    setIfIdle('otaLatestName', upd.latest_version_name || '1.0.0-alpha');
    setIfIdle('otaMinCode', Number(upd.min_version_code || 1));
    setIfIdle('otaApkUrl', upd.apk_url || '');
    setIfIdle('otaSha256', upd.sha256 || '');
    setIfIdle('otaChangelog', upd.changelog || '');

    const enabledCb = document.getElementById('otaEnabledToggle');
    if (enabledCb) enabledCb.checked = Boolean(upd.enabled);

    updateOtaLockUi();
  }

  function updateOtaLockUi() {
    const unlocked = store.otaLockUnlocked;
    const lockBtn = document.getElementById('btnOtaToggleLock');
    const lockBanner = document.getElementById('otaLockStatusBadge');
    const enabledCb = document.getElementById('otaEnabledToggle');
    const minInput = document.getElementById('otaMinCode');
    const applyBtn = document.getElementById('btnSaveOtaDraft');

    if (lockBtn) {
      lockBtn.innerHTML = unlocked
        ? '<i class="fa-solid fa-lock-open mr-1.5"></i>Candado Abierto (Bloquear)'
        : '<i class="fa-solid fa-lock mr-1.5"></i>Desbloquear Controles OTA';
      lockBtn.className = unlocked
        ? 'px-3.5 py-2 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 font-bold text-xs transition'
        : 'px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold text-xs transition';
    }
    if (lockBanner) {
      lockBanner.textContent = unlocked ? 'DESBLOQUEADO' : 'PROTEGIDO CON CANDADO';
      lockBanner.className = unlocked
        ? 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/35'
        : 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35';
    }
    if (enabledCb) enabledCb.disabled = !unlocked;
    if (minInput) minInput.disabled = !unlocked;
    if (applyBtn) applyBtn.disabled = !unlocked;
  }

  function updateOtaApkSizeWarning(file) {
    const fileInput = document.getElementById('otaApkFileInput');
    if (!fileInput || !fileInput.parentElement) return;

    let warnBox = document.getElementById('otaApkSizeWarningBox');
    if (!warnBox) {
      warnBox = document.createElement('div');
      warnBox.id = 'otaApkSizeWarningBox';
      warnBox.setAttribute('role', 'status');
      fileInput.insertAdjacentElement('afterend', warnBox);
    }

    if (!file) {
      warnBox.className = 'hidden';
      warnBox.innerHTML = '';
      return;
    }

    if (file.size > MAX_APK_BYTES) {
      warnBox.className = 'mt-2 rounded-xl p-2.5 bg-rose-500/10 border border-rose-500/35 text-rose-200 text-[11px] flex items-start gap-2';
      warnBox.innerHTML = `
        <i class="fa-solid fa-circle-xmark text-rose-400 mt-0.5 shrink-0"></i>
        <span>El archivo seleccionado pesa <b class="font-mono">${esc(fmtBytes(file.size))}</b> y supera el límite máximo de <b>60 MiB</b> permitido por Cloudflare Edge.</span>
      `;
      return;
    }

    if (file.size > OTA_LEGACY_CLIENT_WARN_BYTES) {
      warnBox.className = 'mt-2 rounded-xl p-2.5 bg-amber-500/10 border border-amber-500/35 text-amber-200 text-[11px] flex items-start gap-2';
      warnBox.innerHTML = `
        <i class="fa-solid fa-triangle-exclamation text-amber-400 mt-0.5 shrink-0"></i>
        <span>
          <b class="text-amber-300">Advertencia de compatibilidad (&gt; 40 MiB):</b>
          este APK pesa <code class="font-mono text-amber-100">${esc(fmtBytes(file.size))}</code>.
          Las instalaciones <code class="font-mono text-amber-100">v1.1.0-alpha</code> (<code class="font-mono">AppUpdateManager.kt</code>) rechazarán descargas OTA superiores a <b>40 MiB</b>.
          La subida sigue permitida (hasta 60 MiB).
        </span>
      `;
      return;
    }

    warnBox.className = 'hidden';
    warnBox.innerHTML = '';
  }

  function startApkUpload() {
    const fileInput = document.getElementById('otaApkFileInput');
    const file = fileInput?.files?.[0];
    const channel = document.getElementById('otaUploadChannel')?.value === 'beta' ? 'beta' : 'prod';
    const versionCode = Number(document.getElementById('otaUploadVersionCode')?.value);
    const versionName = String(document.getElementById('otaUploadVersionName')?.value || '').trim();
    const minCode = Number(document.getElementById('otaUploadMinVersionCode')?.value) || 1;
    const changelog = String(document.getElementById('otaUploadChangelog')?.value || '').trim();

    if (!file) {
      toast('Selecciona un archivo .apk para subir.', 'warning');
      return;
    }
    if (file.size <= 0) {
      toast('El archivo APK seleccionado está vacío.', 'warning');
      return;
    }
    if (file.size > MAX_APK_BYTES) {
      toast(`El archivo supera el máximo permitido de 60 MB (${fmtBytes(file.size)}).`, 'error');
      return;
    }
    if (!Number.isInteger(versionCode) || versionCode < 1) {
      toast('Ingresa un versionCode entero válido (>= 1).', 'warning');
      return;
    }
    if (!/^[a-zA-Z0-9._+-]{1,64}$/.test(versionName)) {
      toast('versionName inválido (ej: 1.2.0 o 1.2.0-beta).', 'warning');
      return;
    }
    if (minCode > versionCode) {
      toast('min_version_code no puede ser mayor que versionCode.', 'warning');
      return;
    }

    const pubMinCode = Number(store.published?.app_update?.min_version_code || 1);
    const raisesMinCode = channel === 'prod' && minCode > pubMinCode;
    const exceedsLegacy40MiB = file.size > OTA_LEGACY_CLIENT_WARN_BYTES;

    if (channel === 'prod') {
      openConfirmModal({
        tone: raisesMinCode ? 'danger' : 'warning',
        icon: 'fa-cloud-arrow-up',
        title: `Subir APK al Canal Producción (prod)`,
        bodyHtml: `
          <p class="text-xs text-slate-300 leading-relaxed">
            Vas a sobrescribir el binario APK en la ranura <b>prod</b> de Cloudflare R2:
          </p>
          <div class="p-3 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono space-y-1 mt-2">
            <div><span class="text-slate-500">Archivo:</span> <span class="text-white">${esc(file.name)} (${esc(fmtBytes(file.size))})</span></div>
            <div><span class="text-slate-500">Versión:</span> <span class="text-cyan-300">v${esc(versionName)} (code ${versionCode})</span></div>
            <div><span class="text-slate-500">min_version_code:</span> <span class="${raisesMinCode ? 'text-rose-400 font-bold' : 'text-slate-200'}">${minCode}</span></div>
          </div>
          ${exceedsLegacy40MiB ? `<p class="text-[11px] text-amber-300 mt-2.5"><i class="fa-solid fa-triangle-exclamation mr-1"></i>Aviso: el APK supera <b>40 MiB</b> (${esc(fmtBytes(file.size))}); las instalaciones <code>v1.1.0-alpha</code> rechazarán esta descarga OTA.</p>` : ''}
          ${raisesMinCode ? `<p class="text-xs text-rose-300 font-semibold mt-2.5"><i class="fa-solid fa-triangle-exclamation mr-1"></i>Doble confirmación: Al subir min_version_code de ${pubMinCode} a ${minCode}, las versiones anteriores quedarán bloqueadas hasta actualizar cuando publiques el catálogo.</p>` : ''}
        `,
        requireCheckbox: true,
        checkboxLabel: 'Confirmo que este APK está firmado con la keystore de producción de JOIF VPN.',
        requireKeyword: raisesMinCode ? 'FORZAR' : '',
        confirmLabel: 'Subir APK a prod',
        confirmClass: raisesMinCode ? 'bg-rose-600 hover:bg-rose-500 text-white' : 'bg-amber-500 hover:bg-amber-400 text-slate-950',
        onConfirm: async () => {
          await executeApkUploadXhr({ file, channel, versionCode, versionName, minCode, changelog });
        }
      });
    } else {
      executeApkUploadXhr({ file, channel, versionCode, versionName, minCode, changelog });
    }
  }

  function executeApkUploadXhr({ file, channel, versionCode, versionName, minCode, changelog }) {
    return new Promise((resolve) => {
      const btn = document.getElementById('btnOtaUploadApk');
      const progWrap = document.getElementById('otaUploadProgressWrap');
      const progBar = document.getElementById('otaUploadProgressBar');
      const progPct = document.getElementById('otaUploadProgressPct');
      const resultBox = document.getElementById('otaUploadResultBox');

      store.otaUploading = true;
      if (btn) btn.disabled = true;
      if (progWrap) progWrap.classList.remove('hidden');
      if (progBar) progBar.style.width = '0%';
      if (progPct) progPct.textContent = '0%';
      if (resultBox) resultBox.classList.add('hidden');

      const qs = new URLSearchParams({
        channel,
        version_code: String(versionCode),
        version_name: versionName
      });
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', `/api/admin/catalog/apk?${qs.toString()}`, true);
      xhr.withCredentials = true;
      const csrfToken = getCsrfToken();
      if (csrfToken) xhr.setRequestHeader('X-CSRF-Token', csrfToken);
      xhr.setRequestHeader('Content-Type', 'application/vnd.android.package-archive');

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && ev.total > 0) {
          const pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100));
          if (progBar) progBar.style.width = `${pct}%`;
          if (progPct) progPct.textContent = pct < 100 ? `${pct}% (${fmtBytes(ev.loaded)} / ${fmtBytes(ev.total)})` : '100% — Calculando SHA-256 en Edge...';
        }
      };

      xhr.onload = () => {
        store.otaUploading = false;
        if (btn) btn.disabled = false;
        let data = {};
        try {
          data = JSON.parse(xhr.responseText || '{}');
        } catch {}

        if (xhr.status >= 200 && xhr.status < 300 && data.ok) {
          if (progBar) progBar.style.width = '100%';
          if (progPct) progPct.textContent = '100% Completado';

          if (resultBox) {
            resultBox.className = 'rounded-xl p-4 bg-emerald-500/10 border border-emerald-500/35 text-xs space-y-2';
            resultBox.innerHTML = `
              <div class="font-bold text-emerald-300 flex items-center gap-1.5">
                <i class="fa-solid fa-circle-check"></i> APK subida a Cloudflare R2 (${esc(data.channel || channel)}) · ${esc(fmtBytes(data.size_bytes || file.size))}
              </div>
              <div class="font-mono text-[11px] space-y-1">
                <div><span class="text-slate-400">URL R2:</span> <code class="text-cyan-300 break-all">${esc(data.apk_url || '')}</code></div>
                <div><span class="text-slate-400">SHA-256:</span> <code class="text-emerald-200 break-all">${esc(data.sha256 || '')}</code></div>
              </div>
            `;
            resultBox.classList.remove('hidden');
          }

          // Actualizar ranura en memoria y autocompletar borrador OTA
          store.otaSlots[channel] = {
            exists: true,
            channel,
            size_bytes: data.size_bytes || file.size,
            sha256: data.sha256 || '',
            version_code: versionCode,
            uploaded_at: data.uploaded_at || new Date().toISOString(),
            apk_url: data.apk_url || ''
          };

          if (store.draft) {
            const currentAppUpdate = store.draft.app_update || {};
            const currentChannels = currentAppUpdate.channels && typeof currentAppUpdate.channels === 'object'
              ? { ...currentAppUpdate.channels }
              : {};

            if (channel === 'beta') {
              currentChannels.beta = {
                ...(currentChannels.beta || {}),
                latest_version_code: versionCode,
                latest_version_name: versionName,
                min_version_code: minCode,
                apk_url: data.apk_url || '',
                sha256: data.sha256 || '',
                changelog: changelog || currentChannels.beta?.changelog || ''
              };
              store.draft.app_update = {
                ...currentAppUpdate,
                channels: currentChannels
              };
            } else {
              store.draft.app_update = {
                ...currentAppUpdate,
                latest_version_code: versionCode,
                latest_version_name: versionName,
                min_version_code: minCode,
                apk_url: data.apk_url || '',
                sha256: data.sha256 || '',
                changelog: changelog || currentAppUpdate.changelog || '',
                ...(Object.keys(currentChannels).length > 0 ? { channels: currentChannels } : {})
              };
            }
            markDraftDirty();
          }

          renderOtaTab();
          toast(`APK ${channel} v${versionName} subida y enlazada en el borrador OTA.`, 'success');
        } else {
          const errMsg = data?.error || `Error subiendo APK (HTTP ${xhr.status})`;
          if (resultBox) {
            resultBox.className = 'rounded-xl p-3 bg-rose-500/10 border border-rose-500/35 text-xs text-rose-200';
            resultBox.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1.5"></i>${esc(errMsg)}`;
            resultBox.classList.remove('hidden');
          }
          toast(errMsg, 'error');
        }
        resolve();
      };

      xhr.onerror = () => {
        store.otaUploading = false;
        if (btn) btn.disabled = false;
        toast('Error de red durante la subida del APK.', 'error');
        resolve();
      };

      xhr.send(file);
    });
  }

  function applyOtaSettingsToDraft(e) {
    e.preventDefault();
    if (!store.draft) return;
    if (!store.otaLockUnlocked) {
      toast('Desbloquea primero el candado de seguridad OTA.', 'warning');
      return;
    }

    const enabled = Boolean(document.getElementById('otaEnabledToggle').checked);
    const latestCode = Number(document.getElementById('otaLatestCode').value) || 1;
    const latestName = document.getElementById('otaLatestName').value.trim() || '1.0.0-alpha';
    const minCode = Number(document.getElementById('otaMinCode').value) || 1;
    const apkUrl = document.getElementById('otaApkUrl').value.trim();
    const sha256 = document.getElementById('otaSha256').value.trim().toLowerCase();
    const changelog = document.getElementById('otaChangelog').value.trim();

    if (minCode > latestCode) {
      toast('min_version_code no puede ser mayor que latest_version_code.', 'warning');
      return;
    }
    if (enabled && (!/^https:\/\//i.test(apkUrl) || !/^[0-9a-f]{64}$/.test(sha256))) {
      toast('Para activar OTA se requiere una URL HTTPS válida y un SHA-256 de 64 caracteres hex.', 'warning');
      return;
    }

    const pubMin = Number(store.published?.app_update?.min_version_code || 1);
    const isRaisingMin = minCode > pubMin;
    const isProdActivation = enabled && !apkUrl.includes('channel=beta');

    const commit = () => {
      const existingChannels = store.draft.app_update?.channels;
      store.draft.app_update = {
        enabled,
        latest_version_code: latestCode,
        latest_version_name: latestName,
        min_version_code: minCode,
        apk_url: apkUrl,
        sha256,
        changelog,
        ...(existingChannels && typeof existingChannels === 'object' ? { channels: existingChannels } : {})
      };
      markDraftDirty();
      renderOtaTab();
      toast('Configuración OTA aplicada al borrador. Guarda o publica para desplegar.', 'success');
    };

    if (isProdActivation || isRaisingMin) {
      openConfirmModal({
        tone: isRaisingMin ? 'danger' : 'warning',
        icon: 'fa-shield-halved',
        title: isRaisingMin ? 'Doble Confirmación: Actualización Obligatoria (prod)' : 'Confirmar Activación OTA en Producción',
        bodyHtml: `
          <p class="text-xs text-slate-300 leading-relaxed">
            ${isRaisingMin
              ? `Estás subiendo <code class="text-rose-300 font-mono">min_version_code</code> de <b>${pubMin}</b> a <b>${minCode}</b>. Todas las instalaciones de Android con código menor quedarán obligadas a actualizar.`
              : `Vas a activar la distribución OTA <b>v${esc(latestName)} (code ${latestCode})</b> en producción.`}
          </p>
          <p class="text-[11px] text-slate-400 mt-2 font-mono break-all">SHA-256: ${esc(sha256 || '—')}</p>
        `,
        requireCheckbox: true,
        checkboxLabel: 'Verifiqué el SHA-256 y asumo el despliegue OTA en dispositivos Android.',
        requireKeyword: isRaisingMin ? 'FORZAR' : '',
        confirmLabel: 'Aplicar al Borrador OTA',
        confirmClass: isRaisingMin ? 'bg-rose-600 hover:bg-rose-500 text-white' : 'bg-amber-500 hover:bg-amber-400 text-slate-950',
        onConfirm: async () => {
          commit();
        }
      });
    } else {
      commit();
    }
  }

  // =========================================================================
  // TAB 5: AJUSTES GLOBALES UNIFICADOS + FINGERPRINTS + MODO AVANZADO
  // =========================================================================
  function renderSettingsTab() {
    if (!store.draft) return;

    const appMode = ['default', 'hybrid', 'free'].includes(store.draft.app_mode) ? store.draft.app_mode : 'default';
    const selectorMode = store.draft.selector_mode === 'single' || store.draft.dual_mode === false ? 'single' : 'dual';

    const freeToggle = document.getElementById('globalFreeModeMasterToggle');
    const freeBadge = document.getElementById('globalFreeModeBadge');
    const isFreeOn = appMode === 'hybrid' || appMode === 'free';
    if (freeToggle) freeToggle.checked = isFreeOn;
    if (freeBadge) {
      freeBadge.textContent = isFreeOn ? `MODO FREE ACTIVO (${appMode.toUpperCase()})` : 'SOLO VIP (DEFAULT)';
      freeBadge.className = isFreeOn
        ? 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
        : 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700';
    }

    const setVal = (id, val) => {
      const el = document.getElementById(id);
      if (el && document.activeElement !== el) el.value = val;
    };

    setVal('catSetAppName', store.draft.app_name || 'JOIF VPN');
    setVal('catSetAppMode', appMode);
    setVal('catSetSelectorMode', selectorMode);
    setVal('catSetAnnouncement', store.draft.announcement || '');
    setVal('catSetGlobalBanner', store.draft.tunnel_banner || '');

    // Huellas de claves (SOLO 12 chars hex — NUNCA secretos)
    const fpBox = document.getElementById('catalogKeyFingerprintsGrid');
    if (fpBox) {
      const fp = store.keyFingerprints || {};
      const entries = [
        { label: 'CATALOG_AES_KEY', desc: 'Cifrado AES-256-GCM del catálogo', val: fp.catalog_aes_key },
        { label: 'PORTAL_HMAC (Actual)', desc: 'Firma canónica central-portal → Edge', val: fp.portal_hmac_current },
        { label: 'PORTAL_HMAC (Previa)', desc: 'Ventana de rotación sin cortes', val: fp.portal_hmac_previous },
        { label: 'AUSPEX_PUBLISH_SECRET', desc: 'Telemetría viva Auspex → Edge', val: fp.auspex_publish_secret }
      ];
      fpBox.innerHTML = entries.map((item) => {
        const cleanFp = String(item.val || '').trim().slice(0, 12);
        const configured = cleanFp.length > 0;
        return `
          <div class="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800 flex items-center justify-between gap-2">
            <div class="min-w-0">
              <span class="text-xs font-bold text-white block truncate">${esc(item.label)}</span>
              <span class="text-[11px] text-slate-500 block truncate">${esc(item.desc)}</span>
            </div>
            <div class="text-right shrink-0">
              ${configured
                ? `<code class="px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 font-mono text-xs font-bold">${esc(cleanFp)}</code>`
                : '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-500 border border-slate-700">No configurada</span>'}
            </div>
          </div>
        `;
      }).join('');
    }

    syncRawJsonEditor();
  }

  function applyAppSettingsToDraft(e) {
    e.preventDefault();
    if (!store.draft) return;

    const appName = document.getElementById('catSetAppName').value.trim() || 'JOIF VPN';
    const appMode = document.getElementById('catSetAppMode').value || 'default';
    const selectorMode = document.getElementById('catSetSelectorMode').value === 'single' ? 'single' : 'dual';
    const announcement = document.getElementById('catSetAnnouncement').value.trim();
    const globalBanner = sanitizeBannerHtmlClient(document.getElementById('catSetGlobalBanner')?.value || '');

    store.draft.app_name = appName;
    store.draft.app_mode = appMode;
    store.draft.selector_mode = selectorMode;
    store.draft.dual_mode = selectorMode === 'dual';
    store.draft.announcement = announcement;
    store.draft.tunnel_banner = globalBanner;

    markDraftDirty();
    renderSettingsTab();
    toast('Ajustes de App aplicados al borrador.', 'success');
  }

  function toggleMasterFreeMode(checked) {
    if (!store.draft) return;
    store.draft.app_mode = checked ? (store.draft.app_mode === 'free' ? 'free' : 'hybrid') : 'default';
    markDraftDirty();
    renderSettingsTab();
    toast(
      checked
        ? 'Modo Free habilitado en borrador (app_mode = hybrid). Guarda o publica para aplicar en la App.'
        : 'Modo Free deshabilitado en borrador (app_mode = default).',
      'info'
    );
  }

  function syncRawJsonEditor() {
    const ta = document.getElementById('advancedRawJsonTextarea');
    if (!ta || !store.draft || document.activeElement === ta) return;
    ta.value = JSON.stringify(store.draft, null, 2);
  }

  function applyRawJsonToDraft() {
    const ta = document.getElementById('advancedRawJsonTextarea');
    if (!ta) return;
    try {
      const parsed = JSON.parse(ta.value);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('El JSON raíz debe ser un objeto de catálogo válido.');
      }
      store.draft = ensureDraftShape(parsed);
      markDraftDirty();
      renderActiveTab();
      toast('JSON crudo validado y aplicado al borrador.', 'success');
    } catch (err) {
      toast('JSON inválido: ' + err.message, 'error');
    }
  }

  function downloadJsonFile(filename, dataObj) {
    const blob = new Blob([JSON.stringify(dataObj, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportFullBackup() {
    if (!store.draft) return;
    const stamp = new Date().toISOString().slice(0, 10);
    downloadJsonFile(`joif-catalog-backup-v${store.publishedVersion || 0}-${stamp}.json`, store.draft);
    toast('Backup completo JSON descargado.', 'success');
  }

  function exportMethodsOnly() {
    if (!store.draft) return;
    const stamp = new Date().toISOString().slice(0, 10);
    downloadJsonFile(`joif-operadoras-payloads-${stamp}.json`, {
      exported_at: new Date().toISOString(),
      type: 'joif_method_regions_only',
      method_regions: store.draft.method_regions || []
    });
    toast('Archivo de Operadoras/Payloads exportado.', 'success');
  }

  function handleImportFile(file, mode) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || ''));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('El archivo no contiene un objeto JSON válido.');
        }

        if (mode === 'methods') {
          const incomingRegions = Array.isArray(parsed.method_regions)
            ? parsed.method_regions
            : Array.isArray(parsed)
              ? parsed
              : null;
          if (!incomingRegions) {
            throw new Error('No se encontró el arreglo "method_regions" en el JSON.');
          }
          openConfirmModal({
            tone: 'warning',
            icon: 'fa-file-import',
            title: 'Importar solo Operadoras / Payloads',
            bodyHtml: `<p class="text-xs text-slate-300">Se reemplazarán las <b>${incomingRegions.length}</b> carpetas de <code class="text-cyan-300 font-mono">method_regions</code> en el borrador actual sin tocar tus nodos, DNS ni OTA.</p>`,
            confirmLabel: 'Importar Operadoras',
            confirmClass: 'bg-cyan-600 hover:bg-cyan-500 text-white',
            onConfirm: async () => {
              store.draft.method_regions = incomingRegions.map((r, i) => ({
                name: String(r?.name || `Operadora ${i + 1}`),
                servers: Array.isArray(r?.servers) ? r.servers : []
              }));
              markDraftDirty();
              renderActiveTab();
              toast(`Importadas ${incomingRegions.length} carpetas de Operadoras al borrador.`, 'success');
            }
          });
        } else {
          if (!Array.isArray(parsed.node_regions) && !Array.isArray(parsed.regions) && !Array.isArray(parsed.method_regions)) {
            throw new Error('El JSON no parece ser un catálogo completo de JOIF VPN.');
          }
          openConfirmModal({
            tone: 'warning',
            icon: 'fa-file-import',
            title: 'Importar Catálogo Completo JSON',
            bodyHtml: `<p class="text-xs text-slate-300">Esto reemplazará todo el borrador actual en memoria con el archivo <b class="text-white">${esc(file.name)}</b>. No se publicará hasta que confirmes publicar.</p>`,
            confirmLabel: 'Importar al Borrador',
            confirmClass: 'bg-amber-500 hover:bg-amber-400 text-slate-950',
            onConfirm: async () => {
              store.draft = ensureDraftShape(parsed);
              markDraftDirty();
              renderActiveTab();
              toast('Catálogo completo importado al borrador.', 'success');
            }
          });
        }
      } catch (err) {
        toast('Error importando JSON: ' + err.message, 'error');
      }
    };
    reader.readAsText(file);
  }

  // =========================================================================
  // TAB 6: AUDITORÍA & HISTORIAL (ROLLBACK 10 VERSIONES + AUDIT LOG 100)
  // =========================================================================
  async function loadHistory() {
    const tbody = document.getElementById('catalogHistoryTbody');
    try {
      const { ok, data } = await apiJson('/api/admin/catalog/history');
      if (!ok) throw new Error(data?.error || 'Error cargando historial');
      const items = Array.isArray(data.items)
        ? data.items
        : Array.isArray(data.snapshots)
          ? data.snapshots
          : Array.isArray(data.history)
            ? data.history
            : [];
      store.history = items;
      renderHistoryTable();
    } catch (err) {
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="6" class="p-6 text-center text-rose-400">Error: ${esc(err.message)}</td></tr>`;
      }
    }
  }

  function renderHistoryTable() {
    const tbody = document.getElementById('catalogHistoryTbody');
    if (!tbody) return;
    const items = store.history || [];
    if (items.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="p-6 text-center text-slate-500">Aún no hay snapshots publicados en Cloudflare R2.</td></tr>';
      return;
    }

    tbody.innerHTML = items.map((item) => {
      const ver = Number(item.version || 0);
      const isCurrent = ver > 0 && ver === store.publishedVersion;
      const canRestore = Boolean(item.r2_key || ver > 0);
      return `
        <tr class="hover:bg-slate-900/50 transition">
          <td class="p-3.5 font-mono">
            <span class="font-extrabold text-white">v${ver}</span>
            ${isCurrent ? '<span class="ml-2 px-2 py-0.5 rounded-full text-[10px] font-sans font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">ACTUAL</span>' : ''}
          </td>
          <td class="p-3.5 text-slate-300 font-mono text-[11px]">${esc(fmtDate(item.published_at))}</td>
          <td class="p-3.5 font-mono text-cyan-300">${Number(item.servers_count ?? 0)}</td>
          <td class="p-3.5 font-mono text-emerald-300">${Number(item.methods_count ?? 0)}</td>
          <td class="p-3.5">
            <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">${esc(item.reason || 'PUBLISH')}</span>
          </td>
          <td class="p-3.5 text-right">
            <button type="button" data-history-action="rollback" data-version="${ver}" ${!canRestore ? 'disabled' : ''} class="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/30 disabled:opacity-40 border border-amber-500/35 text-amber-200 font-bold text-[11px] transition">
              <i class="fa-solid fa-clock-rotate-left mr-1"></i>Restaurar (Rollback)
            </button>
          </td>
        </tr>
      `;
    }).join('');
  }

  function openRollbackConfirm(targetVersion) {
    const snap = (store.history || []).find((x) => Number(x.version) === Number(targetVersion));
    const nextVer = Math.max(store.publishedVersion, Number(store.liveStatus?.effective_version || 0), Number(targetVersion)) + 1;

    openConfirmModal({
      tone: 'warning',
      icon: 'fa-clock-rotate-left',
      title: `Restaurar Versión v${targetVersion} (Rollback)`,
      bodyHtml: `
        <p class="text-xs text-slate-300 leading-relaxed">
          Se restaurará el snapshot inmutable <b class="text-amber-300">v${Number(targetVersion)}</b> desde Cloudflare R2 y se publicará como una <b>nueva versión v${nextVer}</b>.
        </p>
        <div class="grid grid-cols-3 gap-2.5 text-xs font-mono mt-3">
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">FECHA SNAPSHOT</span>
            <span class="text-slate-200 text-[11px]">${esc(fmtDate(snap?.published_at))}</span>
          </div>
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">NODOS</span>
            <span class="text-cyan-300 font-bold">${Number(snap?.servers_count ?? 0)}</span>
          </div>
          <div class="p-2.5 rounded-xl bg-slate-900 border border-slate-800">
            <span class="text-[10px] text-slate-500 block">MÉTODOS</span>
            <span class="text-emerald-300 font-bold">${Number(snap?.methods_count ?? 0)}</span>
          </div>
        </div>
        <div class="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-200 text-[11px] mt-3 flex items-start gap-2">
          <i class="fa-solid fa-circle-info text-cyan-400 mt-0.5 shrink-0"></i>
          <span>La telemetría y el <b>Tier operativo vivo de Auspex</b> (<code class="font-mono">live_status</code>) se preservan intactos al generar <b>v${nextVer}</b>.</span>
        </div>
      `,
      requireCheckbox: true,
      checkboxLabel: `Confirmo ejecutar rollback hacia v${Number(targetVersion)} generando la nueva versión v${nextVer}.`,
      confirmLabel: `Ejecutar Rollback → v${nextVer}`,
      confirmClass: 'bg-amber-500 hover:bg-amber-400 text-slate-950',
      onConfirm: async (setModalError) => {
        const { ok, status, data } = await apiJson('/api/admin/catalog/rollback', {
          method: 'POST',
          body: JSON.stringify({ target_version: Number(targetVersion) })
        });
        if (!ok) {
          setModalError(data?.error || `Error ejecutando rollback (HTTP ${status})`);
          return false;
        }
        toast(`Rollback completado: v${targetVersion} restaurada como v${data?.version ?? nextVer}.`, 'success');
        await loadState({ force: true });
        await loadHistory();
        await loadAuditLog();
        return true;
      }
    });
  }

  async function loadAuditLog() {
    const tbody = document.getElementById('catalogAuditLogTbody');
    store.auditLoading = true;
    try {
      const { ok, data } = await apiJson('/api/admin/audit-log?limit=100');
      if (!ok) throw new Error(data?.error || 'Error cargando Audit Log');
      store.auditEvents = Array.isArray(data.events) ? data.events : [];
      renderAuditLogTable();
    } catch (err) {
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="6" class="p-6 text-center text-rose-400">Error: ${esc(err.message)}</td></tr>`;
      }
    } finally {
      store.auditLoading = false;
    }
  }

  function renderAuditLogTable() {
    const tbody = document.getElementById('catalogAuditLogTbody');
    const actionSel = document.getElementById('catalogAuditActionFilter');
    if (!tbody) return;

    const actions = [...new Set(store.auditEvents.map((e) => e.action).filter(Boolean))].sort();
    if (actionSel) {
      const cur = store.auditActionFilter;
      actionSel.innerHTML = '<option value="">Todas las Acciones</option>' +
        actions.map((a) => `<option value="${esc(a)}" ${a === cur ? 'selected' : ''}>${esc(a)}</option>`).join('');
    }

    const q = store.auditSearch.trim().toLowerCase();
    const filtered = store.auditEvents.filter((ev) => {
      if (store.auditActionFilter && ev.action !== store.auditActionFilter) return false;
      if (q) {
        const hay = `${ev.action} ${ev.resource_id} ${ev.summary} ${ev.actor} ${ev.ip} ${ev.result}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="p-6 text-center text-slate-500">No hay eventos de auditoría registrados para este filtro.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((ev) => {
      const resUpper = String(ev.result || 'OK').toUpperCase();
      const isOk = resUpper === 'OK' || resUpper === 'SUCCESS';
      const isConflict = resUpper === 'CONFLICT';
      const resCls = isOk
        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
        : isConflict
          ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
          : 'bg-rose-500/15 text-rose-300 border-rose-500/35';

      return `
        <tr class="hover:bg-slate-900/50 transition">
          <td class="p-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${esc(fmtDate(ev.timestamp))}</td>
          <td class="p-3">
            <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-500/10 text-cyan-300 border border-cyan-500/25">${esc(ev.action)}</span>
          </td>
          <td class="p-3 font-mono text-[11px] text-white">
            <span class="block">${esc(ev.resource_id || '—')}</span>
            <span class="font-sans text-[11px] text-slate-400 block max-w-md truncate" title="${esc(ev.summary || '')}">${esc(ev.summary || '')}</span>
          </td>
          <td class="p-3 font-mono text-[11px] text-slate-300">${esc(ev.actor || '—')}</td>
          <td class="p-3 font-mono text-[11px] text-slate-400">${esc(ev.ip || '—')}</td>
          <td class="p-3 text-right">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${resCls}">${esc(resUpper)}</span>
          </td>
        </tr>
      `;
    }).join('');
  }

  // =========================================================================
  // MODAL REUTILIZABLE DE CONFIRMACIÓN CRÍTICA (SIMPLE Y DOBLE CONFIRMACIÓN)
  // =========================================================================
  function openConfirmModal(opts) {
    const modal = document.getElementById('catalogConfirmModal');
    if (!modal) return;
    store.confirmOpts = opts;

    const iconWrap = document.getElementById('confirmModalIconWrap');
    const titleEl = document.getElementById('confirmModalTitle');
    const bodyEl = document.getElementById('confirmModalBody');
    const checkWrap = document.getElementById('confirmModalCheckWrap');
    const checkInput = document.getElementById('confirmModalCheckbox');
    const checkLabel = document.getElementById('confirmModalCheckLabel');
    const kwWrap = document.getElementById('confirmModalKeywordWrap');
    const kwInput = document.getElementById('confirmModalKeywordInput');
    const kwTarget = document.getElementById('confirmModalKeywordTarget');
    const errBox = document.getElementById('confirmModalError');
    const okBtn = document.getElementById('confirmModalOkBtn');

    const toneMap = {
      danger: 'bg-rose-500/15 text-rose-400 border-rose-500/35',
      warning: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
      cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
    };
    if (iconWrap) {
      iconWrap.className = `w-11 h-11 rounded-xl border flex items-center justify-center text-lg shrink-0 ${toneMap[opts.tone] || toneMap.cyan}`;
      iconWrap.innerHTML = `<i class="fa-solid ${esc(opts.icon || 'fa-shield-halved')}"></i>`;
    }
    if (titleEl) titleEl.textContent = opts.title || 'Confirmar Acción Crítica';
    if (bodyEl) bodyEl.innerHTML = opts.bodyHtml || '';
    if (errBox) {
      errBox.classList.add('hidden');
      errBox.innerHTML = '';
    }

    const needCheck = Boolean(opts.requireCheckbox);
    if (checkWrap) checkWrap.classList.toggle('hidden', !needCheck);
    if (checkInput) checkInput.checked = false;
    if (checkLabel) checkLabel.textContent = opts.checkboxLabel || 'Confirmo esta acción.';

    const kw = String(opts.requireKeyword || '').trim();
    if (kwWrap) kwWrap.classList.toggle('hidden', !kw);
    if (kwInput) kwInput.value = '';
    if (kwTarget) kwTarget.textContent = kw;

    if (okBtn) {
      okBtn.textContent = opts.confirmLabel || 'Confirmar';
      okBtn.className = `px-4 py-2.5 rounded-xl font-extrabold text-xs transition flex items-center justify-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed ${opts.confirmClass || 'bg-cyan-600 hover:bg-cyan-500 text-white'}`;
    }

    syncConfirmModalButtonState();
    modal.classList.remove('hidden');
  }

  function syncConfirmModalButtonState() {
    const opts = store.confirmOpts;
    const okBtn = document.getElementById('confirmModalOkBtn');
    if (!opts || !okBtn) return;

    const checkOk = !opts.requireCheckbox || Boolean(document.getElementById('confirmModalCheckbox')?.checked);
    const kw = String(opts.requireKeyword || '').trim();
    const kwOk = !kw || String(document.getElementById('confirmModalKeywordInput')?.value || '').trim().toUpperCase() === kw.toUpperCase();
    okBtn.disabled = !(checkOk && kwOk);
  }

  function closeConfirmModal() {
    document.getElementById('catalogConfirmModal')?.classList.add('hidden');
    store.confirmOpts = null;
  }

  async function executeConfirmModal() {
    const opts = store.confirmOpts;
    if (!opts) return;
    const okBtn = document.getElementById('confirmModalOkBtn');
    const errBox = document.getElementById('confirmModalError');
    if (errBox) {
      errBox.classList.add('hidden');
      errBox.innerHTML = '';
    }

    const setModalError = (msg, isHtml = false) => {
      if (!errBox) return;
      if (isHtml) errBox.innerHTML = msg;
      else errBox.textContent = String(msg || 'Error ejecutando la acción.');
      errBox.classList.remove('hidden');
    };

    if (okBtn) okBtn.disabled = true;
    try {
      const res = typeof opts.onConfirm === 'function' ? await opts.onConfirm(setModalError) : true;
      if (res !== false) {
        closeConfirmModal();
      }
    } catch (err) {
      setModalError(err?.message || 'Error inesperado.');
    } finally {
      if (store.confirmOpts) syncConfirmModalButtonState();
    }
  }

  // =========================================================================
  // RENDERIZADO POR PESTAÑA ACTIVA Y ENLACE DE EVENTOS
  // =========================================================================
  function renderActiveTab() {
    if (store.activeTab === 'catalogNodes') renderNodesTab();
    else if (store.activeTab === 'catalogMethods') renderMethodsTab();
    else if (store.activeTab === 'catalogDns') renderDnsTab();
    else if (store.activeTab === 'catalogOta') renderOtaTab();
    else if (store.activeTab === 'catalogSettings') renderSettingsTab();
    else if (store.activeTab === 'catalogAudit') {
      renderHistoryTable();
      renderAuditLogTable();
    }
  }

  async function onTabActivated(tabName) {
    bindEventsOnce();
    store.activeTab = tabName;
    if (
      tabName === 'auspexOverview' ||
      tabName === 'catalogNodes' ||
      tabName === 'catalogMethods' ||
      tabName === 'catalogDns' ||
      tabName === 'catalogOta' ||
      tabName === 'catalogSettings' ||
      tabName === 'catalogAudit'
    ) {
      if (!store.loaded || tabName === 'auspexOverview' || tabName === 'catalogOta') {
        await loadState({ preserveLocal: true });
      } else {
        renderDraftBar();
        renderActiveTab();
      }
    }

    if (tabName === 'catalogAudit') {
      loadHistory();
      loadAuditLog();
    }
  }

  function populateStaticSelects() {
    const fillProto = (id) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.innerHTML = PROTOCOLS.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
    };
    fillProto('nodeEditProtocol');
    fillProto('methodEditProtocol');

    const rtSel = document.getElementById('methodEditRoutingType');
    if (rtSel) {
      rtSel.innerHTML = ROUTING_TYPES.map((r) => `<option value="${esc(r.value)}">${esc(r.label)}</option>`).join('');
    }
    const rtFilter = document.getElementById('catalogMethodRoutingFilter');
    if (rtFilter) {
      rtFilter.innerHTML = '<option value="ALL">Todos los Ruteos</option>' +
        ROUTING_TYPES.filter((r) => r.value).map((r) => `<option value="${esc(r.value)}">${esc(r.label)}</option>`).join('');
    }

    const cDatalist = document.getElementById('catalogCountriesDatalist');
    if (cDatalist) {
      cDatalist.innerHTML = COUNTRY_PRESETS.map((c) => `<option value="${esc(c.code)}">${esc(c.label)}</option>`).join('');
    }
    const opDatalist = document.getElementById('catalogOperatorsDatalist');
    if (opDatalist) {
      opDatalist.innerHTML = OPERATOR_PRESETS.map((o) => `<option value="${esc(o)}"></option>`).join('');
    }

    const dnsBcSel = document.getElementById('dnsEditBadgeClass');
    if (dnsBcSel) {
      dnsBcSel.innerHTML = DNS_BADGE_CLASSES.map((b) => `<option value="${esc(b.value)}">${esc(b.label)}</option>`).join('');
    }
    const dnsIcSel = document.getElementById('dnsEditIcon');
    if (dnsIcSel) {
      dnsIcSel.innerHTML = DNS_ICON_OPTIONS.map((i) => `<option value="${esc(i.value)}">${esc(i.label)}</option>`).join('');
    }
  }

  function bindEventsOnce() {
    if (store.initialized) return;
    store.initialized = true;
    populateStaticSelects();

    // Formularios
    document.getElementById('catalogNodeEditorForm')?.addEventListener('submit', saveNodeFromModal);
    document.getElementById('catalogMethodEditorForm')?.addEventListener('submit', saveMethodFromModal);
    document.getElementById('catalogDnsEditorForm')?.addEventListener('submit', saveDnsFromModal);
    document.getElementById('catalogOtaDraftForm')?.addEventListener('submit', applyOtaSettingsToDraft);
    document.getElementById('catalogAppSettingsForm')?.addEventListener('submit', applyAppSettingsToDraft);

    // Live preview del banner de nodo (sandboxed iframe)
    const bannerTa = document.getElementById('nodeEditBanner');
    const nameInput = document.getElementById('nodeEditName');
    const refreshNodePreview = () => {
      updateBannerIframe('nodeBannerPreviewIframe', bannerTa?.value || '', nameInput?.value || 'JOIF VPN');
    };
    bannerTa?.addEventListener('input', refreshNodePreview);
    nameInput?.addEventListener('input', refreshNodePreview);

    // Filtros Nodos
    document.getElementById('catalogNodeSearch')?.addEventListener('input', (e) => {
      store.nodeSearch = e.target.value || '';
      renderNodesTab();
    });
    document.getElementById('catalogNodeCountryFilter')?.addEventListener('change', (e) => {
      store.nodeCountryFilter = e.target.value || 'ALL';
      renderNodesTab();
    });
    document.getElementById('catalogNodeTierFilter')?.addEventListener('change', (e) => {
      store.nodeTierFilter = e.target.value || 'ALL';
      renderNodesTab();
    });
    document.getElementById('catalogNodeStatusFilter')?.addEventListener('change', (e) => {
      store.nodeStatusFilter = e.target.value || 'ALL';
      renderNodesTab();
    });

    // Filtros Métodos
    document.getElementById('catalogMethodSearch')?.addEventListener('input', (e) => {
      store.methodSearch = e.target.value || '';
      renderMethodsTab();
    });
    document.getElementById('catalogMethodCountryFilter')?.addEventListener('change', (e) => {
      store.methodCountryFilter = e.target.value || 'ALL';
      renderMethodsTab();
    });
    document.getElementById('catalogMethodOperatorFilter')?.addEventListener('change', (e) => {
      store.methodOperatorFilter = e.target.value || 'ALL';
      renderMethodsTab();
    });
    document.getElementById('catalogMethodRoutingFilter')?.addEventListener('change', (e) => {
      store.methodRoutingFilter = e.target.value || 'ALL';
      renderMethodsTab();
    });

    // DNS default selector
    document.getElementById('catalogDefaultDnsSelect')?.addEventListener('change', (e) => {
      if (!store.draft) return;
      store.draft.default_dns_id = e.target.value;
      markDraftDirty();
      renderDnsTab();
      toast('DNS por defecto actualizado en el borrador.', 'success');
    });

    // Master Free Toggle + Tank hours helper
    document.getElementById('globalFreeModeMasterToggle')?.addEventListener('change', (e) => {
      toggleMasterFreeMode(Boolean(e.target.checked));
    });
    document.getElementById('auspexSetTankMax')?.addEventListener('input', (e) => {
      const mins = Number(e.target.value);
      const helper = document.getElementById('auspexTankHoursHelper');
      if (helper) helper.textContent = Number.isFinite(mins) && mins >= 0 ? `= ${(mins / 60).toFixed(1)} horas` : '';
    });

    // Import files (Modo Avanzado) + Advertencia tamaño APK > 40 MiB (v1.1.0-alpha)
    document.getElementById('otaApkFileInput')?.addEventListener('change', (e) => {
      updateOtaApkSizeWarning(e.target.files?.[0] || null);
    });
    document.getElementById('importFullJsonInput')?.addEventListener('change', (e) => {
      const f = e.target.files?.[0];
      if (f) handleImportFile(f, 'full');
      e.target.value = '';
    });
    document.getElementById('importMethodsJsonInput')?.addEventListener('change', (e) => {
      const f = e.target.files?.[0];
      if (f) handleImportFile(f, 'methods');
      e.target.value = '';
    });

    // Audit Log filtros
    document.getElementById('catalogAuditSearch')?.addEventListener('input', (e) => {
      store.auditSearch = e.target.value || '';
      renderAuditLogTable();
    });
    document.getElementById('catalogAuditActionFilter')?.addEventListener('change', (e) => {
      store.auditActionFilter = e.target.value || '';
      renderAuditLogTable();
    });

    // Confirm Modal inputs
    document.getElementById('confirmModalCheckbox')?.addEventListener('change', syncConfirmModalButtonState);
    document.getElementById('confirmModalKeywordInput')?.addEventListener('input', syncConfirmModalButtonState);
    document.getElementById('confirmModalOkBtn')?.addEventListener('click', executeConfirmModal);

    // Delegación global de clicks para controles de catálogo
    document.addEventListener('click', (event) => {
      const catBtn = event.target.closest('[data-catalog-action]');
      if (catBtn) {
        const act = catBtn.getAttribute('data-catalog-action');
        if (act === 'reload-state') loadState({ force: true });
        else if (act === 'save-draft') saveDraft();
        else if (act === 'publish') openPublishConfirm();
        else if (act === 'goto-tab' && typeof window.switchAdminTab === 'function') {
          window.switchAdminTab(catBtn.getAttribute('data-tab') || 'catalogNodes');
        } else if (act === 'new-manual-node') openNodeEditor(-1, -1, true);
        else if (act === 'new-method-folder') handleMethodFolderAction('create', -1);
        else if (act === 'new-method') openMethodEditor(-1, -1);
        else if (act === 'new-dns') openDnsEditor(-1);
        else if (act === 'restore-default-dns') {
          if (!store.draft) return;
          store.draft.dns_presets = [
            { id: 'cloudflare', name: 'Cloudflare DNS', primary: '1.1.1.1', secondary: '1.0.0.1', tag: 'Ultra Rápido • Sin Logs • Privacidad', badge: 'Recomendado', badge_class: 'recommended', icon: 'fa-solid fa-bolt', hide_ip: false, enabled: true },
            { id: 'google', name: 'Google Public DNS', primary: '8.8.8.8', secondary: '8.8.4.4', tag: 'Confiable • Cobertura Global • Anycast', badge: 'Popular', badge_class: 'popular', icon: 'fa-brands fa-google', hide_ip: false, enabled: true },
            { id: 'adguard', name: 'AdGuard DNS', primary: '94.140.14.14', secondary: '94.140.15.15', tag: 'Bloquea Anuncios, Rastreadores y Telemetría', badge: 'Anti-Anuncios', badge_class: 'security', icon: 'fa-solid fa-ban', hide_ip: false, enabled: true },
            { id: 'quad9', name: 'IBM Quad9', primary: '9.9.9.9', secondary: '149.112.112.112', tag: 'Seguridad • Anti-Malware y Phishing', badge: 'Seguridad', badge_class: 'security', icon: 'fa-solid fa-shield-virus', hide_ip: false, enabled: true }
          ];
          store.draft.default_dns_id = 'cloudflare';
          markDraftDirty();
          renderDnsTab();
          toast('Presets DNS por defecto restaurados en el borrador.', 'info');
        } else if (act === 'toggle-ota-lock') {
          store.otaLockUnlocked = !store.otaLockUnlocked;
          updateOtaLockUi();
        } else if (act === 'upload-apk') startApkUpload();
        else if (act === 'validate-payload') validateMethodPayload();
        else if (act === 'toggle-advanced-mode') {
          const panel = document.getElementById('advancedModePanel');
          if (panel) {
            panel.classList.toggle('hidden');
            if (!panel.classList.contains('hidden')) syncRawJsonEditor();
          }
        } else if (act === 'apply-raw-json') applyRawJsonToDraft();
        else if (act === 'format-raw-json') {
          const ta = document.getElementById('advancedRawJsonTextarea');
          if (ta) {
            try {
              ta.value = JSON.stringify(JSON.parse(ta.value), null, 2);
              toast('JSON formateado.', 'info');
            } catch (err) {
              toast('JSON inválido: ' + err.message, 'error');
            }
          }
        } else if (act === 'export-full') exportFullBackup();
        else if (act === 'export-methods') exportMethodsOnly();
        else if (act === 'trigger-import-full') document.getElementById('importFullJsonInput')?.click();
        else if (act === 'trigger-import-methods') document.getElementById('importMethodsJsonInput')?.click();
        else if (act === 'apply-free-defaults') {
          const setV = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
          setV('auspexSetAdMinutes', 45);
          setV('auspexSetAdMb', 750);
          setV('auspexSetTankMax', 180);
          setV('auspexSetTankThreshold', 30);
          const helper = document.getElementById('auspexTankHoursHelper');
          if (helper) helper.textContent = '= 3.0 horas';
          toast('Defaults recomendados cargados (+45 min / +750 MB / 3h / <30 min). Haz clic en Guardar en Caliente.', 'info');
        } else if (act === 'reload-history') loadHistory();
        else if (act === 'reload-audit') loadAuditLog();
        else if (act === 'close-node-modal') closeNodeEditor();
        else if (act === 'close-method-modal') closeMethodEditor();
        else if (act === 'close-dns-modal') closeDnsEditor();
        else if (act === 'close-confirm-modal') closeConfirmModal();
        return;
      }

      const nodeBtn = event.target.closest('[data-node-action]');
      if (nodeBtn) {
        const act = nodeBtn.getAttribute('data-node-action');
        const rIdx = Number(nodeBtn.getAttribute('data-region-idx'));
        const sIdx = Number(nodeBtn.getAttribute('data-server-idx'));
        if (act === 'edit') openNodeEditor(rIdx, sIdx);
        else if (act === 'delete') deleteNodeFromDraft(rIdx, sIdx);
        return;
      }

      const tagBtn = event.target.closest('[data-banner-tag]');
      if (tagBtn) {
        insertBannerTag(tagBtn.getAttribute('data-banner-tag') || '');
        return;
      }

      const tplBtn = event.target.closest('[data-method-template]');
      if (tplBtn) {
        applyMethodTemplate(tplBtn.getAttribute('data-method-template') || '');
        return;
      }

      const macroBtn = event.target.closest('[data-payload-macro]');
      if (macroBtn) {
        insertPayloadMacro(macroBtn.getAttribute('data-payload-macro') || '');
        return;
      }

      const mtdBtn = event.target.closest('[data-method-action]');
      if (mtdBtn) {
        handleMethodAction(
          mtdBtn.getAttribute('data-method-action'),
          Number(mtdBtn.getAttribute('data-region-idx')),
          Number(mtdBtn.getAttribute('data-method-idx'))
        );
        return;
      }

      const fldBtn = event.target.closest('[data-method-folder-action]');
      if (fldBtn) {
        handleMethodFolderAction(
          fldBtn.getAttribute('data-method-folder-action'),
          Number(fldBtn.getAttribute('data-region-idx'))
        );
        return;
      }

      const dnsBtn = event.target.closest('[data-dns-action]');
      if (dnsBtn) {
        handleDnsAction(
          dnsBtn.getAttribute('data-dns-action'),
          Number(dnsBtn.getAttribute('data-dns-idx'))
        );
        return;
      }

      const histBtn = event.target.closest('[data-history-action]');
      if (histBtn) {
        const act = histBtn.getAttribute('data-history-action');
        if (act === 'rollback') {
          openRollbackConfirm(Number(histBtn.getAttribute('data-version')));
        }
      }
    });
  }

  window.CatalogUI = {
    init: bindEventsOnce,
    loadState,
    onTabActivated,
    openNodeFromFleet,
    confirmCritical: openConfirmModal,
    refreshDashboardEdge: renderDashboardEdgeBlock,
    renderNodesIfActive: () => {
      if (store.activeTab === 'catalogNodes') renderNodesTab();
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindEventsOnce);
  } else {
    bindEventsOnce();
  }
})();
