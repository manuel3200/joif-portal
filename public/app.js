let allServers = [];
let allAccounts = [];
let currentApiKeys = [];
let currentSettings = {};
let adminSessionActive = false;
let adminCsrfToken = '';
window.currentAuthSession = null;

function getAdminCsrfToken() {
  if (adminCsrfToken) return adminCsrfToken;
  const match = document.cookie.match(/(?:^|;\s*)joif_csrf=([^;]+)/);
  if (!match) return '';
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}
window.getAdminCsrfToken = getAdminCsrfToken;

async function adminFetch(url, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const csrf = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' ? getAdminCsrfToken() : '';
  const headers = {
    ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
    ...(options.headers || {})
  };
  const res = await fetch(url, {
    ...options,
    headers,
    credentials: 'same-origin'
  });
  return res;
}

async function checkAdminSession() {
  try {
    const res = await adminFetch('/api/auth/session');
    if (!res.ok) {
      adminSessionActive = false;
      adminCsrfToken = '';
      window.currentAuthSession = null;
      return false;
    }
    const data = await res.json().catch(() => ({}));
    adminSessionActive = Boolean(data && data.authenticated);
    window.currentAuthSession = adminSessionActive ? data : null;
    if (data && data.csrf_token) adminCsrfToken = data.csrf_token;
    return adminSessionActive;
  } catch {
    adminSessionActive = false;
    adminCsrfToken = '';
    window.currentAuthSession = null;
    return false;
  }
}
let portalPublicConfig = { telegram_verification_enabled: false, telegram_bot_username: '', telegram_group_link: '' };
let auspexOverviewCache = null;
let auspexUserCreateMode = 'VIP_SEAT_CLAIM';
let auspexSearchTimer = null;
let resellerPlansCache = [];

function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/`/g, '&#96;');
}

function formatBytesToGB(bytes) {
    const num = Number(bytes);
    if (!Number.isFinite(num) || num <= 0) return '0.00 GB';
    const gb = num / (1024 ** 3);
    return `${gb.toFixed(2)} GB`;
}

function formatDateShort(value) {
    if (!value) return '—';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    return d.toLocaleString();
}

function generateSecurePassword(length = 12) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
    const array = new Uint32Array(length);
    if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(array);
        return Array.from(array, (x) => chars[x % chars.length]).join('');
    }
    let out = '';
    for (let i = 0; i < length; i++) out += chars.charAt(Math.floor(Math.random() * chars.length));
    return out;
}

function showAdminToast(message, type = 'info') {
    const container = document.getElementById('adminToastContainer');
    if (!container) return;
    const styles = {
        success: 'bg-emerald-950/95 border-emerald-500/40 text-emerald-200',
        error: 'bg-rose-950/95 border-rose-500/40 text-rose-200',
        warning: 'bg-amber-950/95 border-amber-500/40 text-amber-200',
        info: 'bg-slate-900/95 border-cyan-500/40 text-slate-200'
    };
    const icons = {
        success: 'fa-circle-check text-emerald-400',
        error: 'fa-circle-xmark text-rose-400',
        warning: 'fa-triangle-exclamation text-amber-400',
        info: 'fa-circle-info text-cyan-400'
    };
    const toast = document.createElement('div');
    toast.className = `pointer-events-auto rounded-xl border px-4 py-3 text-xs font-semibold shadow-2xl backdrop-blur-md flex items-start gap-2.5 transition-all duration-200 ${styles[type] || styles.info}`;
    toast.innerHTML = `<i class="fa-solid ${icons[type] || icons.info} mt-0.5 shrink-0"></i><span class="break-words">${escapeHtml(message)}</span>`;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(6px)';
        setTimeout(() => toast.remove(), 220);
    }, 4200);
}

async function copyToClipboardSafe(text, successMsg = 'Copiado al portapapeles') {
    try {
        await navigator.clipboard.writeText(text);
        showAdminToast(successMsg, 'success');
    } catch {
        showAdminToast('No se pudo copiar automáticamente. Cópialo manualmente.', 'warning');
    }
}

function isAdminDomainMode() {
    if (typeof window.__IS_ADMIN_DOMAIN__ === 'boolean') {
        return window.__IS_ADMIN_DOMAIN__;
    }
    const host = (window.location.hostname || '').toLowerCase();
    return host === 'panel.joif.net' || host.startsWith('panel.') || host.startsWith('admin.');
}

function isJwtTokenStructurallyValid(token) {
    if (!token || typeof token !== 'string') return false;
    const parts = token.split('.');
    if (parts.length !== 2 && parts.length !== 3) return false;
    if (parts.some((p) => !p)) return false;
    try {
        const payloadPart = parts.length === 2 ? parts[0] : parts[1];
        const payloadB64 = payloadPart.replace(/-/g, '+').replace(/_/g, '/');
        const padded = payloadB64.padEnd(payloadB64.length + ((4 - (payloadB64.length % 4)) % 4), '=');
        const payload = JSON.parse(atob(padded));
        if (!payload || typeof payload !== 'object') return false;
        if (parts.length === 2) {
            const expMs = Number(payload.exp);
            if (!Number.isFinite(expMs) || expMs <= Date.now()) {
                return false;
            }
            return true;
        }
        if (typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now()) {
            return false;
        }
        return true;
    } catch {
        return false;
    }
}

async function loadPublicConfig() {
    try {
        const res = await fetch('/api/public/config');
        const data = await res.json();
        if (data.success) {
            portalPublicConfig = data;
            if (data.site_title && !isAdminDomainMode()) {
                document.title = `${data.site_title} - Servidores SSH & WebSocket Gratuitos`;
            }
        }
    } catch {}
}

document.addEventListener('DOMContentLoaded', async () => {
    if (isAdminDomainMode()) {
        document.title = 'JOIF VPN — Panel de Control Total';
        const brandTitle = document.getElementById('adminBrandTitle');
        const brandSubtitle = document.getElementById('adminBrandSubtitle');
        const loginTitle = document.getElementById('adminLoginTitle');
        if (brandTitle) brandTitle.textContent = 'JOIF VPN';
        if (brandSubtitle) brandSubtitle.textContent = 'PANEL DE CONTROL TOTAL';
        if (loginTitle) loginTitle.textContent = 'JOIF VPN — Panel de Control Total';

        const ok = await checkAdminSession();
        if (ok) {
            showAdminView();
        } else {
            document.getElementById('adminApp').classList.add('hidden');
            openAdminLoginModal();
        }
        return;
    }

    loadPublicConfig();
    loadServers();

    if (window.location.hash === '#admin') {
        const ok = await checkAdminSession();
        if (ok) {
            showAdminView();
        } else {
            openAdminLoginModal();
        }
    }
});

// --------------------------------------------------------
// 1. CARGA PÚBLICA
// --------------------------------------------------------
async function loadServers() {
    try {
        const res = await fetch('/api/public/servers');
        const data = await res.json();
        if (data.success) {
            allServers = data.servers;
            renderServers(allServers);
        }
    } catch (err) {
        document.getElementById('serversGrid').innerHTML = `
            <div class="col-span-full py-12 text-center text-rose-400">
                <i class="fa-solid fa-triangle-exclamation text-2xl mb-2"></i>
                <p>No se pudo conectar con el portal. Intenta recargar la página.</p>
            </div>
        `;
    }
}

function renderServers(servers) {
    const grid = document.getElementById('serversGrid');
    document.getElementById('serverCountBadge').innerText = `${servers.length} Servidores`;

    if (servers.length === 0) {
        grid.innerHTML = '<div class="col-span-full py-12 text-center text-slate-500">No hay servidores disponibles.</div>';
        return;
    }

    grid.innerHTML = servers.map(s => {
        const percent = Math.min(100, Math.round((s.accounts_today / s.daily_limit) * 100));
        const isFull = s.slots_remaining <= 0;
        const safeId = escapeHtml(s.id);
        const safeFlag = escapeHtml(s.flag || '🌐');
        const safeName = escapeHtml(s.name);
        const safeCountry = escapeHtml(s.country_name);
        const safeDomain = escapeHtml(s.domain);

        return `
            <div class="card-glass rounded-2xl p-5 flex flex-col justify-between transition-all duration-300">
                <div>
                    <div class="flex items-start justify-between mb-3">
                        <div class="flex items-center gap-3">
                            <span class="text-3xl">${safeFlag}</span>
                            <div>
                                <h3 class="font-bold text-white text-base leading-snug">${safeName}</h3>
                                <span class="text-xs text-slate-400">${safeCountry}</span>
                            </div>
                        </div>
                        <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 pulse-dot"></span> Online
                        </span>
                    </div>

                    <div class="bg-slate-900/70 rounded-xl p-3 border border-slate-800/80 mb-4 space-y-1.5 text-xs font-mono">
                        <div class="flex justify-between text-slate-300">
                            <span class="text-slate-500">Host:</span>
                            <span class="text-emerald-400 font-bold">${safeDomain}</span>
                        </div>
                        <div class="flex justify-between text-slate-300">
                            <span class="text-slate-500">Puertos:</span>
                            <span>WS: ${Number(s.ports?.proxy) || 80} | SSH: ${Number(s.ports?.ssh) || 22} | UDP: ${Number(s.ports?.udpgw) || 7300}</span>
                        </div>
                    </div>

                    <div class="mb-4">
                        <div class="flex justify-between text-[11px] text-slate-400 mb-1">
                            <span>Cupos de hoy:</span>
                            <span class="${isFull ? 'text-rose-400 font-bold' : 'text-slate-300'}">${Number(s.accounts_today) || 0}/${Number(s.daily_limit) || 0} (${Number(s.slots_remaining) || 0} disp.)</span>
                        </div>
                        <div class="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                            <div class="h-full bg-gradient-to-r from-emerald-500 to-teal-400 rounded-full" style="width: ${percent}%"></div>
                        </div>
                    </div>
                </div>

                <button type="button" data-public-action="open-create" data-server-id="${safeId}" ${isFull ? 'disabled' : ''} class="w-full py-2.5 px-4 rounded-xl font-bold text-xs ${isFull ? 'bg-slate-800 text-slate-500 cursor-not-allowed' : 'bg-emerald-500 hover:bg-emerald-600 text-white shadow-lg shadow-emerald-500/20 transition flex items-center justify-center gap-2'}">
                    <i class="fa-solid fa-user-plus"></i>
                    <span>${isFull ? 'Cupos Agotados por Hoy' : 'Crear Cuenta (2 Días)'}</span>
                </button>
            </div>
        `;
    }).join('');
}

function filterServers() {
    const query = document.getElementById('searchInput').value.toLowerCase();
    const filtered = allServers.filter(s => 
        s.name.toLowerCase().includes(query) || 
        s.country_name.toLowerCase().includes(query) ||
        s.domain.toLowerCase().includes(query)
    );
    renderServers(filtered);
}

// --------------------------------------------------------
// 2. CREACIÓN DE CUENTA PÚBLICA
// --------------------------------------------------------
function openCreateModal(serverId) {
    const server = allServers.find(s => s.id === serverId);
    if (!server) return;

    document.getElementById('selectedServerId').value = server.id;
    document.getElementById('modalServerFlag').innerText = server.flag || '🌐';
    document.getElementById('modalServerName').innerText = server.name;
    document.getElementById('modalServerDomain').innerText = server.domain;
    generateRandomUser();
    generateRandomPass();

    if (document.getElementById('formTelegramCode')) {
        document.getElementById('formTelegramCode').value = '';
    }
    if (document.getElementById('formCaptchaAnswer')) {
        document.getElementById('formCaptchaAnswer').value = '';
    }
    document.getElementById('createErrorMsg').classList.add('hidden');

    if (portalPublicConfig.telegram_verification_enabled) {
        document.getElementById('telegramVerificationSection').classList.remove('hidden');
        document.getElementById('mathCaptchaSection').classList.add('hidden');
        document.getElementById('formTelegramCode').required = true;
        document.getElementById('formCaptchaAnswer').required = false;

        const botUser = portalPublicConfig.telegram_bot_username || 'Bot';
        const rawGroupLink = String(portalPublicConfig.telegram_group_link || '').trim();
        const safeGroupLink = /^https:\/\/[^\s]+$/i.test(rawGroupLink) ? rawGroupLink : '#';
        const botUrl = portalPublicConfig.telegram_bot_username
            ? `https://t.me/${encodeURIComponent(portalPublicConfig.telegram_bot_username)}?start=vpn`
            : safeGroupLink;
        const botBtn = document.getElementById('telegramBotBtn');
        const botNameSpan = document.getElementById('telegramBotNameSpan');
        if (botBtn) botBtn.href = botUrl;
        if (botNameSpan) {
            botNameSpan.href = botUrl;
            botNameSpan.innerText = `@${botUser}`;
        }
    } else {
        document.getElementById('telegramVerificationSection').classList.add('hidden');
        document.getElementById('mathCaptchaSection').classList.remove('hidden');
        document.getElementById('formTelegramCode').required = false;
        document.getElementById('formCaptchaAnswer').required = true;
        loadCaptcha();
    }

    document.getElementById('createModal').classList.remove('hidden');
}

function closeCreateModal() { document.getElementById('createModal').classList.add('hidden'); }
function openTutorialModal() { document.getElementById('tutorialModal').classList.remove('hidden'); }
function closeTutorialModal() { document.getElementById('tutorialModal').classList.add('hidden'); }

function generateRandomUser() {
    const num = Math.floor(1000 + Math.random() * 9000);
    document.getElementById('formUsername').value = 'user' + num;
}

function generateRandomPass() {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    let pass = '';
    for (let i = 0; i < 7; i++) pass += chars.charAt(Math.floor(Math.random() * chars.length));
    document.getElementById('formPassword').value = pass;
}

let currentCaptcha = { challengeId: '', expiresAt: 0, signature: '', token: '' };

async function loadCaptcha() {
    const qBox = document.getElementById('captchaQuestion');
    qBox.innerText = '...';
    try {
        const res = await fetch('/api/public/captcha');
        const data = await res.json();
        qBox.innerText = data.question;
        currentCaptcha = {
            challengeId: data.challengeId || '',
            expiresAt: data.expiresAt || 0,
            signature: data.signature || data.token || '',
            token: data.token || data.signature || ''
        };
        document.getElementById('formCaptchaToken').value = currentCaptcha.token;
    } catch {
        qBox.innerText = '¿Cuánto es 3 + 2?';
    }
}

async function submitCreateAccount(e) {
    e.preventDefault();
    const errorDiv = document.getElementById('createErrorMsg');
    const submitBtn = document.getElementById('submitBtn');
    const submitText = document.getElementById('submitBtnText');
    const spinner = document.getElementById('submitSpinner');

    errorDiv.classList.add('hidden');
    submitBtn.disabled = true;
    submitText.innerText = 'Conectando con el Servidor...';
    spinner.classList.remove('hidden');

    const payload = {
        serverId: document.getElementById('selectedServerId').value,
        username: document.getElementById('formUsername').value.trim(),
        password: document.getElementById('formPassword').value.trim()
    };

    if (portalPublicConfig.telegram_verification_enabled) {
        payload.telegramCode = document.getElementById('formTelegramCode').value.trim();
    } else {
        payload.captchaAnswer = document.getElementById('formCaptchaAnswer').value.trim();
        payload.challengeId = currentCaptcha.challengeId;
        payload.expiresAt = currentCaptcha.expiresAt;
        payload.signature = currentCaptcha.signature;
        payload.captchaToken = currentCaptcha.token;
    }

    try {
        const res = await fetch('/api/public/create-account', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();

        if (!res.ok) throw new Error(data.error || 'Ocurrió un error creando la cuenta.');

        closeCreateModal();
        showTicket(data);
        loadServers();
    } catch (err) {
        errorDiv.innerText = err.message;
        errorDiv.classList.remove('hidden');
        if (!portalPublicConfig.telegram_verification_enabled) {
            loadCaptcha();
        }
    } finally {
        submitBtn.disabled = false;
        submitText.innerText = 'Crear Cuenta Ahora';
        spinner.classList.add('hidden');
    }
}

function showTicket(data) {
    const expiry = new Date(data.account.expires_at).toLocaleString();
    document.getElementById('ticketExpiryText').innerText = `Válida por ${data.account.duration_days} Días (Vence: ${expiry})`;
    document.getElementById('ticketHost').innerText = data.server.domain;
    document.getElementById('ticketUser').innerText = data.account.username;
    document.getElementById('ticketPass').innerText = data.account.password;
    document.getElementById('ticketModal').classList.remove('hidden');
}

function closeTicketModal() { document.getElementById('ticketModal').classList.add('hidden'); }

function copyText(elemId) {
    const text = document.getElementById(elemId).innerText;
    navigator.clipboard.writeText(text);
    alert('¡Copiado al portapapeles!');
}

function copyAllDetails() {
    const host = document.getElementById('ticketHost').innerText;
    const user = document.getElementById('ticketUser').innerText;
    const pass = document.getElementById('ticketPass').innerText;
    const all = `[ JOIF CLOUD - CUENTA SSH (2 DÍAS) ]\nHost / Servidor: ${host}\nPuerto SSH: 22\nPuerto WebSocket: 80\nPuerto UDPGW: 7300\nUsuario: ${user}\nContraseña: ${pass}\nDuración: 2 Días`;
    navigator.clipboard.writeText(all);
    alert('¡Credenciales copiadas al portapapeles!');
}

// --------------------------------------------------------
// 3. VISTAS DEL PANEL DE ADMINISTRACIÓN
// --------------------------------------------------------
async function handleAdminButtonClick() {
    if (adminSessionActive || (await checkAdminSession())) {
        showAdminView();
    } else {
        openAdminLoginModal();
    }
}

function openAdminLoginModal() {
    const userEl = document.getElementById('authUsernameInput');
    if (userEl) userEl.value = '';
    document.getElementById('adminPasswordInput').value = '';
    document.getElementById('adminLoginError').classList.add('hidden');
    document.getElementById('adminLoginModal').classList.remove('hidden');
}

function closeAdminLoginModal() {
    if (isAdminDomainMode() && !adminSessionActive) return;
    document.getElementById('adminLoginModal').classList.add('hidden');
}

async function handleAdminLogin(e) {
    e.preventDefault();
    const username = (document.getElementById('authUsernameInput')?.value || '').trim();
    const pass = document.getElementById('adminPasswordInput').value;
    const errDiv = document.getElementById('adminLoginError');

    try {
        const res = await adminFetch('/api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...(username ? { username } : {}), password: pass })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error de autenticación');

        adminSessionActive = true;
        window.currentAuthSession = {
            authenticated: true,
            role: data.role || 'admin',
            username: data.username || username || 'admin',
            display_name: data.display_name || data.username || 'Admin',
            reseller_id: data.reseller_id || null,
            auspex_reseller_id: data.auspex_reseller_id || null,
            parent_reseller_id: data.parent_reseller_id || null
        };
        if (data.csrf_token) adminCsrfToken = data.csrf_token;
        closeAdminLoginModal();
        showAdminView();
    } catch (err) {
        errDiv.innerText = err.message;
        errDiv.classList.remove('hidden');
    }
}

window.isAdminSessionActive = function isAdminSessionActive() {
    return adminSessionActive;
};

function applyRoleNavigation() {
    const role = window.currentAuthSession?.role || 'admin';
    const isAdminRole = role === 'admin';
    document.getElementById('adminNavSections')?.classList.toggle('hidden', !isAdminRole);
    document.getElementById('resellerNavSection')?.classList.toggle('hidden', isAdminRole);
    document.querySelectorAll('[data-admin-only="true"]').forEach((el) => {
        el.classList.toggle('hidden', !isAdminRole);
    });
    const badge = document.getElementById('resellerRoleBadge');
    if (badge && !isAdminRole) {
        badge.textContent = role === 'master'
            ? `PORTAL MASTER · ${window.currentAuthSession?.username || ''}`
            : `PORTAL REVENDEDOR · ${window.currentAuthSession?.username || ''}`;
    }
    return isAdminRole;
}

function showAdminView() {
    document.getElementById('publicApp').classList.add('hidden');
    document.getElementById('adminApp').classList.remove('hidden');
    window.location.hash = 'admin';
    const webhookEl = document.getElementById('chytapayWebhookUrlCode');
    if (webhookEl) {
        webhookEl.textContent = `POST ${window.location.origin}/api/webhooks/chytapay`;
    }
    const isAdminRole = applyRoleNavigation();
    if (isAdminRole) {
        switchAdminTab('auspexOverview');
        loadAdminData();
        window.JoifV3UI?.refreshAll?.();
    } else {
        switchAdminTab('resellerPortal');
    }
}

async function showPublicView() {
    if (isAdminDomainMode()) {
        if (adminSessionActive || (await checkAdminSession())) {
            showAdminView();
        } else {
            document.getElementById('adminApp').classList.add('hidden');
            openAdminLoginModal();
        }
        return;
    }
    document.getElementById('adminApp').classList.add('hidden');
    document.getElementById('publicApp').classList.remove('hidden');
    window.location.hash = '';
    loadServers();
}

async function adminLogout() {
    const hadSession = adminSessionActive;
    adminSessionActive = false;
    window.currentAuthSession = null;
    if (hadSession) {
        try {
            await adminFetch('/api/auth/logout', { method: 'POST' });
        } catch {}
    }
    adminCsrfToken = '';
    if (isAdminDomainMode()) {
        document.getElementById('adminApp').classList.add('hidden');
        openAdminLoginModal();
        return;
    }
    showPublicView();
}

function switchAdminTab(tab) {
    if (tab === 'auspexSettings') tab = 'catalogSettings';
    const role = window.currentAuthSession?.role || 'admin';
    if (role !== 'admin' && !['resellerPortal', 'settings'].includes(tab)) {
        tab = 'resellerPortal';
    }
    const tabs = [
        'auspexOverview',
        'auspexFleet',
        'auspexUsers',
        'catalogNodes',
        'catalogMethods',
        'catalogDns',
        'catalogOta',
        'catalogSettings',
        'catalogAudit',
        'resellerAdmin',
        'resellerPortal',
        'resellerPlans',
        'api',
        'settings'
    ];
    tabs.forEach(t => {
        const suffix = t.charAt(0).toUpperCase() + t.slice(1);
        const navBtn = document.getElementById('navTab' + suffix);
        const panel = document.getElementById('tabPanel' + suffix);
        if (panel) panel.classList.toggle('hidden', t !== tab);
        if (navBtn) {
            navBtn.className = t === tab
                ? "w-full flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold text-white bg-slate-800/80 border border-slate-700/60 transition"
                : "w-full flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold text-slate-400 hover:text-white hover:bg-slate-900 transition";
        }
    });
    const resSettingsBtn = document.getElementById('navTabResellerSettings');
    if (resSettingsBtn) {
        resSettingsBtn.className = tab === 'settings'
            ? "w-full flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold text-white bg-slate-800/80 border border-slate-700/60 transition"
            : "w-full flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold text-slate-400 hover:text-white hover:bg-slate-900 transition";
    }

    const headerTitles = {
        auspexOverview: { title: "Dashboard Global & Semáforo Comercial", sub: "Capacidad VIP segura, telemetría en vivo, estado del Catálogo Edge y backups cifrados." },
        auspexFleet: { title: "Flota VPS (Auspex Sync)", sub: "Alta en 1 clic con .env, draining suave, enlace directo al catálogo y estado de nodos." },
        auspexUsers: { title: "Usuarios VIP & Multi-HWID", sub: "Búsqueda instantánea, altas USERPASS / Multi-HWID, renovaciones y baneo <15s." },
        catalogNodes: { title: "Nodos & Regiones (Catálogo Edge)", sub: "Edición de nodos VIP y FREE, puertos, banner HTML aislado y vinculación con Auspex." },
        catalogMethods: { title: "Operadoras / Payloads (Catálogo Edge)", sub: "Taxonomía País → Operadora → Tipo de Ruteo, plantillas rápidas y validador de payloads." },
        catalogDns: { title: "Servidores DNS (Catálogo Edge)", sub: "Gestión completa de presets DNS, visibilidad de IP y servidor por defecto en la App." },
        catalogOta: { title: "Actualizaciones OTA (.APK en R2)", sub: "Subida streaming a Cloudflare R2, verificación SHA-256 y protección de despliegue prod." },
        catalogSettings: { title: "Ajustes Globales Unificados", sub: "Reglas Free & AdMob en caliente (Auspex), parámetros de App, huellas de claves y JSON." },
        catalogAudit: { title: "Auditoría & Historial (Rollback R2)", sub: "Restauración en 1 clic de las últimas 10 versiones y Audit Log forense de 100 eventos." },
        resellerAdmin: { title: "Revendedores, Saldo JCr & Recargas", sub: "Alta de Masters/Revendedores, aprobación de recargas manuales (> $100 con doble confirmación) y saldos." },
        resellerPortal: { title: "Mi Portal de Revendedor (JCr)", sub: "Saldo JCr, cupos activos, creación VIP_SEAT/USERPASS, reembolsos <24h y recargas." },
        resellerPlans: { title: "Planes para Resellers & ChytaPay", sub: "Gestión comercial de paquetes ARS/USD e integración de webhook verificado." },
        api: { title: "</> API JOIF Reseller v2 & Legacy", sub: "API Keys v2 con hash SHA-256 y control de deprecación para /api/v1/reseller/ssh/*." },
        settings: { title: "Ajustes de Seguridad", sub: "Rotación de contraseña con invalidación inmediata de sesiones previas." }
    };

    const meta = headerTitles[tab] || headerTitles.auspexOverview;
    document.getElementById('adminHeaderTitle').innerText = meta.title;
    document.getElementById('adminHeaderSubtitle').innerText = meta.sub;

    if (tab === 'auspexOverview' || tab === 'auspexFleet' || tab === 'catalogSettings' || tab === 'catalogNodes') loadAuspexOverview();
    if (tab === 'auspexUsers') loadAuspexUsers();
    if (tab === 'resellerPlans') loadResellerPlans();
    if (tab === 'api') loadApiKeysAndSettings();
    if (window.CatalogUI && typeof window.CatalogUI.onTabActivated === 'function') {
        window.CatalogUI.onTabActivated(tab);
    }
    if (window.ResellerUI && typeof window.ResellerUI.onTabActivated === 'function') {
        window.ResellerUI.onTabActivated(tab);
    }
    window.JoifV3UI?.onTabActivated?.(tab);
}

// --------------------------------------------------------
// 4. DATOS Y ENDPOINTS DE ADMIN
// --------------------------------------------------------
async function loadAdminData() {
    try {
        const res = await adminFetch('/api/admin/settings');
        if (res.status === 401 || res.status === 403) {
            adminLogout();
            return;
        }
        const data = await res.json();
        if (data.success) {
            currentSettings = data.configs;
            const setText = (id, val) => { const el = document.getElementById(id); if (el) el.innerText = val; };
            setText('kpiServers', data.stats.total_servers);
            setText('kpiToday', data.stats.today_accounts);
            setText('kpiTotal', data.stats.total_accounts);
            setText('kpiKeys', data.stats.active_api_keys);

            const apiEl = document.getElementById('toggleApiReseller');
            if (apiEl) apiEl.checked = currentSettings.reseller_api_enabled !== 'false';
            const gbEl = document.getElementById('toggleLimitGb');
            if (gbEl) gbEl.checked = currentSettings.reseller_limit_gb !== 'false';
            const legacyEl = document.getElementById('toggleLegacyApiV1');
            if (legacyEl) legacyEl.checked = currentSettings.legacy_reseller_v1_enabled !== 'false';
            const durEl = document.getElementById('settingDurationDays');
            if (durEl) durEl.value = currentSettings.default_account_duration_days || 2;
            const titleEl = document.getElementById('settingSiteTitle');
            if (titleEl) titleEl.value = currentSettings.site_title || 'JOIF Cloud';

            if (document.getElementById('settingTelegramEnabled')) {
                document.getElementById('settingTelegramEnabled').checked = currentSettings.telegram_verification_enabled === 'true';
                document.getElementById('settingTelegramToken').value = currentSettings.telegram_bot_token || '';
                document.getElementById('settingTelegramGroup').value = currentSettings.telegram_group_id || '';
                document.getElementById('settingTelegramLink').value = currentSettings.telegram_group_link || '';
                document.getElementById('settingTelegramBotUser').value = currentSettings.telegram_bot_username || '';
            }
        }
    } catch (err) {
        console.warn('Error cargando settings admin:', err);
    }
    loadAdminServers();
}

async function loadAdminServers() {
    const list = document.getElementById('adminServersList');
    const vpsBox = document.getElementById('vpsIdListContainer');
    if (!list && !vpsBox) return;
    try {
        const res = await adminFetch('/api/admin/servers');
        const data = await res.json();
        if (!data.success) throw new Error(data.error);

        if (list) {
            list.innerHTML = data.servers.map(s => `
                <div class="p-4 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:border-slate-700 transition">
                    <div>
                        <div class="flex items-center gap-2">
                            <span class="text-xl">${escapeHtml(s.flag || '🌐')}</span>
                            <span class="font-bold text-white text-sm">${escapeHtml(s.name)}</span>
                            <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-300">ID: ${escapeHtml(s.id)}</span>
                        </div>
                        <span class="text-slate-400 block text-xs mt-1 font-mono">${escapeHtml(s.domain)} (${escapeHtml(s.ip)}) — API: <code class="text-emerald-400">${escapeHtml(s.api_url)}</code></span>
                        <span class="text-slate-500 block text-[11px] mt-1 font-mono">SSH: ${Number(s.ssh_port) || 22} | WS: ${Number(s.proxy_port) || 80} | UDP: ${Number(s.udpgw_port) || 7300} | Cupos: ${Number(s.today_accounts) || 0} / ${Number(s.daily_limit) || 0}</span>
                    </div>
                    <div class="flex items-center gap-2">
                        <button type="button" data-legacy-server-action="ping" data-server-id="${escapeHtml(s.id)}" class="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-xs flex items-center gap-1.5 transition">
                            <i class="fa-solid fa-wifi text-[10px]"></i> Ping
                        </button>
                        <button type="button" data-legacy-server-action="delete" data-server-id="${escapeHtml(s.id)}" data-server-name="${escapeHtml(s.name)}" class="px-3 py-1.5 rounded-xl bg-rose-500/10 hover:bg-rose-500 text-rose-400 hover:text-white font-bold text-xs transition">
                            <i class="fa-solid fa-trash"></i>
                        </button>
                    </div>
                </div>
            `).join('');
        }

        // Render VPS IDs for the API tab
        if (vpsBox) {
            const countEl = document.getElementById('vpsIdCount');
            if (data.servers.length > 0) {
                if (countEl) countEl.innerText = `${data.servers.length} Disponibles`;
                vpsBox.innerHTML = data.servers.map(s => `
                    <span class="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-200 flex items-center gap-2">
                        <span>${escapeHtml(s.flag || '🌐')}</span>
                        <b class="text-orange-400">${escapeHtml(s.id)}</b>
                        <span class="text-slate-500 text-[11px]">(${escapeHtml(s.domain)})</span>
                    </span>
                `).join('');
            } else {
                if (countEl) countEl.innerText = '0 Disponibles';
                vpsBox.innerHTML = '<span class="text-xs text-slate-500">No tienes servidores VPS activos.</span>';
            }
        }

    } catch (err) {
        if (list) list.innerText = 'Error cargando servidores admin: ' + err.message;
    }
}

async function loadAdminAccounts() {
    const tbody = document.getElementById('adminAccountsTbody');
    try {
        const res = await adminFetch('/api/admin/accounts');
        const data = await res.json();
        if (!data.success) throw new Error(data.error);

        allAccounts = data.accounts;
        renderAccountsTable(allAccounts);
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6" class="p-4 text-center text-rose-400">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
}

function renderAccountsTable(accounts) {
    const tbody = document.getElementById('adminAccountsTbody');
    if (accounts.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="p-6 text-center text-slate-500">No hay cuentas creadas en el registro.</td></tr>`;
        return;
    }

    tbody.innerHTML = accounts.map(a => {
        const isExpired = new Date(a.expires_at) < new Date();
        return `
            <tr class="hover:bg-slate-900/40 transition">
                <td class="p-3.5 font-bold text-emerald-400">${escapeHtml(a.username)}</td>
                <td class="p-3.5 text-slate-300">${escapeHtml(a.flag || '🌐')} ${escapeHtml(a.server_name || a.server_id)}</td>
                <td class="p-3.5 text-slate-400 text-[11px]">${escapeHtml(a.created_by_ip || 'Web')}</td>
                <td class="p-3.5 text-slate-400 text-[11px]">${escapeHtml(new Date(a.created_at).toLocaleDateString())}</td>
                <td class="p-3.5">
                    <span class="px-2 py-0.5 rounded text-[10px] font-bold ${isExpired ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20' : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'}">
                        ${escapeHtml(new Date(a.expires_at).toLocaleString())}
                    </span>
                </td>
                <td class="p-3.5 text-right">
                    <button type="button" data-legacy-account-action="delete" data-account-id="${escapeHtml(a.id)}" data-account-user="${escapeHtml(a.username)}" class="px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500 text-rose-400 hover:text-white transition">
                        <i class="fa-solid fa-trash text-[11px]"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

function filterAccountsTable() {
    const q = document.getElementById('accountSearchInput').value.toLowerCase();
    const filtered = allAccounts.filter(a => a.username.toLowerCase().includes(q) || (a.server_name && a.server_name.toLowerCase().includes(q)));
    renderAccountsTable(filtered);
}

async function deleteAccount(id, user) {
    if (!confirm(`¿Eliminar la cuenta "${user}" del servidor y clúster?`)) return;
    try {
        const res = await adminFetch(`/api/admin/accounts/${id}`, {
            method: 'DELETE',
            headers: { ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {}) }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        loadAdminAccounts();
        alert('Cuenta eliminada.');
    } catch (e) {
        alert('Error al eliminar cuenta: ' + e.message);
    }
}

// --------------------------------------------------------
// 5. API JOIF RESELLER & GENERACIÓN DE TOKEN (joif_live_...)
// --------------------------------------------------------
async function loadApiKeysAndSettings() {
    try {
        const res = await adminFetch('/api/admin/api-keys');
        const data = await res.json();
        if (data.success && data.keys.length > 0) {
            currentApiKeys = data.keys;
            const primaryKey = data.keys[0].key_token;
            document.getElementById('primaryApiKeyInput').value = primaryKey;
            updateDocumentationSnippets(primaryKey);
        }
    } catch (err) {
        console.warn('Error cargando API Keys:', err);
    }
}

function updateDocumentationSnippets(token) {
    const origin = window.location.origin;
    document.getElementById('snippetCreate').innerText = `curl -X POST ${origin}/api/v1/reseller/ssh/create \\\n  -H "Authorization: Bearer ${token}" \\\n  -H "Content-Type: application/json" \\\n  -d '{\n    "username": "usuario_api",\n    "password": "mi_password_segura",\n    "connection_limit": 2,\n    "gb_limity": 1,\n    "expiration_days": 30,\n    "vps_id": "usa-01"\n  }'`;

    document.getElementById('snippetInfo').innerText = `curl -X GET ${origin}/api/v1/reseller/ssh/info/usuario_api \\\n  -H "Authorization: Bearer ${token}"`;

    document.getElementById('snippetList').innerText = `curl -X GET ${origin}/api/v1/reseller/ssh/list \\\n  -H "Authorization: Bearer ${token}"`;

    document.getElementById('snippetDelete').innerText = `curl -X DELETE ${origin}/api/v1/reseller/ssh/delete/usuario_api \\\n  -H "Authorization: Bearer ${token}"`;
}

async function requestNewApiKey() {
    if (!confirm('¿Deseas generar una nueva API Key Reseller (joif_live_...)?')) return;
    try {
        const res = await adminFetch('/api/admin/api-keys', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify({ name: 'Token JOIF ' + new Date().toLocaleTimeString(), daily_limit: 1000 })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);

        document.getElementById('primaryApiKeyInput').value = data.key.key_token;
        updateDocumentationSnippets(data.key.key_token);
        alert('¡Nueva API Key generada con éxito!\n\n' + data.key.key_token);
        loadAdminData();
    } catch (e) {
        alert('Error generando key: ' + e.message);
    }
}

function copyPrimaryApiKey() {
    const token = document.getElementById('primaryApiKeyInput').value;
    navigator.clipboard.writeText(token);
    alert('¡Token de Acceso copiado al portapapeles!');
}

function copySnippet(elemId) {
    const code = document.getElementById(elemId).innerText;
    navigator.clipboard.writeText(code);
    alert('¡Comando curl copiado al portapapeles!');
}

async function updateApiToggle(key, value) {
    try {
        await adminFetch('/api/admin/settings', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify({ settings: { [key]: value ? 'true' : 'false' } })
        });
    } catch (err) {
        alert('Error al guardar ajuste: ' + err.message);
    }
}

async function submitChangePassword(e) {
    e.preventDefault();
    const currentPassEl = document.getElementById('currentAdminPassInput');
    const newPassEl = document.getElementById('newAdminPassInput');
    const currentPass = currentPassEl ? currentPassEl.value : '';
    const newPass = newPassEl ? newPassEl.value : '';
    const msgDiv = document.getElementById('changePassMsg');
    msgDiv.classList.add('hidden');

    try {
        const res = await adminFetch('/api/auth/change-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ current_password: currentPass, new_password: newPass })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'No se pudo cambiar la contraseña.');

        msgDiv.innerText = '¡Contraseña actualizada! Inicia sesión nuevamente con tu nueva clave.';
        msgDiv.className = 'text-xs text-emerald-400 bg-emerald-500/10 p-2.5 rounded-lg border border-emerald-500/20';
        msgDiv.classList.remove('hidden');
        if (currentPassEl) currentPassEl.value = '';
        if (newPassEl) newPassEl.value = '';
        setTimeout(() => { adminLogout(); }, 1200);
    } catch (err) {
        msgDiv.innerText = err.message;
        msgDiv.className = 'text-xs text-rose-400 bg-rose-500/10 p-2.5 rounded-lg border border-rose-500/20';
        msgDiv.classList.remove('hidden');
    }
}

async function submitGlobalSettings(e) {
    e.preventDefault();
    const duration = document.getElementById('settingDurationDays').value;
    const title = document.getElementById('settingSiteTitle').value;

    try {
        const res = await adminFetch('/api/admin/settings', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify({
                settings: {
                    default_account_duration_days: duration,
                    site_title: title
                }
            })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        alert('¡Parámetros guardados con éxito!');
    } catch (e) {
        alert('Error al guardar: ' + e.message);
    }
}

async function submitTelegramSettings(e) {
    e.preventDefault();
    const isEnabled = document.getElementById('settingTelegramEnabled').checked ? 'true' : 'false';
    const token = document.getElementById('settingTelegramToken').value.trim();
    const group = document.getElementById('settingTelegramGroup').value.trim();
    const link = document.getElementById('settingTelegramLink').value.trim();

    const btn = document.getElementById('btnSaveTelegram');
    btn.disabled = true;

    try {
        const res = await adminFetch('/api/admin/settings', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify({
                settings: {
                    telegram_verification_enabled: isEnabled,
                    telegram_bot_token: token,
                    telegram_group_id: group,
                    telegram_group_link: link
                }
            })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error al guardar');
        alert('¡Configuración de Telegram guardada y servicio actualizado exitosamente!');
        loadPublicConfig();
    } catch (err) {
        alert('Error guardando configuración: ' + err.message);
    } finally {
        btn.disabled = false;
    }
}

async function testTelegramBotConnection() {
    const token = document.getElementById('settingTelegramToken').value.trim();
    const group = document.getElementById('settingTelegramGroup').value.trim();
    const resultDiv = document.getElementById('telegramTestResult');
    const btn = document.getElementById('btnTestTelegram');

    if (!token) {
        alert('Por favor ingresa primero el Token del Bot.');
        return;
    }

    resultDiv.classList.remove('hidden');
    resultDiv.className = 'text-xs p-3 rounded-xl border bg-slate-900 border-slate-700 text-slate-300';
    resultDiv.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-2"></i> Probando conexión con Telegram API...';
    btn.disabled = true;

    try {
        const res = await adminFetch('/api/admin/telegram/test', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify({ botToken: token, groupId: group })
        });
        const data = await res.json();

        if (res.ok && data.success) {
            resultDiv.className = 'text-xs p-3 rounded-xl border bg-emerald-500/10 border-emerald-500/30 text-emerald-300 space-y-1';
            let html = `<div><i class="fa-solid fa-circle-check mr-1 text-emerald-400"></i> <b>¡Bot Conectado con Éxito!</b> Nombre: <b>${escapeHtml(data.bot?.first_name)}</b> (@${escapeHtml(data.bot?.username)})</div>`;
            if (data.bot?.username) {
                document.getElementById('settingTelegramBotUser').value = data.bot.username;
            }
            if (data.group) {
                html += `<div><i class="fa-solid fa-users mr-1 text-sky-400"></i> Grupo detectado: <b>${escapeHtml(data.group.title)}</b> (${escapeHtml(data.group.type)}) - Permisos del bot: <b>${escapeHtml(data.group.bot_status)}</b></div>`;
            } else if (group) {
                html += `<div class="text-amber-400"><i class="fa-solid fa-triangle-exclamation mr-1"></i> No se pudo verificar el grupo. Asegúrate de que el bot sea Administrador en el grupo.</div>`;
            }
            resultDiv.innerHTML = html;
        } else {
            resultDiv.className = 'text-xs p-3 rounded-xl border bg-rose-500/10 border-rose-500/30 text-rose-300';
            resultDiv.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1 text-rose-400"></i> <b>Error:</b> ${escapeHtml(data.error || 'No se pudo conectar con el bot.')}`;
        }
    } catch (err) {
        resultDiv.className = 'text-xs p-3 rounded-xl border bg-rose-500/10 border-rose-500/30 text-rose-300';
        resultDiv.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1 text-rose-400"></i> Error de red: ${escapeHtml(err.message)}`;
    } finally {
        btn.disabled = false;
    }
}

// --------------------------------------------------------
// 6. GESTIÓN DE SERVIDORES VPS
// --------------------------------------------------------
function openAddServerModal() {
    document.getElementById('addServerForm').reset();
    document.getElementById('srvPortSsh').value = 22;
    document.getElementById('srvPortProxy').value = 80;
    document.getElementById('srvPortUdpgw').value = 7300;
    document.getElementById('srvApiSecret').value = '';
    document.getElementById('srvLimit').value = 50;
    document.getElementById('addServerError').classList.add('hidden');
    document.getElementById('addServerModal').classList.remove('hidden');
}

function closeAddServerModal() {
    document.getElementById('addServerModal').classList.add('hidden');
}

async function submitAddServer(e) {
    e.preventDefault();
    const errDiv = document.getElementById('addServerError');
    const btn = document.getElementById('saveServerBtn');
    errDiv.classList.add('hidden');
    btn.disabled = true;
    btn.innerText = 'Guardando...';

    const payload = {
        id: document.getElementById('srvId').value.trim(),
        name: document.getElementById('srvName').value.trim(),
        flag: document.getElementById('srvFlag').value.trim(),
        country_name: document.getElementById('srvCountry').value.trim(),
        domain: document.getElementById('srvDomain').value.trim(),
        ip: document.getElementById('srvIp').value.trim(),
        ssh_port: Number(document.getElementById('srvPortSsh').value) || 22,
        proxy_port: Number(document.getElementById('srvPortProxy').value) || 80,
        udpgw_port: Number(document.getElementById('srvPortUdpgw').value) || 7300,
        api_url: document.getElementById('srvApiUrl').value.trim(),
        api_secret: document.getElementById('srvApiSecret').value.trim(),
        daily_limit: Number(document.getElementById('srvLimit').value) || 50
    };

    try {
        const res = await adminFetch('/api/admin/servers', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {})
            },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error al guardar el servidor');

        closeAddServerModal();
        loadAdminServers();
        loadServers();
        alert('¡Servidor VPS agregado con éxito!');
    } catch (err) {
        errDiv.innerText = err.message;
        errDiv.classList.remove('hidden');
    } finally {
        btn.disabled = false;
        btn.innerText = 'Guardar Servidor';
    }
}

async function deleteServer(id, name) {
    if (!confirm(`¿Estás seguro de eliminar el servidor "${name}"?`)) return;
    try {
        const res = await adminFetch(`/api/admin/servers/${encodeURIComponent(id)}`, {
            method: 'DELETE',
            headers: { ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {}) }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        loadAdminServers();
        loadServers();
        alert('Servidor eliminado.');
    } catch (err) {
        alert('Error al eliminar: ' + err.message);
    }
}

async function pingServer(id) {
    try {
        const res = await adminFetch(`/api/admin/servers/${id}/ping`, {
            method: 'POST',
            headers: { ...(getAdminCsrfToken() ? { 'X-CSRF-Token': getAdminCsrfToken() } : {}) }
        });
        const data = await res.json();
        alert(`Estado: ${data.online ? '🟢 ONLINE' : '🔴 OFFLINE'} (Latencia: ${data.latency_ms}ms)`);
    } catch (e) {
        alert('Error al hacer ping: ' + e.message);
    }
}

// --------------------------------------------------------
// 7. AUSPEX SYNC: OVERVIEW, SEMÁFORO COMERCIAL Y BACKUP
// --------------------------------------------------------
function setAuspexUnavailableState(show, title = '', message = '') {
    const overviewAlert = document.getElementById('auspexOverviewAlert');
    const fleetAlert = document.getElementById('auspexFleetAlert');
    const settingsAlert = document.getElementById('auspexSettingsAlert');
    if (show) {
        if (overviewAlert) {
            document.getElementById('auspexOverviewAlertTitle').textContent = title || 'Auspex Sync no configurado (503)';
            document.getElementById('auspexOverviewAlertMsg').textContent = message || 'Configura AUSPEX_PRIMARY_URL y AUSPEX_ADMIN_SECRET en el backend. Las demás pestañas del portal siguen operando con normalidad.';
            overviewAlert.classList.remove('hidden');
        }
        if (fleetAlert) {
            document.getElementById('auspexFleetAlertMsg').textContent = message || 'Auspex Sync no está configurado (503).';
            fleetAlert.classList.remove('hidden');
        }
        if (settingsAlert) {
            document.getElementById('auspexSettingsAlertMsg').textContent = message || 'Auspex Sync no está configurado (503).';
            settingsAlert.classList.remove('hidden');
        }
    } else {
        if (overviewAlert) overviewAlert.classList.add('hidden');
        if (fleetAlert) fleetAlert.classList.add('hidden');
        if (settingsAlert) settingsAlert.classList.add('hidden');
    }
}

async function auspexFetch(url, options = {}) {
    const headers = {
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {})
    };
    const res = await adminFetch(url, { ...options, headers });
    let data = {};
    try {
        data = await res.json();
    } catch {
        data = {};
    }
    return { ok: res.ok, status: res.status, data };
}

async function loadAuspexOverview() {
    const syncText = document.getElementById('auspexLastSyncText');
    if (syncText) syncText.textContent = 'Consultando clúster Auspex Sync...';

    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/overview');

        if (status === 503 || data?.code === 'AUSPEX_NOT_CONFIGURED' || data?.code === 'AUSPEX_UNREACHABLE') {
            const isNotCfg = data?.code === 'AUSPEX_NOT_CONFIGURED';
            setAuspexUnavailableState(
                true,
                isNotCfg ? 'Auspex Sync no está configurado (503)' : 'Auspex Sync temporalmente inaccesible (503)',
                data?.error || 'Verifica la conexión con el clúster Auspex. Las demás secciones del portal siguen funcionando.'
            );
            const badge = document.getElementById('auspexClusterTargetBadge');
            if (badge) {
                badge.textContent = isNotCfg ? 'NO CONFIGURADO' : 'SIN CONEXIÓN';
                badge.className = 'px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30';
            }
            if (syncText) syncText.textContent = data?.error || 'Sin enlace con Auspex Sync.';
            const fleetTbody = document.getElementById('auspexFleetTbody');
            if (fleetTbody) {
                fleetTbody.innerHTML = `<tr><td colspan="7" class="p-6 text-center text-amber-300/90">${escapeHtml(data?.error || 'Auspex Sync no disponible (503).')}</td></tr>`;
            }
            return;
        }

        if (!ok) {
            throw new Error(data?.error || `Error HTTP ${status}`);
        }

        setAuspexUnavailableState(false);
        auspexOverviewCache = data;
        window.auspexOverviewCache = data;
        renderAuspexOverview(data);
        renderAuspexFleet(data.servers || data.nodes || []);
        populateAuspexSettingsForm(data.settings || data.global_settings || data.config || null);
        if (window.CatalogUI && typeof window.CatalogUI.renderNodesIfActive === 'function') {
            window.CatalogUI.renderNodesIfActive();
        }
    } catch (err) {
        setAuspexUnavailableState(true, 'Error al consultar Auspex Sync', err.message || 'No se pudo obtener el estado del clúster.');
        if (syncText) syncText.textContent = 'Error de comunicación con el backend.';
    }
}

function renderAuspexOverview(data) {
    const cap = data.commercial_capacity || {};
    const light = String(cap.traffic_light || 'RED').toUpperCase();

    const fleetCap = Number(cap.vip_fleet_capacity ?? 0);
    const safeLimit = Number(cap.vip_safe_sell_limit ?? 0);
    const vipActiveUsers = Number(cap.vip_active_users ?? 0);
    const vipSoldSlots = Number(cap.vip_sold_slots ?? cap.vip_active_slots ?? vipActiveUsers ?? 0);
    const sellableAvail = Number(
        cap.vip_sellable_slots_available ?? Math.max(0, safeLimit - vipSoldSlots)
    );
    const freeActive = Number(cap.free_active_users ?? 0);
    const vipOnline = Number(cap.vip_online_now ?? 0);
    const freeOnline = Number(cap.free_online_now ?? 0);
    const totalGlobalBytes = Number(cap.total_global_bytes ?? data.total_global_bytes ?? 0);

    // Estado Clúster (Primario / Standby + instancia + leader_epoch)
    const targetBadge = document.getElementById('auspexClusterTargetBadge');
    const isStandby = Boolean(data.auspex_failover) || String(data.auspex_target || '').toLowerCase().includes('standby') || String(data.auspex_target || '').toLowerCase().includes('stb') || String(data.cluster?.ha_role || '').toLowerCase() === 'standby';
    const instanceName = data.auspex_instance || data.cluster?.instance_id || '';
    if (targetBadge) {
        const targetDetail = instanceName || data.auspex_target || (isStandby ? 'failover' : 'primary');
        targetBadge.textContent = isStandby
            ? `STANDBY (${targetDetail})`
            : `PRIMARIO (${targetDetail})`;
        targetBadge.className = isStandby
            ? 'px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/35'
            : 'px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35';
    }

    const epochVal = data.auspex_leader_epoch ?? data.leader_epoch ?? data.cluster?.leader_epoch ?? '--';
    const epochBadge = document.getElementById('auspexLeaderEpochBadge');
    if (epochBadge) epochBadge.textContent = `Epoch: ${epochVal}`;

    const syncText = document.getElementById('auspexLastSyncText');
    if (syncText) syncText.textContent = `Última sincronización: ${new Date().toLocaleTimeString()} · ${(data.servers || data.nodes || []).length} nodos reportados`;

    // Semáforo visual
    const card = document.getElementById('trafficLightCard');
    const dotR = document.getElementById('tlDotRed');
    const dotY = document.getElementById('tlDotYellow');
    const dotG = document.getElementById('tlDotGreen');
    const badge = document.getElementById('tlStatusBadge');
    const headline = document.getElementById('tlHeadline');
    const subtext = document.getElementById('tlSubtext');
    const sellableEl = document.getElementById('metricVipSellable');
    const progressBar = document.getElementById('metricVipProgressBar');

    card.classList.remove('traffic-glow-green', 'traffic-glow-yellow', 'traffic-glow-red');
    dotR.className = 'w-4 h-4 rounded-full bg-slate-800 border border-slate-700 transition-all';
    dotY.className = 'w-4 h-4 rounded-full bg-slate-800 border border-slate-700 transition-all';
    dotG.className = 'w-4 h-4 rounded-full bg-slate-800 border border-slate-700 transition-all';

    if (light === 'GREEN') {
        card.classList.add('traffic-glow-green');
        dotG.className = 'w-4 h-4 rounded-full bg-emerald-400 shadow-lg shadow-emerald-400/70 pulse-dot';
        badge.textContent = 'VERDE · ÓPTIMO';
        badge.className = 'px-2.5 py-0.5 rounded-full text-[11px] font-extrabold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
        headline.textContent = 'Capacidad Saludable — Seguro para vender cuentas VIP';
        subtext.textContent = 'La flota VIP tiene margen suficiente bajo el límite seguro comercial.';
        sellableEl.className = 'text-4xl font-extrabold text-emerald-400 font-mono block mt-1';
        progressBar.className = 'h-full bg-gradient-to-r from-emerald-500 to-teal-400 rounded-full transition-all duration-500';
    } else if (light === 'YELLOW') {
        card.classList.add('traffic-glow-yellow');
        dotY.className = 'w-4 h-4 rounded-full bg-amber-400 shadow-lg shadow-amber-400/70 pulse-dot';
        badge.textContent = 'ÁMBAR · PRECAUCIÓN';
        badge.className = 'px-2.5 py-0.5 rounded-full text-[11px] font-extrabold bg-amber-500/20 text-amber-300 border border-amber-500/40';
        headline.textContent = 'Ocupación Elevada — Planifica sumar un nuevo VPS VIP';
        subtext.textContent = 'Superaste el 75% del límite seguro de venta. Puedes vender con cautela.';
        sellableEl.className = 'text-4xl font-extrabold text-amber-400 font-mono block mt-1';
        progressBar.className = 'h-full bg-gradient-to-r from-amber-500 to-yellow-400 rounded-full transition-all duration-500';
    } else {
        card.classList.add('traffic-glow-red');
        dotR.className = 'w-4 h-4 rounded-full bg-rose-500 shadow-lg shadow-rose-500/70 pulse-dot';
        badge.textContent = 'ROJO · CRÍTICO';
        badge.className = 'px-2.5 py-0.5 rounded-full text-[11px] font-extrabold bg-rose-500/20 text-rose-300 border border-rose-500/40';
        headline.textContent = 'Límite Alcanzado — Detén ventas VIP o agrega flota';
        subtext.textContent = 'Ocupación >= 95% del límite seguro o sin capacidad VIP activa disponible.';
        sellableEl.className = 'text-4xl font-extrabold text-rose-400 font-mono block mt-1';
        progressBar.className = 'h-full bg-gradient-to-r from-rose-600 to-rose-400 rounded-full transition-all duration-500';
    }

    const pct = safeLimit > 0 ? Math.min(100, Math.round((vipSoldSlots / safeLimit) * 100)) : 100;
    sellableEl.textContent = sellableAvail.toLocaleString();
    document.getElementById('metricVipRatioLabel').textContent = `${vipSoldSlots.toLocaleString()} vendidos / ${safeLimit.toLocaleString()} límite seguro`;
    document.getElementById('metricVipPctText').textContent = `${pct}%`;
    progressBar.style.width = `${pct}%`;

    // KPIs
    document.getElementById('metricVipFleetCap').textContent = fleetCap.toLocaleString();
    document.getElementById('metricVipSafeLimit').textContent = safeLimit.toLocaleString();
    document.getElementById('metricVipActiveSold').textContent = `${vipActiveUsers.toLocaleString()} / ${vipSoldSlots.toLocaleString()}`;
    document.getElementById('metricFreeActive').textContent = freeActive.toLocaleString();
    document.getElementById('metricOnlineNow').textContent = `${vipOnline.toLocaleString()} / ${freeOnline.toLocaleString()}`;
    document.getElementById('metricGlobalGb').textContent = formatBytesToGB(totalGlobalBytes);

    // Consulta paralela y no bloqueante de salud HA en ambos nodos OCI
    loadAuspexHaHealth();
}

let auspexHaHealthReqSeq = 0;

async function loadAuspexHaHealth() {
    const reqId = ++auspexHaHealthReqSeq;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/ha-health');
        if (reqId !== auspexHaHealthReqSeq) return;
        if (status === 404 || !ok || !data || (!data.primary && !data.standby)) {
            return;
        }
        renderAuspexHaHealth(data);
    } catch {
        // Silencioso: no bloquear ni ensuciar el dashboard si el endpoint aún no responde
    }
}

function createHaMetricCell(label, value, valueClass = 'text-slate-100') {
    const cell = document.createElement('div');
    cell.className = 'rounded-lg bg-slate-950/60 border border-slate-800/80 px-2.5 py-2 min-w-0';

    const labelEl = document.createElement('span');
    labelEl.className = 'text-[10px] font-bold uppercase tracking-wider text-slate-500 block';
    labelEl.textContent = label;

    const valueEl = document.createElement('span');
    valueEl.className = `text-xs font-mono font-bold block mt-0.5 truncate ${valueClass}`;
    valueEl.textContent = value;

    cell.append(labelEl, valueEl);
    return cell;
}

function buildAuspexHaNodeCard(node, defaults, isSplitBrain) {
    const configured = !node || node.configured !== false;
    const isOk = Boolean(configured && node && node.ok);
    const nodeData = node?.data || {};
    const instanceId = String(nodeData.instance_id || defaults.instanceId);
    const fencedEpoch = Number(nodeData.fenced_by_epoch || 0);
    const isFenced = isOk && fencedEpoch > 0;
    const isLeader = isOk && nodeData.is_leader === true;

    let roleLabel = 'SEGUIDOR';
    let badgeClass = 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-cyan-500/15 text-cyan-300 border-cyan-500/30';
    let dotClass = 'w-2 h-2 rounded-full bg-sky-400 shrink-0';
    let cardBorderClass = 'border-slate-800';

    if (!configured) {
        roleLabel = 'NO CONFIG.';
        badgeClass = 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-slate-800 text-slate-400 border-slate-700';
        dotClass = 'w-2 h-2 rounded-full bg-slate-800 border border-slate-700 shrink-0';
    } else if (!isOk) {
        roleLabel = 'CAÍDO';
        badgeClass = 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-rose-500/20 text-rose-300 border-rose-500/40';
        dotClass = 'w-2 h-2 rounded-full bg-rose-500 pulse-dot shrink-0';
        cardBorderClass = 'border-rose-500/30';
    } else if (isSplitBrain && isLeader) {
        roleLabel = 'LÍDER ACTIVO';
        badgeClass = 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-rose-500/20 text-rose-300 border-rose-500/40';
        dotClass = 'w-2 h-2 rounded-full bg-rose-500 pulse-dot shrink-0';
        cardBorderClass = 'border-rose-500/40';
    } else if (isFenced) {
        roleLabel = 'FENCED';
        badgeClass = 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-amber-500/20 text-amber-300 border-amber-500/40';
        dotClass = 'w-2 h-2 rounded-full bg-amber-400 pulse-dot shrink-0';
        cardBorderClass = 'border-amber-500/35';
    } else if (isLeader) {
        roleLabel = 'LÍDER ACTIVO';
        const isStandbyLeader = defaults.roleKey === 'standby';
        badgeClass = isStandbyLeader
            ? 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-amber-500/20 text-amber-300 border-amber-500/40'
            : 'px-2 py-0.5 rounded-full text-[10px] font-extrabold border shrink-0 bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
        dotClass = isStandbyLeader
            ? 'w-2 h-2 rounded-full bg-amber-400 pulse-dot shrink-0'
            : 'w-2 h-2 rounded-full bg-emerald-400 pulse-dot shrink-0';
        cardBorderClass = isStandbyLeader ? 'border-amber-500/35' : 'border-emerald-500/30';
    }

    const card = document.createElement('article');
    card.className = `card-glass rounded-2xl p-4 border ${cardBorderClass} space-y-3 min-w-0`;

    const header = document.createElement('div');
    header.className = 'flex items-start justify-between gap-2';

    const titleWrap = document.createElement('div');
    titleWrap.className = 'flex items-center gap-2.5 min-w-0';

    const iconBox = document.createElement('div');
    iconBox.className = 'w-8 h-8 rounded-xl bg-slate-900 border border-slate-700/80 flex items-center justify-center text-slate-300 shrink-0';
    const icon = document.createElement('i');
    icon.className = defaults.iconClass;
    iconBox.appendChild(icon);

    const textWrap = document.createElement('div');
    textWrap.className = 'min-w-0';

    const nameRow = document.createElement('div');
    nameRow.className = 'flex items-center gap-2 min-w-0';
    const dot = document.createElement('span');
    dot.className = dotClass;
    const nameEl = document.createElement('span');
    nameEl.className = 'text-xs font-extrabold font-mono text-white truncate';
    nameEl.textContent = instanceId;
    nameRow.append(dot, nameEl);

    const subEl = document.createElement('span');
    subEl.className = 'text-[11px] text-slate-400 block truncate';
    subEl.textContent = defaults.hostLabel;

    textWrap.append(nameRow, subEl);
    titleWrap.append(iconBox, textWrap);

    const roleBadge = document.createElement('span');
    roleBadge.className = badgeClass;
    roleBadge.textContent = roleLabel;

    header.append(titleWrap, roleBadge);

    const metricsGrid = document.createElement('div');
    metricsGrid.className = 'grid grid-cols-3 gap-2';

    const epochText = isOk && nodeData.leader_epoch !== undefined && nodeData.leader_epoch !== null
        ? String(nodeData.leader_epoch)
        : '--';
    const usersText = isOk && nodeData.cached_users !== undefined && nodeData.cached_users !== null
        ? String(Number(nodeData.cached_users).toLocaleString())
        : '--';
    const modeText = !isOk
        ? '--'
        : nodeData.auto_failover === true
            ? 'Auto'
            : nodeData.auto_failover === false
                ? 'Manual'
                : '--';

    metricsGrid.append(
        createHaMetricCell('Epoch', epochText, isOk ? 'text-cyan-300' : 'text-slate-500'),
        createHaMetricCell('Usuarios', usersText, isOk ? 'text-slate-100' : 'text-slate-500'),
        createHaMetricCell('Modo', modeText, modeText === 'Auto' ? 'text-emerald-300' : modeText === 'Manual' ? 'text-amber-300' : 'text-slate-500')
    );

    card.append(header, metricsGrid);

    let footerText = '';
    let footerClass = 'text-[11px] text-slate-400 pt-2 border-t border-slate-800/80 break-words';
    if (!configured) {
        footerText = 'Endpoint no configurado en este portal.';
    } else if (!isOk) {
        footerText = node?.error ? `Error: ${String(node.error)}` : 'Sin respuesta al health check.';
        footerClass = 'text-[11px] text-rose-300 pt-2 border-t border-slate-800/80 break-words';
    } else if (isFenced) {
        footerText = `Cercado por Epoch ${fencedEpoch}.`;
        footerClass = 'text-[11px] text-amber-300 pt-2 border-t border-slate-800/80 break-words';
    } else if (Number(nodeData.last_backup_at_ms || 0) > 0) {
        footerText = `Último backup: ${new Date(Number(nodeData.last_backup_at_ms)).toLocaleString()}`;
    }

    if (footerText) {
        const footer = document.createElement('p');
        footer.className = footerClass;
        footer.textContent = footerText;
        card.appendChild(footer);
    }

    return card;
}

function renderAuspexHaHealth(haHealth) {
    const banner = document.getElementById('auspexHaAlertBanner');
    const iconWrap = document.getElementById('auspexHaAlertIconWrap');
    const icon = document.getElementById('auspexHaAlertIcon');
    const titleEl = document.getElementById('auspexHaAlertTitle');
    const msgEl = document.getElementById('auspexHaAlertMsg');
    const detailsEl = document.getElementById('auspexHaAlertDetails');
    const retryBtn = document.getElementById('auspexHaAlertRetryBtn');
    const grid = document.getElementById('auspexHaNodesGrid');

    const primary = haHealth.primary || null;
    const standby = haHealth.standby || null;
    const primaryConfigured = !primary || primary.configured !== false;
    const standbyConfigured = !standby || standby.configured !== false;
    const primaryOk = Boolean(primaryConfigured && primary && primary.ok);
    const standbyOk = Boolean(standbyConfigured && standby && standby.ok);
    const primaryId = String(primary?.data?.instance_id || 'auspex-local-pri');
    const standbyId = String(standby?.data?.instance_id || 'auspex-usa-stb');
    const primaryFencedEpoch = Number(primary?.data?.fenced_by_epoch || 0);
    const standbyFencedEpoch = Number(standby?.data?.fenced_by_epoch || 0);
    const isSplitBrain = haHealth.split_brain_risk === true;
    const standbyIsLeader = standby?.data?.is_leader === true;
    const primaryNotLeader = primaryOk && primary?.data?.is_leader === false;
    const hasDegradedNode = (primaryConfigured && primary && !primary.ok) || (standbyConfigured && standby && !standby.ok);

    const alerts = [];

    if (isSplitBrain) {
        alerts.push({
            severity: 'critical',
            title: '¡ALERTA SPLIT-BRAIN!',
            message: `Ambos nodos OCI (${primaryId} y ${standbyId}) se reportan como Líder activo simultáneamente. NO realices cambios ni redeploys en Portainer y ejecuta /ha_status en el bot de Telegram de inmediato.`
        });
    }

    if (standbyIsLeader) {
        alerts.push({
            severity: 'warning',
            title: `Clúster en Standby (${standbyId})`,
            message: `Clúster en Standby (${standbyId}). NO redeployes contenedores en Portainer sin ejecutar antes /ha_status y /ha_failback en el bot de Telegram.`
        });
    }

    if (primaryFencedEpoch > 0) {
        alerts.push({
            severity: 'warning',
            title: `Nodo primario cercado (FENCED · Epoch ${primaryFencedEpoch})`,
            message: `El nodo primario (${primaryId}) está en estado FENCED por Epoch ${primaryFencedEpoch}. Verifica /ha_status en el bot de Telegram antes de operar.`
        });
    } else if (primaryNotLeader) {
        alerts.push({
            severity: 'warning',
            title: `Nodo primario sin liderazgo (${primaryId})`,
            message: `El nodo primario (${primaryId}) responde pero no es Líder activo. Revisa el estado del clúster con /ha_status en Telegram.`
        });
    }

    if (standbyFencedEpoch > 0) {
        alerts.push({
            severity: 'warning',
            title: `Nodo standby cercado (FENCED · Epoch ${standbyFencedEpoch})`,
            message: `El nodo standby (${standbyId}) está en estado FENCED por Epoch ${standbyFencedEpoch}. Verifica /ha_status en el bot de Telegram antes de operar.`
        });
    }

    if (hasDegradedNode) {
        const downNodes = [];
        if (primaryConfigured && primary && !primary.ok) {
            const errSuffix = primary.error ? ` (${String(primary.error)})` : '';
            downNodes.push(`${primaryId}${errSuffix}`);
        }
        if (standbyConfigured && standby && !standby.ok) {
            const errSuffix = standby.error ? ` (${String(standby.error)})` : '';
            downNodes.push(`${standbyId}${errSuffix}`);
        }
        alerts.push({
            severity: 'warning',
            title: downNodes.length > 1 ? 'Nodos OCI sin respuesta' : 'Un nodo OCI no responde',
            message: `No se pudo verificar el estado de: ${downNodes.join(' · ')}. Revisa conectividad y /ha_status en el bot de Telegram.`
        });
    }

    if (banner && titleEl && msgEl) {
        if (alerts.length === 0) {
            banner.classList.add('hidden');
            if (detailsEl) {
                detailsEl.replaceChildren();
                detailsEl.classList.add('hidden');
            }
        } else {
            const primaryAlert = alerts[0];
            const isCritical = primaryAlert.severity === 'critical';

            banner.className = isCritical
                ? 'rounded-2xl p-4 border border-rose-500/40 bg-rose-500/10 text-rose-200 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3'
                : 'rounded-2xl p-4 border border-amber-500/40 bg-amber-500/10 text-amber-200 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3';

            if (iconWrap) {
                iconWrap.className = isCritical
                    ? 'w-9 h-9 rounded-xl bg-rose-500/20 border border-rose-500/40 flex items-center justify-center text-rose-300 shrink-0'
                    : 'w-9 h-9 rounded-xl bg-amber-500/20 border border-amber-500/35 flex items-center justify-center text-amber-300 shrink-0';
            }
            if (icon) {
                icon.className = isCritical
                    ? 'fa-solid fa-radiation text-sm'
                    : 'fa-solid fa-triangle-exclamation text-sm';
            }
            titleEl.className = isCritical
                ? 'text-sm font-extrabold text-rose-300'
                : 'text-sm font-extrabold text-amber-300';
            titleEl.textContent = primaryAlert.title;

            msgEl.className = isCritical
                ? 'text-rose-200/90 leading-relaxed break-words'
                : 'text-amber-200/80 leading-relaxed break-words';
            msgEl.textContent = primaryAlert.message;

            if (retryBtn) {
                retryBtn.className = isCritical
                    ? 'px-3.5 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 font-bold text-xs transition shrink-0 flex items-center justify-center gap-1.5'
                    : 'px-3.5 py-2 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 font-bold text-xs transition shrink-0 flex items-center justify-center gap-1.5';
            }

            if (detailsEl) {
                detailsEl.replaceChildren();
                if (alerts.length > 1) {
                    detailsEl.className = isCritical
                        ? 'space-y-1 pt-1 text-[11px] text-rose-200/90'
                        : 'space-y-1 pt-1 text-[11px] text-amber-200/80';
                    alerts.slice(1).forEach((extra) => {
                        const li = document.createElement('li');
                        li.className = 'break-words';
                        li.textContent = `• ${extra.title}: ${extra.message}`;
                        detailsEl.appendChild(li);
                    });
                } else {
                    detailsEl.classList.add('hidden');
                }
            }
        }
    }

    if (grid) {
        const primaryCard = buildAuspexHaNodeCard(
            primary,
            {
                roleKey: 'primary',
                instanceId: 'auspex-local-pri',
                hostLabel: 'OCI Portainer Server',
                iconClass: 'fa-solid fa-server text-xs text-emerald-400'
            },
            isSplitBrain
        );
        const standbyCard = buildAuspexHaNodeCard(
            standby,
            {
                roleKey: 'standby',
                instanceId: 'auspex-usa-stb',
                hostLabel: 'OCI NODO-BETA-USA',
                iconClass: 'fa-solid fa-shield-halved text-xs text-cyan-400'
            },
            isSplitBrain
        );
        grid.replaceChildren(primaryCard, standbyCard);
        grid.classList.remove('hidden');
    }
}

async function triggerAuspexBackup() {
    const btn = document.getElementById('btnAuspexBackupNow');
    if (btn) btn.disabled = true;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/backup-now', {
            method: 'POST',
            body: JSON.stringify({})
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error disparando backup');
        showAdminToast(data?.message || 'Backup cifrado enviado a Telegram correctamente.', 'success');
    } catch (err) {
        showAdminToast('Error en Backup Telegram: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function triggerAuspexPublishCatalog() {
    const btn = document.getElementById('btnAuspexPublishCatalog');
    if (btn) btn.disabled = true;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/publish-catalog', {
            method: 'POST',
            body: JSON.stringify({})
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) {
            const msg = data?.error || `Error HTTP ${status}`;
            showAdminToast(`Error al sincronizar catálogo (HTTP ${status}): ${msg}`, 'error');
            return;
        }
        if (data?.published) {
            const count = Number(data?.serversCount ?? 0);
            const nodeLabel = count === 1 ? '1 nodo' : `${count} nodos`;
            const suffix = data?.simulated ? ' [simulado]' : '';
            showAdminToast(`Catálogo sincronizado con api.joif.net (${nodeLabel})${suffix}`, 'success');
        } else {
            const detail = data?.skipped
                ? data.skipped
                : (data?.status ? `HTTP ${data.status}` : 'publicación rechazada');
            showAdminToast(`No se pudo publicar el catálogo en api.joif.net (${detail}).`, 'warning');
        }
    } catch (err) {
        showAdminToast('Error sincronizando catálogo: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

// --------------------------------------------------------
// 8. AUSPEX SYNC: GESTIÓN DE FLOTA VPS
// --------------------------------------------------------
function getStatusBadgeHtml(statusRaw) {
    const st = String(statusRaw || 'OFFLINE').toUpperCase();
    const map = {
        ONLINE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
        SYNCING: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
        DRAINING: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
        OFFLINE: 'bg-rose-500/15 text-rose-300 border-rose-500/35'
    };
    const cls = map[st] || 'bg-slate-800 text-slate-300 border-slate-700';
    return `<span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${cls}">${escapeHtml(st)}</span>`;
}

function renderAuspexFleet(servers) {
    const tbody = document.getElementById('auspexFleetTbody');
    if (!tbody) return;
    if (!Array.isArray(servers) || servers.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="p-6 text-center text-slate-500">No hay servidores registrados en Auspex Sync.</td></tr>';
        return;
    }

    tbody.innerHTML = servers.map(s => {
        const srvId = escapeHtml(s.server_id || s.id || '');
        const host = escapeHtml(s.host || '—');
        const tier = String(s.tier || 'FREE').toUpperCase();
        const tierCls = tier === 'VIP'
            ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
            : 'bg-violet-500/15 text-violet-300 border-violet-500/35';
        const onlineUsers = Number(s.online_users ?? 0);
        const maxCap = Number(s.max_capacity ?? 0);
        const cpuPct = s.cpu_pct !== undefined && s.cpu_pct !== null ? `${Number(s.cpu_pct).toFixed(1)}%` : '--';
        const ramPct = s.ram_pct !== undefined && s.ram_pct !== null ? `${Number(s.ram_pct).toFixed(1)}%` : '--';
        const version = escapeHtml(s.script_version || '—');
        const catalogName = s.catalog_cfg?.name ? `<span class="text-[11px] text-slate-400 block">${escapeHtml(s.catalog_cfg.name)}</span>` : '';

        return `
            <tr class="hover:bg-slate-900/50 transition">
                <td class="p-3.5">
                    <span class="font-mono font-bold text-white block">${srvId}</span>
                    <span class="font-mono text-[11px] text-cyan-400 block">${host}</span>
                    ${catalogName}
                </td>
                <td class="p-3.5">
                    <span class="px-2 py-0.5 rounded text-[10px] font-extrabold border ${tierCls}">${escapeHtml(tier)}</span>
                </td>
                <td class="p-3.5">${getStatusBadgeHtml(s.status)}</td>
                <td class="p-3.5 font-mono text-slate-200">${onlineUsers} / ${maxCap}</td>
                <td class="p-3.5 font-mono text-slate-300">${escapeHtml(cpuPct)} / ${escapeHtml(ramPct)}</td>
                <td class="p-3.5 font-mono text-slate-400">${version}</td>
                <td class="p-3.5 text-right">
                    <div class="inline-flex flex-wrap items-center justify-end gap-1.5">
                        <button type="button" data-fleet-action="edit-catalog" data-server-id="${srvId}" class="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-300 font-bold text-[11px] transition" title="Abrir editor de este nodo en Catálogo">
                            <i class="fa-solid fa-pen-to-square mr-1"></i>Editar en Catálogo
                        </button>
                        <button type="button" data-fleet-action="drain" data-server-id="${srvId}" class="px-2.5 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/30 border border-amber-500/30 text-amber-300 font-bold text-[11px] transition" title="Draining suave">
                            <i class="fa-solid fa-faucet-drip mr-1"></i>Drain
                        </button>
                        <button type="button" data-fleet-action="update" data-server-id="${srvId}" class="px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/30 border border-cyan-500/30 text-cyan-300 font-bold text-[11px] transition" title="Actualizar Script">
                            <i class="fa-solid fa-cloud-arrow-down mr-1"></i>Update
                        </button>
                        <button type="button" data-fleet-action="delete" data-server-id="${srvId}" class="px-2.5 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500 border border-rose-500/30 text-rose-300 hover:text-white font-bold text-[11px] transition" title="Eliminar nodo">
                            <i class="fa-solid fa-trash"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

async function submitAuspexCreateServer(e) {
    e.preventDefault();
    const btn = document.getElementById('btnAuspexAddSrv');
    const serverId = document.getElementById('auspexSrvId').value.trim();
    const tier = document.getElementById('auspexSrvTier').value;
    const host = document.getElementById('auspexSrvHost').value.trim();
    const maxCap = Number(document.getElementById('auspexSrvCap').value);
    const countryCode = document.getElementById('auspexSrvCountry').value.trim().toUpperCase() || 'US';
    const name = document.getElementById('auspexSrvName').value.trim() || serverId;

    if (btn) btn.disabled = true;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/servers', {
            method: 'POST',
            body: JSON.stringify({
                server_id: serverId,
                tier,
                host,
                max_capacity: maxCap,
                catalog_cfg: {
                    country_code: countryCode,
                    name
                }
            })
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error registrando servidor VPS');

        const envBox = document.getElementById('auspexOnboardingBox');
        const envPre = document.getElementById('auspexOnboardingEnvPre');
        const envContent = data?.onboarding_env || data?.env || JSON.stringify(data, null, 2);
        if (envPre && envBox) {
            envPre.textContent = typeof envContent === 'string' ? envContent : JSON.stringify(envContent, null, 2);
            envBox.classList.remove('hidden');
        }
        document.getElementById('auspexAddServerForm').reset();
        document.getElementById('auspexSrvCap').value = 150;
        document.getElementById('auspexSrvCountry').value = 'AR';
        showAdminToast(`VPS "${serverId}" registrado. Copia su .env para desplegar.`, 'success');
        loadAuspexOverview();
    } catch (err) {
        showAdminToast('Error al registrar VPS: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

function copyOnboardingEnv() {
    const text = document.getElementById('auspexOnboardingEnvPre')?.textContent || '';
    if (!text) return;
    copyToClipboardSafe(text, 'Archivo .env copiado al portapapeles');
}

async function drainAuspexServer(serverId) {
    const rawHours = prompt(`Draining suave para "${serverId}".\nIngresa las horas de drenado (default 48 h = 2 días):`, '48');
    if (rawHours === null) return;
    const hours = Number(rawHours);
    if (!Number.isFinite(hours) || hours < 0 || hours > 720) {
        showAdminToast('Ingresa un número válido entre 0 y 720 horas.', 'warning');
        return;
    }
    try {
        const { ok, status, data } = await auspexFetch(`/api/admin/auspex/servers/${encodeURIComponent(serverId)}/drain`, {
            method: 'POST',
            body: JSON.stringify({ drain_in_hours: hours })
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error iniciando drain');
        showAdminToast(`Draining programado en "${serverId}" (${hours}h).`, 'success');
        loadAuspexOverview();
    } catch (err) {
        showAdminToast('Error en Drain: ' + err.message, 'error');
    }
}

async function updateAuspexServer(serverId) {
    if (!confirm(`¿Ordenar actualización remota del script en "${serverId}"?`)) return;
    try {
        const { ok, status, data } = await auspexFetch(`/api/admin/auspex/servers/${encodeURIComponent(serverId)}/update`, {
            method: 'POST',
            body: JSON.stringify({})
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error solicitando actualización');
        showAdminToast(`Actualización enviada a "${serverId}".`, 'success');
        loadAuspexOverview();
    } catch (err) {
        showAdminToast('Error actualizando nodo: ' + err.message, 'error');
    }
}

async function deleteAuspexServer(serverId) {
    const doDelete = async (setModalError) => {
        try {
            const { ok, status, data } = await auspexFetch(`/api/admin/auspex/servers/${encodeURIComponent(serverId)}`, {
                method: 'DELETE'
            });
            if (status === 503) {
                showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
                return true;
            }
            if (!ok) {
                const msg = data?.error || 'Error eliminando servidor';
                if (typeof setModalError === 'function') {
                    setModalError(msg);
                    return false;
                }
                throw new Error(msg);
            }
            showAdminToast(`Servidor "${serverId}" eliminado de Auspex.`, 'success');
            loadAuspexOverview();
            return true;
        } catch (err) {
            if (typeof setModalError === 'function') {
                setModalError('Error eliminando nodo: ' + err.message);
                return false;
            }
            showAdminToast('Error eliminando nodo: ' + err.message, 'error');
            return true;
        }
    };

    if (window.CatalogUI && typeof window.CatalogUI.confirmCritical === 'function') {
        window.CatalogUI.confirmCritical({
            tone: 'danger',
            icon: 'fa-trash',
            title: `Eliminar VPS "${serverId}"`,
            bodyHtml: `<p class="text-xs text-slate-300 leading-relaxed">¿Eliminar permanentemente el servidor <code class="text-rose-300 font-mono font-bold">${escapeHtml(serverId)}</code> de <b>Auspex Sync</b>? Se revocará su sincronización de cuentas y esta acción no se puede deshacer.</p>`,
            requireCheckbox: true,
            checkboxLabel: `Confirmo eliminar definitivamente el VPS "${serverId}" de la flota Auspex.`,
            confirmLabel: 'Eliminar VPS',
            confirmClass: 'bg-rose-600 hover:bg-rose-500 text-white',
            onConfirm: doDelete
        });
        return;
    }

    if (!confirm(`¿Eliminar permanentemente el servidor "${serverId}" de Auspex Sync? Esta acción no se puede deshacer.`)) return;
    await doDelete();
}

// --------------------------------------------------------
// 9. AUSPEX SYNC: USUARIOS VIP_SEAT, MULTI-HWID & USERPASS
// --------------------------------------------------------
function toggleAuspexUserMode(mode) {
    const validModes = new Set(['VIP_SEAT_CLAIM', 'VIP_SEAT_PREBOUND', 'USERPASS']);
    auspexUserCreateMode = validModes.has(mode) ? mode : 'VIP_SEAT_CLAIM';

    const btnClaim = document.getElementById('btnModeVipSeatClaim');
    const btnPre = document.getElementById('btnModeVipSeatPrebound');
    const btnUp = document.getElementById('btnModeUserpass');
    const vipFields = document.getElementById('auspexModeVipSeatFields');
    const seatCountWrap = document.getElementById('auspexSeatCountWrap');
    const preboundWrap = document.getElementById('auspexPreboundHwidsWrap');
    const upFields = document.getElementById('auspexModeUserpassFields');

    const activeCls = 'px-3 py-1.5 rounded-lg text-xs font-bold bg-amber-500 text-slate-950 transition';
    const idleCls = 'px-3 py-1.5 rounded-lg text-xs font-bold text-slate-400 hover:text-white transition';

    if (btnClaim) btnClaim.className = auspexUserCreateMode === 'VIP_SEAT_CLAIM' ? activeCls : idleCls;
    if (btnPre) btnPre.className = auspexUserCreateMode === 'VIP_SEAT_PREBOUND' ? activeCls : idleCls;
    if (btnUp) btnUp.className = auspexUserCreateMode === 'USERPASS' ? activeCls : idleCls;

    if (auspexUserCreateMode === 'USERPASS') {
        vipFields?.classList.add('hidden');
        upFields?.classList.remove('hidden');
    } else {
        vipFields?.classList.remove('hidden');
        upFields?.classList.add('hidden');
        if (auspexUserCreateMode === 'VIP_SEAT_PREBOUND') {
            seatCountWrap?.classList.add('hidden');
            preboundWrap?.classList.remove('hidden');
        } else {
            seatCountWrap?.classList.remove('hidden');
            preboundWrap?.classList.add('hidden');
        }
    }
}

function dismissAuspexCreatedBox() {
    document.getElementById('auspexUserCreatedBox')?.classList.add('hidden');
}

function showOneTimeCredentialsBox({ title, summaryLines = [], seatCodes = [] }) {
    const box = document.getElementById('auspexUserCreatedBox');
    const titleEl = document.getElementById('auspexUserCreatedTitle');
    const pre = document.getElementById('auspexUserCreatedPre');
    const grid = document.getElementById('auspexSeatCodesGrid');
    if (!box || !pre) return;

    if (titleEl && title) {
        titleEl.innerHTML = `<i class="fa-solid fa-key"></i> ${escapeHtml(title)}`;
    }
    if (grid) {
        if (Array.isArray(seatCodes) && seatCodes.length > 0) {
            grid.innerHTML = seatCodes.map((item, idx) => {
                const codeVal = String(item.activation_code || '');
                const seatLabel = item.seat_id || `Asiento #${idx + 1}`;
                return `
                    <div class="rounded-lg bg-slate-900 border border-amber-500/30 p-2.5 flex items-center justify-between gap-2">
                        <div class="min-w-0">
                            <span class="block text-[10px] text-slate-400 font-mono truncate">${escapeHtml(seatLabel)} · ${escapeHtml(item.username || '')}</span>
                            <span class="block text-xs font-bold font-mono text-amber-300 select-all truncate">${escapeHtml(codeVal)}</span>
                        </div>
                        <button type="button" data-copy-code="${escapeHtml(codeVal)}" class="px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 font-bold text-[11px] shrink-0 transition">
                            Copiar solo código
                        </button>
                    </div>
                `;
            }).join('');
            grid.classList.remove('hidden');
        } else {
            grid.innerHTML = '';
            grid.classList.add('hidden');
        }
    }
    pre.textContent = summaryLines.join('\n');
    box.classList.remove('hidden');
}

function scheduleAuspexUsersSearch() {
    if (window.UsersUI && typeof window.UsersUI.scheduleSearch === 'function') {
        window.UsersUI.scheduleSearch();
    }
}

async function loadAuspexUsers() {
    if (window.UsersUI && typeof window.UsersUI.loadUsers === 'function') {
        return window.UsersUI.loadUsers();
    }
}

async function submitAuspexCreateUser(e) {
    e.preventDefault();
    const btn = document.getElementById('btnAuspexCreateUser');
    let payload = {};
    let generatedPassword = '';

    if (auspexUserCreateMode === 'USERPASS') {
        const username = document.getElementById('auspexNewUsername').value.trim();
        let password = document.getElementById('auspexNewPassword').value.trim();
        const maxConnections = Number(document.getElementById('auspexNewMaxConn').value) || 2;
        const days = Number(document.getElementById('auspexNewDaysUp').value) || 30;
        const alias = document.getElementById('auspexNewAliasUp').value.trim();

        if (!username) {
            showAdminToast('Ingresa un username válido (3-32 caracteres).', 'warning');
            return;
        }
        if (!password) {
            password = generateSecurePassword(12);
            generatedPassword = password;
        }
        payload = {
            username,
            password,
            max_connections: maxConnections,
            days,
            ...(alias ? { alias } : {})
        };
    } else {
        const days = Number(document.getElementById('auspexNewSeatDays').value) || 30;
        const quotaGb = Number(document.getElementById('auspexNewSeatQuotaGb').value) || 0;
        const maxTransfers = Number(document.getElementById('auspexNewSeatMaxTransfers').value);
        const alias = document.getElementById('auspexNewSeatAlias').value.trim();
        const resellerId = document.getElementById('auspexNewSeatReseller').value.trim();
        const subId = document.getElementById('auspexNewSubId').value.trim();

        payload = {
            auth_mode: 'VIP_SEAT',
            days,
            ...(quotaGb > 0 ? { quota_bytes: Math.round(quotaGb * 1024 * 1024 * 1024) } : {}),
            ...(Number.isInteger(maxTransfers) && maxTransfers >= 0 ? { max_transfers_per_cycle: maxTransfers } : {}),
            ...(alias ? { alias } : {}),
            ...(resellerId ? { reseller_id: resellerId } : {}),
            ...(subId ? { subscription_id: subId } : {})
        };

        if (auspexUserCreateMode === 'VIP_SEAT_PREBOUND') {
            const rawHwids = document.getElementById('auspexNewSeatHwids').value || '';
            const seatHwids = rawHwids.split(/\r?\n/).map(h => h.trim()).filter(Boolean);
            if (seatHwids.length === 0) {
                showAdminToast('Ingresa al menos un HWID para el paquete pre-vinculado.', 'warning');
                return;
            }
            payload.activation_mode = 'PREBOUND_HWID';
            payload.seats = seatHwids.length;
            payload.seat_hwids = seatHwids;
        } else {
            const seatsCount = Number(document.getElementById('auspexNewSeatsCount').value) || 1;
            payload.activation_mode = 'CLAIM_ANY_HWID';
            payload.seats = seatsCount;
        }
    }

    if (btn) btn.disabled = true;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/users', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error creando cuenta VIP');

        const resultLines = [];
        const seats = Array.isArray(data?.seats) ? data.seats : [];
        if (auspexUserCreateMode === 'USERPASS') {
            resultLines.push(`Modo: USERPASS`);
            resultLines.push(`Username: ${data?.user?.username || payload.username}`);
            resultLines.push(`Password: ${data?.password || generatedPassword || payload.password}`);
            resultLines.push(`Conexiones Máx: ${payload.max_connections}`);
        } else {
            resultLines.push(`Modo: VIP_SEAT (${payload.activation_mode}) · ${seats.length || payload.seats} asiento(s)`);
            for (const s of seats) {
                resultLines.push(`${s.seat_id} | ${s.username} | Código: ${s.activation_code || '—'} | ${s.status}`);
            }
        }
        const subOut = data?.subscription_id || data?.user?.subscription_id || data?.subscription?.id || '';
        if (subOut) resultLines.push(`Subscription ID: ${subOut}`);
        if (data?.expires_at || data?.user?.expires_at) {
            resultLines.push(`Vencimiento: ${formatDateShort(data?.expires_at || data?.user?.expires_at)}`);
        }

        showOneTimeCredentialsBox({
            title: seats.length > 0
                ? `VIP Seats Generados (${seats.length}) — Copia cada código ahora`
                : 'Credenciales Generadas — Copiar ahora',
            summaryLines: resultLines,
            seatCodes: seats
        });

        document.getElementById('auspexCreateUserForm').reset();
        document.getElementById('auspexNewSeatsCount').value = 1;
        document.getElementById('auspexNewSeatDays').value = 30;
        document.getElementById('auspexNewSeatQuotaGb').value = 0;
        document.getElementById('auspexNewSeatMaxTransfers').value = 2;
        document.getElementById('auspexNewMaxConn').value = 2;
        document.getElementById('auspexNewDaysUp').value = 30;
        showAdminToast('Cuenta(s) VIP creadas y propagadas en Auspex Sync.', 'success');
        loadAuspexUsers();
    } catch (err) {
        showAdminToast('Error creando usuario VIP: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

function copyAuspexCreatedResult() {
    const text = document.getElementById('auspexUserCreatedPre')?.textContent || '';
    if (!text) return;
    copyToClipboardSafe(text, 'Credenciales copiadas al portapapeles');
}

// --------------------------------------------------------
// 10. AUSPEX SYNC: SWITCHES GLOBALES EN CALIENTE
// --------------------------------------------------------
function populateAuspexSettingsForm(settings) {
    if (!settings || typeof settings !== 'object') return;
    const gbEl = document.getElementById('auspexSetFreeGbLimit');
    const minEl = document.getElementById('auspexSetAdMinutes');
    const mbEl = document.getElementById('auspexSetAdMb');
    const tankEl = document.getElementById('auspexSetTankMax');
    const threshEl = document.getElementById('auspexSetTankThreshold');
    const annEl = document.getElementById('auspexSetAnnouncement');
    const hoursHelper = document.getElementById('auspexTankHoursHelper');

    if (gbEl && settings.free_gb_limit_enabled !== undefined) {
        gbEl.checked = Boolean(settings.free_gb_limit_enabled);
    }
    if (minEl && settings.free_ad_reward_minutes !== undefined) {
        minEl.value = Number(settings.free_ad_reward_minutes);
    }
    if (mbEl && settings.free_ad_reward_mb !== undefined) {
        mbEl.value = Number(settings.free_ad_reward_mb);
    }
    if (tankEl && settings.free_tank_max_minutes !== undefined) {
        const tankMins = Number(settings.free_tank_max_minutes);
        tankEl.value = tankMins;
        if (hoursHelper && Number.isFinite(tankMins)) {
            hoursHelper.textContent = `= ${(tankMins / 60).toFixed(1)} horas`;
        }
    }
    if (threshEl && settings.free_tank_recharge_threshold_minutes !== undefined) {
        threshEl.value = Number(settings.free_tank_recharge_threshold_minutes);
    }
    if (annEl && settings.announcement !== undefined) {
        annEl.value = settings.announcement === null
            ? ''
            : (typeof settings.announcement === 'string' ? settings.announcement : JSON.stringify(settings.announcement));
    }
}

async function submitAuspexSettings(e) {
    e.preventDefault();
    const btn = document.getElementById('btnSaveAuspexSettings');
    const annRaw = document.getElementById('auspexSetAnnouncement').value.trim();
    const threshEl = document.getElementById('auspexSetTankThreshold');

    const payload = {
        free_gb_limit_enabled: Boolean(document.getElementById('auspexSetFreeGbLimit').checked),
        free_ad_reward_minutes: Number(document.getElementById('auspexSetAdMinutes').value),
        free_ad_reward_mb: Number(document.getElementById('auspexSetAdMb').value),
        free_tank_max_minutes: Number(document.getElementById('auspexSetTankMax').value),
        ...(threshEl ? { free_tank_recharge_threshold_minutes: Number(threshEl.value) } : {}),
        announcement: annRaw === '' ? null : annRaw
    };

    if (btn) btn.disabled = true;
    try {
        const { ok, status, data } = await auspexFetch('/api/admin/auspex/settings', {
            method: 'PATCH',
            body: JSON.stringify(payload)
        });
        if (status === 503) {
            showAdminToast(data?.error || 'Auspex Sync no disponible (503).', 'warning');
            return;
        }
        if (!ok) throw new Error(data?.error || 'Error guardando switches en caliente');
        showAdminToast('Reglas Free & AdMob guardadas en caliente en Auspex Sync.', 'success');
    } catch (err) {
        showAdminToast('Error guardando configuración Auspex: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

// --------------------------------------------------------
// 11. PLANES PARA RESELLERS & CHYTAPAY
// --------------------------------------------------------
function copyChytapayWebhookUrl() {
    const url = `${window.location.origin}/api/webhooks/chytapay`;
    copyToClipboardSafe(url, 'URL de webhook ChytaPay copiada');
}

async function loadResellerPlans() {
    const tbody = document.getElementById('resellerPlansTbody');
    try {
        const { ok, data } = await auspexFetch('/api/admin/reseller-plans');
        if (!ok || !data.success) throw new Error(data?.error || 'Error cargando planes');
        resellerPlansCache = data.plans || [];
        renderResellerPlans(resellerPlansCache);
    } catch (err) {
        if (tbody) {
            tbody.innerHTML = `<tr><td colspan="8" class="p-6 text-center text-rose-400">Error: ${escapeHtml(err.message)}</td></tr>`;
        }
    }
}

function renderResellerPlans(plans) {
    const tbody = document.getElementById('resellerPlansTbody');
    if (!tbody) return;
    if (!Array.isArray(plans) || plans.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="p-6 text-center text-slate-500">Aún no hay planes para resellers creados.</td></tr>';
        return;
    }

    tbody.innerHTML = plans.map(p => {
        const id = Number(p.id);
        const tier = String(p.tier || 'VIP').toUpperCase();
        const tierCls = tier === 'VIP'
            ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
            : 'bg-violet-500/15 text-violet-300 border-violet-500/30';
        const isActive = Boolean(p.is_active);
        const statusCls = isActive
            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
            : 'bg-slate-800 text-slate-400 border-slate-700';

        return `
            <tr class="hover:bg-slate-900/50 transition">
                <td class="p-3.5 font-bold text-white">${escapeHtml(p.name)}</td>
                <td class="p-3.5">
                    <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${tierCls}">${escapeHtml(tier)}</span>
                </td>
                <td class="p-3.5 font-mono text-slate-200">${Number(p.max_slots) || 0}</td>
                <td class="p-3.5 font-mono text-slate-300">${Number(p.duration_days) || 0} d</td>
                <td class="p-3.5 font-mono text-emerald-300">$${Number(p.price_ars || 0).toLocaleString()}</td>
                <td class="p-3.5 font-mono text-cyan-300">US$${Number(p.price_usd || 0).toFixed(2)}</td>
                <td class="p-3.5">
                    <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${statusCls}">${isActive ? 'ACTIVO' : 'INACTIVO'}</span>
                </td>
                <td class="p-3.5 text-right">
                    <div class="inline-flex items-center justify-end gap-1.5">
                        <button type="button" data-plan-action="edit" data-plan-id="${id}" class="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold text-[11px] transition" title="Editar plan">
                            <i class="fa-solid fa-pen"></i>
                        </button>
                        <button type="button" data-plan-action="delete" data-plan-id="${id}" class="px-2.5 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500 text-rose-300 hover:text-white font-bold text-[11px] transition" title="Eliminar plan">
                            <i class="fa-solid fa-trash"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

function startEditResellerPlan(planId) {
    const plan = resellerPlansCache.find(p => Number(p.id) === Number(planId));
    if (!plan) return;
    document.getElementById('planEditId').value = String(plan.id);
    document.getElementById('planName').value = plan.name || '';
    document.getElementById('planTier').value = plan.tier || 'VIP';
    document.getElementById('planMaxSlots').value = Number(plan.max_slots) || 10;
    document.getElementById('planDurationDays').value = Number(plan.duration_days) || 30;
    document.getElementById('planPriceArs').value = Number(plan.price_ars) || 0;
    document.getElementById('planPriceUsd').value = Number(plan.price_usd) || 0;
    document.getElementById('planIsActive').checked = Boolean(plan.is_active);
    document.getElementById('resellerPlanFormTitle').innerHTML = `<i class="fa-solid fa-pen-to-square text-cyan-400"></i> <span>Editando Plan #${Number(plan.id)}</span>`;
    document.getElementById('btnSaveResellerPlanText').textContent = 'Guardar Cambios';
    document.getElementById('btnCancelPlanEdit').classList.remove('hidden');
    document.getElementById('planName').focus();
}

function resetResellerPlanForm() {
    document.getElementById('resellerPlanForm').reset();
    document.getElementById('planEditId').value = '';
    document.getElementById('planTier').value = 'VIP';
    document.getElementById('planMaxSlots').value = 20;
    document.getElementById('planDurationDays').value = 30;
    document.getElementById('planPriceArs').value = 15000;
    document.getElementById('planPriceUsd').value = 15;
    document.getElementById('planIsActive').checked = true;
    document.getElementById('resellerPlanFormTitle').innerHTML = '<i class="fa-solid fa-tags text-emerald-400"></i> <span>Nuevo Plan para Resellers</span>';
    document.getElementById('btnSaveResellerPlanText').textContent = 'Crear Plan';
    document.getElementById('btnCancelPlanEdit').classList.add('hidden');
}

async function submitResellerPlan(e) {
    e.preventDefault();
    const btn = document.getElementById('btnSaveResellerPlan');
    const editId = document.getElementById('planEditId').value.trim();

    const payload = {
        name: document.getElementById('planName').value.trim(),
        tier: document.getElementById('planTier').value,
        max_slots: Number(document.getElementById('planMaxSlots').value),
        duration_days: Number(document.getElementById('planDurationDays').value),
        price_ars: Number(document.getElementById('planPriceArs').value),
        price_usd: Number(document.getElementById('planPriceUsd').value),
        is_active: document.getElementById('planIsActive').checked ? 1 : 0
    };

    if (btn) btn.disabled = true;
    try {
        const url = editId
            ? `/api/admin/reseller-plans/${encodeURIComponent(editId)}`
            : '/api/admin/reseller-plans';
        const method = editId ? 'PUT' : 'POST';
        const { ok, data } = await auspexFetch(url, {
            method,
            body: JSON.stringify(payload)
        });
        if (!ok) throw new Error(data?.error || 'Error guardando plan reseller');

        showAdminToast(editId ? 'Plan reseller actualizado.' : 'Plan reseller creado.', 'success');
        resetResellerPlanForm();
        loadResellerPlans();
    } catch (err) {
        showAdminToast('Error guardando plan: ' + err.message, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function deleteResellerPlan(planId) {
    const plan = resellerPlansCache.find(p => Number(p.id) === Number(planId));
    const label = plan ? plan.name : `#${planId}`;
    if (!confirm(`¿Eliminar el plan reseller "${label}"?`)) return;
    try {
        const { ok, data } = await auspexFetch(`/api/admin/reseller-plans/${encodeURIComponent(planId)}`, {
            method: 'DELETE'
        });
        if (!ok) throw new Error(data?.error || 'Error eliminando plan');
        showAdminToast(`Plan "${label}" eliminado.`, 'success');
        if (document.getElementById('planEditId').value === String(planId)) {
            resetResellerPlanForm();
        }
        loadResellerPlans();
    } catch (err) {
        showAdminToast('Error eliminando plan: ' + err.message, 'error');
    }
}

// Delegación segura de eventos para tablas dinámicas (sin inyección en onclick)
document.addEventListener('click', (event) => {
    const publicBtn = event.target.closest('[data-public-action]');
    if (publicBtn) {
        const action = publicBtn.getAttribute('data-public-action');
        if (action === 'open-create') {
            openCreateModal(publicBtn.getAttribute('data-server-id') || '');
        }
        return;
    }

    const legacySrvBtn = event.target.closest('[data-legacy-server-action]');
    if (legacySrvBtn) {
        const action = legacySrvBtn.getAttribute('data-legacy-server-action');
        const serverId = legacySrvBtn.getAttribute('data-server-id') || '';
        if (action === 'ping') pingServer(serverId);
        else if (action === 'delete') deleteServer(serverId, legacySrvBtn.getAttribute('data-server-name') || '');
        return;
    }

    const legacyAccBtn = event.target.closest('[data-legacy-account-action]');
    if (legacyAccBtn) {
        const action = legacyAccBtn.getAttribute('data-legacy-account-action');
        if (action === 'delete') {
            deleteAccount(
                legacyAccBtn.getAttribute('data-account-id') || '',
                legacyAccBtn.getAttribute('data-account-user') || ''
            );
        }
        return;
    }

    const fleetBtn = event.target.closest('[data-fleet-action]');
    if (fleetBtn) {
        const action = fleetBtn.getAttribute('data-fleet-action');
        const serverId = fleetBtn.getAttribute('data-server-id') || '';
        if (action === 'edit-catalog' && window.CatalogUI) window.CatalogUI.openNodeFromFleet(serverId);
        else if (action === 'drain') drainAuspexServer(serverId);
        else if (action === 'update') updateAuspexServer(serverId);
        else if (action === 'delete') deleteAuspexServer(serverId);
        return;
    }

    const copyCodeBtn = event.target.closest('[data-copy-code]');
    if (copyCodeBtn) {
        copyToClipboardSafe(copyCodeBtn.getAttribute('data-copy-code') || '', 'Código de activación copiado');
        return;
    }

    const planBtn = event.target.closest('[data-plan-action]');
    if (planBtn) {
        const action = planBtn.getAttribute('data-plan-action');
        const planId = Number(planBtn.getAttribute('data-plan-id'));
        if (action === 'edit') startEditResellerPlan(planId);
        else if (action === 'delete') deleteResellerPlan(planId);
    }
});

// Enlace declarativo de controles estáticos (CSP script-src 'self' sin handlers inline)
const ACTION_DISPATCH = {
  openTutorialModal: () => openTutorialModal(),
  handleAdminButtonClick: () => handleAdminButtonClick(),
  showPublicView: () => showPublicView(),
  switchAdminTab: (el) => switchAdminTab(el.getAttribute('data-arg')),
  adminLogout: () => adminLogout(),
  loadAuspexOverview: () => loadAuspexOverview(),
  triggerAuspexBackup: () => triggerAuspexBackup(),
  copyOnboardingEnv: () => copyOnboardingEnv(),
  triggerAuspexPublishCatalog: () => triggerAuspexPublishCatalog(),
  loadAuspexUsers: () => loadAuspexUsers(),
  toggleAuspexUserMode: (el) => toggleAuspexUserMode(el.getAttribute('data-arg')),
  copyAuspexCreatedResult: () => copyAuspexCreatedResult(),
  dismissAuspexCreatedBox: () => dismissAuspexCreatedBox(),
  copyChytapayWebhookUrl: () => copyChytapayWebhookUrl(),
  resetResellerPlanForm: () => resetResellerPlanForm(),
  requestNewApiKey: () => requestNewApiKey(),
  copyPrimaryApiKey: () => copyPrimaryApiKey(),
  copySnippet: (el) => copySnippet(el.getAttribute('data-arg')),
  testTelegramBotConnection: () => testTelegramBotConnection(),
  closeCreateModal: () => closeCreateModal(),
  generateRandomUser: () => generateRandomUser(),
  generateRandomPass: () => generateRandomPass(),
  loadCaptcha: () => loadCaptcha(),
  copyText: (el) => copyText(el.getAttribute('data-arg')),
  copyAllDetails: () => copyAllDetails(),
  closeTicketModal: () => closeTicketModal(),
  closeTutorialModal: () => closeTutorialModal(),
  closeAdminLoginModal: () => closeAdminLoginModal(),
  closeAddServerModal: () => closeAddServerModal()
};

const SUBMIT_DISPATCH = {
  submitAuspexCreateServer: (e) => submitAuspexCreateServer(e),
  submitAuspexCreateUser: (e) => submitAuspexCreateUser(e),
  submitAuspexSettings: (e) => submitAuspexSettings(e),
  submitResellerPlan: (e) => submitResellerPlan(e),
  submitTelegramSettings: (e) => submitTelegramSettings(e),
  submitChangePassword: (e) => submitChangePassword(e),
  submitGlobalSettings: (e) => submitGlobalSettings(e),
  submitCreateAccount: (e) => submitCreateAccount(e),
  handleAdminLogin: (e) => handleAdminLogin(e),
  submitAddServer: (e) => submitAddServer(e)
};

document.addEventListener('click', (event) => {
  const target = event.target.closest('[data-click]');
  if (!target) return;
  const fnName = target.getAttribute('data-click');
  const handler = ACTION_DISPATCH[fnName];
  if (typeof handler === 'function') {
    handler(target, event);
  }
});

document.addEventListener('input', (event) => {
  const target = event.target.closest('[data-input]');
  if (!target) return;
  const fnName = target.getAttribute('data-input');
  if (fnName === 'filterServers') filterServers();
  else if (fnName === 'scheduleAuspexUsersSearch') scheduleAuspexUsersSearch();
});

document.addEventListener('change', (event) => {
  const target = event.target.closest('[data-change]');
  if (!target) return;
  const fnName = target.getAttribute('data-change');
  if (fnName === 'loadAuspexUsers') loadAuspexUsers();
  else if (fnName === 'updateApiToggle') updateApiToggle(target.getAttribute('data-arg'), target.checked);
});

document.addEventListener('submit', (event) => {
  const form = event.target.closest('[data-submit]');
  if (!form) return;
  const fnName = form.getAttribute('data-submit');
  const handler = SUBMIT_DISPATCH[fnName];
  if (typeof handler === 'function') {
    handler(event);
  }
});
