'use strict';
(function () {
  var host = (window.location.hostname || '').toLowerCase();
  var isAdminDomain = host === 'panel.joif.net' || host.startsWith('panel.') || host.startsWith('admin.');
  window.__IS_ADMIN_DOMAIN__ = isAdminDomain;
  if (isAdminDomain) {
    document.documentElement.classList.add('admin-domain-mode');
    document.title = 'JOIF VPN — Panel de Control Total';
  }
})();
