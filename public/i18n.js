(function (global) {
  'use strict';

  const DICT = {
    es: {
      fx_label: 'Binance',
      fx_refresh: 'Actualizar ahora',
      fx_manual: 'Override FX',
      fx_modal_title: 'Override manual FX ARS / USDT',
      fx_modal_desc: 'Deja el override vacío para usar la cotización automática de Binance P2P más el spread.',
      currency_ars: '🇦🇷 ARS',
      currency_usdt: '💵 USDT',
      support_banner: 'Modo soporte solo lectura viendo a',
      exit_support: 'Salir',
      ota_free_notice: 'Cambiar colores, banner, servidores y métodos es GRATIS por OTA y no requiere recompilar.',
      tiers_title: 'Planes V3 (BASE · TYRO · CUSTOS · QUAESITOR · PRAETOR)',
      overrides_title: 'Overrides individuales por revendedor',
      coupons_title: 'Gestor de cupones',
      recharge_cfg_title: 'Configuración Centro de Recargas',
      brand_title: 'Workspace Marca Blanca & Theme Studio (Propuesta 2)',
      mode_vip_only: 'Solo VIP',
      mode_hybrid: 'VIP + Free',
      compile_apk: 'Compilar APK',
      rollback_theme: 'Deshacer diseño (3 versiones)',
      redeem_coupon: 'Canjear cupón',
      read_only_blocked: 'Modo soporte solo lectura: acciones de escritura deshabilitadas.'
    },
    en: {
      fx_label: 'Binance',
      fx_refresh: 'Refresh now',
      fx_manual: 'FX Override',
      fx_modal_title: 'Manual FX Override ARS / USDT',
      fx_modal_desc: 'Leave override blank to use automatic Binance P2P rate plus spread.',
      currency_ars: '🇦🇷 ARS',
      currency_usdt: '💵 USDT',
      support_banner: 'Read-only support mode viewing',
      exit_support: 'Exit',
      ota_free_notice: 'Changing colors, banner, servers and methods is FREE via OTA and requires no rebuild.',
      tiers_title: 'V3 Plans (BASE · TYRO · CUSTOS · QUAESITOR · PRAETOR)',
      overrides_title: 'Per-reseller overrides',
      coupons_title: 'Coupon manager',
      recharge_cfg_title: 'Top-up Center configuration',
      brand_title: 'White-Label Workspace & Theme Studio (Proposal 2)',
      mode_vip_only: 'VIP only',
      mode_hybrid: 'VIP + Free',
      compile_apk: 'Build APK',
      rollback_theme: 'Undo design (3 versions)',
      redeem_coupon: 'Redeem coupon',
      read_only_blocked: 'Read-only support mode: write actions are disabled.'
    }
  };

  function getLang() {
    return localStorage.getItem('joif_lang') || 'es';
  }

  function setLang(lang) {
    const next = lang === 'en' ? 'en' : 'es';
    localStorage.setItem('joif_lang', next);
    return next;
  }

  function getCurrency() {
    return localStorage.getItem('joif_currency') || 'ARS';
  }

  function setCurrency(cur) {
    const next = cur === 'USDT' ? 'USDT' : 'ARS';
    localStorage.setItem('joif_currency', next);
    return next;
  }

  function t(key) {
    const lang = getLang();
    return (DICT[lang] && DICT[lang][key]) || DICT.es[key] || key;
  }

  function formatArgentinaTime(ms) {
    try {
      return new Intl.DateTimeFormat('es-AR', {
        timeZone: 'America/Argentina/Buenos_Aires',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false
      }).format(new Date(ms));
    } catch {
      return '--:--';
    }
  }

  function formatArgentinaDateTime(ms) {
    try {
      return new Intl.DateTimeFormat('es-AR', {
        timeZone: 'America/Argentina/Buenos_Aires',
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false
      }).format(new Date(ms));
    } catch {
      return '--/--/---- --:--';
    }
  }

  function formatMoney(amountArs, rateArsPerUsdt) {
    const ars = Number(amountArs || 0);
    const rate = Number(rateArsPerUsdt || 0);
    if (getCurrency() === 'USDT' && rate > 0) {
      return `${(ars / rate).toFixed(2)} USDT`;
    }
    return `$${ars.toLocaleString('es-AR', { maximumFractionDigits: 2 })} ARS`;
  }

  global.JoifI18n = {
    t,
    getLang,
    setLang,
    getCurrency,
    setCurrency,
    formatArgentinaTime,
    formatArgentinaDateTime,
    formatMoney
  };
})(window);
