'use strict';

const DEFAULT_RATE_ARS = 1200;
const SIX_HOURS_MS = 6 * 60 * 60 * 1000;

function createFxService({ db, fetchImpl = global.fetch, logger = console } = {}) {
  let timer = null;

  async function ensureRow() {
    const existing = await db.query('SELECT * FROM fx_rates_cache WHERE id = 1');
    if (existing.rows && existing.rows.length > 0) {
      return existing.rows[0];
    }
    const now = Date.now();
    await db.query(
      `INSERT INTO fx_rates_cache (id, rate_ars_per_usdt, source, updated_at_ms, spread_pct, manual_override_ars)
       VALUES (1, ?, 'default', ?, 0, NULL)`,
      [DEFAULT_RATE_ARS, now]
    );
    return {
      id: 1,
      rate_ars_per_usdt: DEFAULT_RATE_ARS,
      source: 'default',
      updated_at_ms: now,
      spread_pct: 0,
      manual_override_ars: null
    };
  }

  function computeEffective(row) {
    const baseRate = Number(row.rate_ars_per_usdt) > 0 ? Number(row.rate_ars_per_usdt) : DEFAULT_RATE_ARS;
    const spreadPct = Number.isFinite(Number(row.spread_pct)) ? Number(row.spread_pct) : 0;
    const manual = row.manual_override_ars !== null && row.manual_override_ars !== undefined && Number(row.manual_override_ars) > 0
      ? Number(row.manual_override_ars)
      : null;
    const rawRate = manual !== null ? manual : baseRate;
    const effective = Number((rawRate * (1 + spreadPct / 100)).toFixed(2));
    return {
      rate_ars_per_usdt: effective,
      base_rate_ars: baseRate,
      source: manual !== null ? 'manual_override' : (row.source || 'default'),
      updated_at_ms: Number(row.updated_at_ms) || Date.now(),
      spread_pct: spreadPct,
      manual_override_ars: manual,
      is_manual: manual !== null
    };
  }

  async function getEffectiveRate() {
    const row = await ensureRow();
    return computeEffective(row);
  }

  async function fetchFromWorker() {
    const base = String(process.env.CLOUDFLARE_WORKER_URL || process.env.CATALOG_API_URL || '').trim().replace(/\/+$/, '');
    const workerToken = String(process.env.CLOUDFLARE_WORKER_ADMIN_TOKEN || '').trim();
    if (!base || !workerToken) return null;
    const url = `${base}/api/v1/internal/fx/usdt-ars`;
    const headers = {
      Accept: 'application/json',
      Authorization: `Bearer ${workerToken}`
    };
    const res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(5000) });
    if (!res.ok) return null;
    const data = await res.json();
    const rate = Number(data && (data.ask_ars ?? data.rate_ars_per_usdt ?? data.rate ?? data.ask));
    if (!Number.isFinite(rate) || rate <= 0) return null;
    return { rate, source: data.source || 'cloudflare-worker' };
  }

  async function fetchFromCriptoya() {
    const res = await fetchImpl('https://criptoya.com/api/binancep2p/usdt/ars', {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const ask = Number(data && (data.totalAsk || data.ask));
    const bid = Number(data && (data.totalBid || data.bid));
    const rate = ask > 0 && bid > 0 ? (ask + bid) / 2 : (ask || bid);
    if (!Number.isFinite(rate) || rate <= 0) return null;
    return { rate: Number(rate.toFixed(2)), source: 'binance-p2p-criptoya' };
  }

  async function fetchFromDolarApi() {
    const res = await fetchImpl('https://dolarapi.com/v1/dolares/cripto', {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const rate = Number(data && (data.venta || data.compra));
    if (!Number.isFinite(rate) || rate <= 0) return null;
    return { rate: Number(rate.toFixed(2)), source: 'dolarapi-cripto' };
  }

  async function refreshRate() {
    await ensureRow();
    let result = null;
    const providers = [fetchFromWorker, fetchFromCriptoya, fetchFromDolarApi];
    for (const provider of providers) {
      try {
        result = await provider();
        if (result && result.rate > 0) break;
      } catch {
        // continuar al siguiente fallback
      }
    }
    if (!result || !Number.isFinite(result.rate) || result.rate <= 0 || result.rate < 50 || result.rate > 100000) {
      return getEffectiveRate();
    }
    // Anti-manipulación: rechazar saltos >35% respecto a la última cotización real
    const prev = await ensureRow();
    if (prev.source !== 'default' && Number(prev.rate_ars_per_usdt) > 0 &&
        Math.abs(result.rate - prev.rate_ars_per_usdt) / prev.rate_ars_per_usdt > 0.35) {
      logger.warn?.('[fx-service] Cotización rechazada por salto anómalo:', result.rate);
      return getEffectiveRate();
    }
    const now = Date.now();
    await db.query(
      `UPDATE fx_rates_cache
       SET rate_ars_per_usdt = ?, source = ?, updated_at_ms = ?
       WHERE id = 1`,
      [result.rate, result.source, now]
    );
    return getEffectiveRate();
  }

  async function setManualOverride(manualArs, spreadPct) {
    await ensureRow();
    const parsedManual = (manualArs === null || manualArs === undefined || manualArs === '')
      ? null
      : Number(manualArs);
    if (parsedManual !== null && (!Number.isFinite(parsedManual) || parsedManual <= 0 || parsedManual > 1000000)) {
      throw new Error('INVALID_MANUAL_RATE');
    }
    const parsedSpread = spreadPct !== undefined && spreadPct !== null && spreadPct !== ''
      ? Number(spreadPct)
      : undefined;
    if (parsedSpread !== undefined && (!Number.isFinite(parsedSpread) || parsedSpread < -50 || parsedSpread > 100)) {
      throw new Error('INVALID_SPREAD_PCT');
    }
    if (parsedSpread !== undefined) {
      await db.query(
        'UPDATE fx_rates_cache SET manual_override_ars = ?, spread_pct = ?, updated_at_ms = ? WHERE id = 1',
        [parsedManual, parsedSpread, Date.now()]
      );
    } else {
      await db.query(
        'UPDATE fx_rates_cache SET manual_override_ars = ?, updated_at_ms = ? WHERE id = 1',
        [parsedManual, Date.now()]
      );
    }
    return getEffectiveRate();
  }

  function startScheduler() {
    if (timer) return;
    timer = setInterval(() => {
      refreshRate().catch((err) => {
        logger.warn?.('[fx-service] Error en refresh automático 6h:', err?.message || err);
      });
    }, SIX_HOURS_MS);
    if (typeof timer.unref === 'function') timer.unref();
  }

  function stopScheduler() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  return {
    getEffectiveRate,
    refreshRate,
    setManualOverride,
    startScheduler,
    stopScheduler
  };
}

module.exports = { createFxService, DEFAULT_RATE_ARS, SIX_HOURS_MS };
