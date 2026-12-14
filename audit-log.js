'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const DEFAULT_RECENT_WINDOW = 500;
const DEFAULT_HISTORY_MAX_BYTES = 5 * 1024 * 1024; // Rotación cada 5 MB
const DEFAULT_MAX_ROTATED_FILES = 5;

function parseThreadId(value) {
  if (value === undefined || value === null || value === '') return null;
  const num = Number(String(value).trim());
  return Number.isInteger(num) && num > 0 ? num : null;
}

/**
 * Redacta cualquier posible secreto antes de persistir en disco o enviar por API/Telegram.
 */
function redactSecrets(input, { preserveNewlines = false } = {}) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  // Tokens de revendedor, nodos Auspex, bots de Telegram, hashes scrypt, Bearer tokens y secretos hex largos
  text = text.replace(/\b(joif_live_|bc_live_|jnode_)[A-Za-z0-9_-]{8,}\b/g, '$1[REDACTED]');
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi, 'Bearer [REDACTED]');
  text = text.replace(/\b\d{6,12}:[A-Za-z0-9_-]{20,}\b/g, '[TELEGRAM_TOKEN_REDACTED]');
  text = text.replace(/scrypt\$[a-f0-9]+\$[a-f0-9]+/gi, 'scrypt$[REDACTED]');
  text = text.replace(/("(?:password|secret|token|api_key|apikey|activation_code|activation_code_raw|ssh_pass|pass_enc|device_token)"\s*:\s*)"([^"]*)"/gi, '$1"[REDACTED]"');
  text = text.replace(/(password|secret|token|api_key|apikey|activation_code|activation_code_raw|ssh_pass|pass_enc|device_token)\s*[:=]\s*([^\s,;]+)/gi, '$1=[REDACTED]');
  if (preserveNewlines) {
    return text.replace(/\0+/g, '').trim();
  }
  return text.replace(/[\r\n\0]+/g, ' ').trim();
}

function resolveAuditLogPath(options = {}) {
  if (typeof options.filePath === 'string' && options.filePath.trim()) {
    return path.resolve(options.filePath.trim());
  }
  if (typeof options.dataDir === 'string' && options.dataDir.trim()) {
    return path.resolve(options.dataDir.trim(), 'audit-log.json');
  }

  const rawDataPath = options.dataPath || process.env.DATA_PATH || '';
  if (typeof rawDataPath === 'string' && rawDataPath.trim()) {
    const resolved = path.resolve(rawDataPath.trim());
    // Si DATA_PATH apunta al archivo SQLite (ej. /app/data/portal.sqlite), usar su directorio padre
    const looksLikeFile = /\.(sqlite|sqlite3|db)$/i.test(resolved);
    let isExistingFile = false;
    try {
      isExistingFile = fs.existsSync(resolved) && fs.statSync(resolved).isFile();
    } catch {
      isExistingFile = false;
    }
    const baseDir = looksLikeFile || isExistingFile ? path.dirname(resolved) : resolved;
    return path.join(baseDir, 'audit-log.json');
  }

  return path.resolve(__dirname, 'audit-log.json');
}

function createAuditLog(options = {}) {
  const filePath = resolveAuditLogPath(options);
  const dirPath = path.dirname(filePath);
  const historyPath = path.join(dirPath, 'audit-log.history.jsonl');
  const maxRecentStored = Math.max(100, Number(options.maxRecentStored) || DEFAULT_RECENT_WINDOW);
  const maxHistoryBytes = Number(options.maxHistoryBytes) > 0 ? Number(options.maxHistoryBytes) : DEFAULT_HISTORY_MAX_BYTES;
  const maxRotatedFiles = Number(options.maxRotatedFiles) > 0 ? Number(options.maxRotatedFiles) : DEFAULT_MAX_ROTATED_FILES;

  const tgBotToken = () => String(options.telegramBotToken ?? process.env.TELEGRAM_BOT_TOKEN ?? '').trim();
  const tgChatId = () => String(options.telegramChatId ?? process.env.TELEGRAM_ALERT_CHAT_ID ?? '').trim();
  const tgThreadId = () => parseThreadId(options.telegramThreadId ?? process.env.TELEGRAM_AUDIT_THREAD_ID);
  const fetcher = options.fetcher || null;

  try {
    fs.mkdirSync(dirPath, { recursive: true });
  } catch (err) {
    console.warn('[AUDIT-LOG] No se pudo crear directorio de auditoría:', err?.message || err);
  }

  // Hidratación inicial desde audit-log.json (si existe)
  let recentEvents = [];
  try {
    if (fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, 'utf8').trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          recentEvents = parsed.slice(-maxRecentStored);
        } else if (parsed && Array.isArray(parsed.events)) {
          recentEvents = parsed.events.slice(-maxRecentStored);
        }
      }
    }
  } catch (err) {
    console.warn('[AUDIT-LOG] Archivo audit-log.json ilegible, iniciando historial limpio:', err?.message || err);
    recentEvents = [];
  }

  // Hidratación de hash-chain desde audit-log.history.jsonl para encadenar SHA-256 sin romper historial previo
  const GENESIS_HASH = '0'.repeat(64);
  let lastSeq = 0;
  let lastChainHash = GENESIS_HASH;
  try {
    if (fs.existsSync(historyPath)) {
      const lines = fs.readFileSync(historyPath, 'utf8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (lines.length > 0) {
        const tail = JSON.parse(lines[lines.length - 1]);
        if (tail && typeof tail.entry_hash === 'string' && /^[a-f0-9]{64}$/i.test(tail.entry_hash)) {
          lastChainHash = tail.entry_hash;
          lastSeq = Number.isInteger(tail.seq) && tail.seq > 0 ? tail.seq : lines.length;
        } else {
          lastSeq = lines.length;
        }
      }
    }
  } catch (err) {
    console.warn('[AUDIT-LOG] No se pudo hidratar hash-chain de historial:', err?.message || err);
  }

  const computeEntryHash = (prevHash, canonicalObj) => {
    return crypto
      .createHash('sha256')
      .update(`${prevHash}|${JSON.stringify(canonicalObj)}`)
      .digest('hex');
  };

  // Cola secuencial para escrituras seguras sin condiciones de carrera
  let writeQueue = Promise.resolve();

  const rotateHistoryIfNeeded = async () => {
    try {
      const stat = await fsp.stat(historyPath).catch(() => null);
      if (!stat || stat.size < maxHistoryBytes) return false;

      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const rotatedName = `audit-log.history.${stamp}.jsonl`;
      await fsp.rename(historyPath, path.join(dirPath, rotatedName));

      const entries = await fsp.readdir(dirPath);
      const rotatedFiles = entries
        .filter((name) => /^audit-log\.history\..+\.jsonl$/.test(name))
        .sort();
      while (rotatedFiles.length > maxRotatedFiles) {
        const oldest = rotatedFiles.shift();
        await fsp.unlink(path.join(dirPath, oldest)).catch(() => {});
      }
      lastSeq = 0;
      lastChainHash = GENESIS_HASH;
      return true;
    } catch (err) {
      console.warn('[AUDIT-LOG] Advertencia rotando historial:', err?.message || err);
      return false;
    }
  };

  const persistEvent = async (event) => {
    await fsp.mkdir(dirPath, { recursive: true });
    await rotateHistoryIfNeeded();
    const seq = lastSeq + 1;
    const prevHash = lastChainHash;
    const canonicalPayload = {
      seq,
      prev_hash: prevHash,
      event_id: event.event_id,
      timestamp: event.timestamp,
      actor: event.actor,
      ip: event.ip,
      action: event.action,
      resource_id: event.resource_id,
      summary: event.summary,
      result: event.result
    };
    const entryHash = computeEntryHash(prevHash, canonicalPayload);
    const chainedEvent = { ...canonicalPayload, entry_hash: entryHash };
    lastSeq = seq;
    lastChainHash = entryHash;

    // 1. Append histórico completo encadenado por SHA-256 (NDJSON)
    await fsp.appendFile(historyPath, `${JSON.stringify(chainedEvent)}\n`, 'utf8');
    // 2. Snapshot liviano JSON válido en audit-log.json (escritura atómica)
    const tmpPath = `${filePath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    await fsp.writeFile(tmpPath, JSON.stringify(recentEvents, null, 2), 'utf8');
    await fsp.rename(tmpPath, filePath);
  };

  /**
   * Registra un evento crítico de auditoría (nunca guarda secretos).
   */
  const record = ({ actor = 'admin', ip = 'unknown', action, resource_id = null, summary = '', result = 'OK' } = {}) => {
    const normalizedResult = ['OK', 'CONFLICT', 'ERROR', 'DENIED'].includes(String(result || '').toUpperCase())
      ? String(result).toUpperCase()
      : 'OK';

    const event = {
      event_id: `evt_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`,
      timestamp: new Date().toISOString(),
      actor: redactSecrets(actor).slice(0, 128) || 'admin',
      ip: redactSecrets(ip).slice(0, 64) || 'unknown',
      action: String(action || 'UNKNOWN_ACTION').trim().toUpperCase().slice(0, 64),
      resource_id: resource_id !== null && resource_id !== undefined && String(resource_id).trim() !== ''
        ? redactSecrets(resource_id).slice(0, 128)
        : null,
      summary: redactSecrets(summary).slice(0, 500),
      result: normalizedResult
    };

    recentEvents.push(event);
    if (recentEvents.length > maxRecentStored) {
      recentEvents = recentEvents.slice(-maxRecentStored);
    }

    writeQueue = writeQueue
      .then(() => persistEvent(event))
      .catch((err) => {
        console.warn('[AUDIT-LOG] Error persistiendo evento en disco:', err?.message || err);
      });

    return event;
  };

  /**
   * Retorna los últimos `limit` eventos críticos (más recientes primero).
   */
  const getRecent = (limit = 100) => {
    const n = Math.min(maxRecentStored, Math.max(1, Number(limit) || 100));
    return recentEvents.slice(-n).reverse();
  };

  const flush = () => writeQueue;

  const verifyHistoryChain = (targetHistoryPath = historyPath) => {
    if (!fs.existsSync(targetHistoryPath)) {
      return { valid: true, count: 0 };
    }
    const rawLines = fs.readFileSync(targetHistoryPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    let expectedPrev = GENESIS_HASH;
    for (let idx = 0; idx < rawLines.length; idx++) {
      let item;
      try {
        item = JSON.parse(rawLines[idx]);
      } catch {
        return { valid: false, count: idx, brokenAtSeq: idx + 1, reason: 'JSON_INVALIDO' };
      }
      if (item.seq !== idx + 1 || item.prev_hash !== expectedPrev) {
        return { valid: false, count: idx, brokenAtSeq: idx + 1, reason: 'ENCADENAMIENTO_ROTO' };
      }
      const { entry_hash: storedHash, ...canonical } = item;
      const expectedHash = computeEntryHash(expectedPrev, canonical);
      if (storedHash !== expectedHash) {
        return { valid: false, count: idx, brokenAtSeq: idx + 1, reason: 'HASH_ALTERADO' };
      }
      expectedPrev = storedHash;
    }
    return { valid: true, count: rawLines.length, headHash: expectedPrev };
  };

  /**
   * Envía una alerta forense a Telegram de manera no bloqueante y tolerante a fallos.
   * Si no hay token o falla Telegram, registra warning sin romper la operación.
   */
  const sendTelegramForensicAlert = async (text) => {
    const token = tgBotToken();
    const chatId = tgChatId();
    if (!token || !chatId) {
      return { ok: false, skipped: 'NOT_CONFIGURED' };
    }

    const safeText = redactSecrets(text, { preserveNewlines: true });
    const httpFetch = fetcher || global.fetch;

    try {
      const threadId = tgThreadId();
      const payload = {
        chat_id: chatId,
        text: safeText,
        disable_web_page_preview: true
      };
      if (threadId !== null) {
        payload.message_thread_id = threadId;
      }

      const res = await httpFetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(6000)
      });

      if (!res.ok) {
        console.warn(`[AUDIT-TELEGRAM] Alerta forense rechazada por Telegram (HTTP ${res.status}).`);
        return { ok: false, status: res.status };
      }
      return { ok: true, status: res.status };
    } catch (err) {
      console.warn('[AUDIT-TELEGRAM] Error enviando alerta forense:', redactSecrets(err?.message || 'network_error'));
      return { ok: false, error: 'TELEGRAM_SEND_FAILED' };
    }
  };

  return {
    filePath,
    historyPath,
    record,
    getRecent,
    flush,
    verifyHistoryChain,
    sendTelegramForensicAlert
  };
}

module.exports = {
  createAuditLog,
  redactSecrets,
  resolveAuditLogPath
};
