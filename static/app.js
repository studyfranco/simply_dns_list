'use strict';

// ── Pure-JS SHA-256 / HMAC-SHA256 fallback for plain-HTTP LAN contexts ──────
const PureCrypto = (() => {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha256(bytes) {
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

    const bitLen = bytes.length * 8;
    const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 4, bitLen >>> 0, false);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);

    const w = new Uint32Array(64);
    for (let offset = 0; offset < padded.length; offset += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => odv.setUint32(idx * 4, v >>> 0, false));
    return out;
  }

  function hmacSha256(keyBytes, messageBytes) {
    const blockSize = 64;
    let key = keyBytes;
    if (key.length > blockSize) key = sha256(key);
    const padded = new Uint8Array(blockSize);
    padded.set(key);
    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i++) {
      ipad[i] = padded[i] ^ 0x36;
      opad[i] = padded[i] ^ 0x5c;
    }
    const innerInput = new Uint8Array(blockSize + messageBytes.length);
    innerInput.set(ipad, 0);
    innerInput.set(messageBytes, blockSize);
    const inner = sha256(innerInput);

    const outerInput = new Uint8Array(blockSize + inner.length);
    outerInput.set(opad, 0);
    outerInput.set(inner, blockSize);
    return sha256(outerInput);
  }

  return { sha256, hmacSha256 };
})();

function toHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function textToBytes(str) {
  return new TextEncoder().encode(str);
}

async function hmacSign(secret, method, target, timestamp, body) {
  const message = `${method}\n${target}\n${timestamp}\n${body}`;
  const secretBytes = textToBytes(secret);
  const messageBytes = textToBytes(message);

  if (window.isSecureContext && window.crypto && window.crypto.subtle) {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      secretBytes,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', cryptoKey, messageBytes);
    return 'sha256=' + toHex(new Uint8Array(signature));
  }
  return 'sha256=' + toHex(PureCrypto.hmacSha256(secretBytes, messageBytes));
}

// ── Reverse-Proxy Subpath Resolution ────────────────────────────────────────
function normalizeBasePath(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return '';
  let clean = '/' + trimmed.replace(/^\/+/, '').replace(/\/+$/, '');
  if (clean === '/' || clean === '/api') return '';
  if (clean.endsWith('/api')) clean = clean.slice(0, -4);
  return clean === '/' ? '' : clean;
}

function deriveRequestBase() {
  const path = window.location.pathname;
  const dir = path.slice(0, path.lastIndexOf('/') + 1) || '/';
  return dir === '/' ? '' : dir.replace(/\/+$/, '');
}

const REQUEST_BASE = deriveRequestBase();

function requestBase() {
  return REQUEST_BASE;
}

const Session = {
  get apiKey() { return sessionStorage.getItem('sdl_api_key') || ''; },
  get signingSecret() { return sessionStorage.getItem('sdl_signing_secret') || ''; },
  get apiBaseOverride() { return localStorage.getItem('sdl_api_base') || ''; },
  set(apiKey, signingSecret) {
    sessionStorage.setItem('sdl_api_key', apiKey);
    sessionStorage.setItem('sdl_signing_secret', signingSecret);
  },
  setApiBaseOverride(raw) {
    const normalized = normalizeBasePath(raw);
    if (normalized) localStorage.setItem('sdl_api_base', normalized);
    else localStorage.removeItem('sdl_api_base');
  },
  clear() {
    sessionStorage.removeItem('sdl_api_key');
    sessionStorage.removeItem('sdl_signing_secret');
  },
  isSet() { return Boolean(this.apiKey && this.signingSecret); },
};

const REPLAY_TS_STORAGE = 'sdl_sig_timestamps';
const REPLAY_TS_TTL_SEC = 610;
const _sigTimestamps = new Map();
let _serverClockOffsetSec = 0;

function loadPersistedSigTimestamps() {
  try {
    const raw = sessionStorage.getItem(REPLAY_TS_STORAGE);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return;
    const cutoff = Math.floor(Date.now() / 1000) - REPLAY_TS_TTL_SEC;
    for (const entry of parsed) {
      if (Array.isArray(entry) && typeof entry[0] === 'string' && Number.isFinite(entry[1]) && entry[1] >= cutoff) {
        _sigTimestamps.set(entry[0], Math.trunc(entry[1]));
      }
    }
  } catch {
    // Ignore storage parse/access errors
  }
}

function persistSigTimestamps() {
  try {
    const cutoff = Math.floor(Date.now() / 1000) + _serverClockOffsetSec - REPLAY_TS_TTL_SEC;
    const entries = [];
    for (const [k, v] of _sigTimestamps.entries()) {
      if (v >= cutoff) entries.push([k, v]);
    }
    sessionStorage.setItem(REPLAY_TS_STORAGE, JSON.stringify(entries.slice(-256)));
  } catch {
    // Ignore storage quota/access errors
  }
}

function syncServerClockOffset(response) {
  const dateHeader = response && response.headers ? response.headers.get('date') : null;
  if (!dateHeader) return;
  const parsedMs = Date.parse(dateHeader);
  if (!Number.isFinite(parsedMs)) return;
  const localSec = Math.floor(Date.now() / 1000);
  const serverSec = Math.floor(parsedMs / 1000);
  const delta = serverSec - localSec;
  _serverClockOffsetSec = Math.abs(delta) > 5 ? delta : 0;
}

loadPersistedSigTimestamps();

async function apiCall(method, path, bodyObj, isRetry = false) {
  const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
  const signingBase = Session.apiBaseOverride;
  const signTarget = `${signingBase}${path}`;

  let nowSec = Math.floor(Date.now() / 1000) + _serverClockOffsetSec;
  const sigKey = `${Session.apiKey}\n${method}\n${signTarget}\n${body}`;
  const prevSec = _sigTimestamps.get(sigKey) || 0;
  if (nowSec <= prevSec) {
    nowSec = prevSec + 1;
  }
  _sigTimestamps.delete(sigKey);
  _sigTimestamps.set(sigKey, nowSec);
  if (_sigTimestamps.size > 256) {
    const oldest = _sigTimestamps.keys().next().value;
    _sigTimestamps.delete(oldest);
  }
  persistSigTimestamps();

  const timestamp = String(nowSec);
  const signature = await hmacSign(Session.signingSecret, method, signTarget, timestamp, body);
  const requestUrl = `${REQUEST_BASE}${path}`.replace(/\/{2,}/g, '/');

  const headers = {
    'X-API-Key': Session.apiKey,
    'X-Timestamp': timestamp,
    'X-Signature-256': signature,
  };
  if (bodyObj !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(requestUrl, {
    method,
    headers,
    body: bodyObj !== undefined ? body : undefined,
  });
  syncServerClockOffset(response);

  if (response.status === 204) return null;
  const text = await response.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }

  if (!response.ok) {
    const errMsg = (json && json.error) || `HTTP ${response.status}`;
    const isTimestampErr = errMsg.includes('timestamp');
    const isReplayErr = (method === 'GET' || method === 'HEAD') && errMsg.includes('already been used');
    if (response.status === 401 && !isRetry && (isTimestampErr || isReplayErr)) {
      if (isTimestampErr) {
        const serverNowApprox = Math.floor(Date.now() / 1000) + _serverClockOffsetSec;
        for (const [k, v] of _sigTimestamps.entries()) {
          if (Math.abs(serverNowApprox - v) > 250) {
            _sigTimestamps.delete(k);
          }
        }
        _sigTimestamps.delete(sigKey);
        persistSigTimestamps();
      }
      await new Promise((resolve) => setTimeout(resolve, 1100));
      return apiCall(method, path, bodyObj, true);
    }
    const err = new Error(errMsg);
    err.status = response.status;
    err.body = json;
    throw err;
  }
  return json;
}

// ── DOM & Formatting Helpers ────────────────────────────────────────────────
const el = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function showError(id, message) {
  const box = el(id);
  if (!box) return;
  box.textContent = message;
  box.classList.remove('hidden');
}

function hideError(id) {
  const box = el(id);
  if (box) box.classList.add('hidden');
}

function showToast(message, kind = 'success') {
  const container = el('toast-container');
  if (!container) return;
  while (container.children.length >= 5) {
    container.firstElementChild.remove();
  }
  const node = document.createElement('div');
  const isError = kind === 'error';
  node.className = `toast toast-${isError ? 'error' : 'success'}`;
  node.setAttribute('role', isError ? 'alert' : 'status');
  node.textContent = message;
  let dismissed = false;
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    node.classList.remove('visible');
    setTimeout(() => node.remove(), 280);
  };
  node.addEventListener('click', dismiss);
  container.appendChild(node);
  requestAnimationFrame(() => requestAnimationFrame(() => node.classList.add('visible')));
  setTimeout(dismiss, 3800);
}

function copyViaFallbackTextarea(text) {
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.classList.add('clipboard-fallback');
  document.body.appendChild(area);
  area.focus();
  area.select();
  const ok = document.execCommand('copy');
  area.remove();
  if (!ok) throw new Error('execCommand copy failed');
}

async function copyText(text, triggerBtn) {
  if (!text) return;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        copyViaFallbackTextarea(text);
      }
    } else {
      copyViaFallbackTextarea(text);
    }
    if (triggerBtn) {
      const prev = triggerBtn.textContent;
      triggerBtn.textContent = 'Copied!';
      setTimeout(() => { triggerBtn.textContent = prev; }, 1400);
    }
    showToast('Copied to clipboard', 'success');
  } catch {
    showToast('Clipboard copy failed — select and copy manually', 'error');
  }
}

function formatNumber(n) {
  const num = Number(n || 0);
  return Number.isFinite(num) ? num.toLocaleString('en-US') : '0';
}

function formatTimestamp(raw) {
  if (!raw) return '—';
  const hasTz = /[zZ]|[+-]\d{2}:?\d{2}$/.test(raw);
  const d = new Date(hasTz ? raw : `${raw}Z`);
  if (Number.isNaN(d.getTime())) return String(raw);
  return d.toLocaleString('en-GB');
}

function formatIntervalBadge(seconds) {
  const val = Number(seconds || 0);
  if (!val || val <= 0) return '<span class="badge badge-muted">Manual</span>';
  const presets = [
    [86400, '24h'],
    [43200, '12h'],
    [14400, '4h'],
    [3600, '1h'],
    [900, '15m'],
  ];
  for (const [sec, label] of presets) {
    if (val === sec) {
      return `<span class="badge badge-info" title="${val} seconds">${label}</span>`;
    }
  }
  if (val % 3600 === 0) {
    return `<span class="badge badge-info" title="${val} seconds">${val / 3600}h (${val}s)</span>`;
  }
  if (val % 60 === 0) {
    return `<span class="badge badge-info" title="${val} seconds">${val / 60}m (${val}s)</span>`;
  }
  return `<span class="badge badge-info">${val}s</span>`;
}

function renderSyncStatusBadge(status) {
  if (!status) return '<span class="badge badge-muted">PENDING</span>';
  const upper = String(status).toUpperCase();
  if (upper === 'SUCCESS') return '<span class="badge badge-status-success">SUCCESS</span>';
  if (upper === 'DEGRADED') return '<span class="badge badge-status-degraded">DEGRADED</span>';
  if (upper === 'FAILED') return '<span class="badge badge-status-failed">FAILED</span>';
  if (upper === 'NOT_MODIFIED') return '<span class="badge badge-status-not-modified">NOT_MODIFIED</span>';
  return `<span class="badge badge-muted">${escapeHtml(upper)}</span>`;
}

function getAuditBadgeClass(action) {
  const upper = String(action || '').toUpperCase();
  if (/CREATE|ADD|GRANT/.test(upper)) return 'badge-action-create';
  if (/DELETE|REVOKE/.test(upper)) return 'badge-action-delete';
  if (/UPDATE|ROTATE|REASSIGN/.test(upper)) return 'badge-action-update';
  if (/REFRESH|VIEW/.test(upper)) return 'badge-action-execute';
  return 'badge-scope';
}

function buildTaggedFeedUrl(endpointId, formatTag) {
  const tokenSecret = issuedFeedTokens.get(endpointId);
  if (!tokenSecret) return '';
  const extension = OUTPUT_FORMATS.find(({ tag }) => tag === formatTag)?.extension || 'txt';
  return `${window.location.origin}${requestBase()}/feed/v1/${encodeURIComponent(tokenSecret)}/${encodeURIComponent(formatTag)}/list.${extension}`;
}

function supportsCompanionUrls(formatTag) {
  return formatTag === 'onlydomains' || formatTag === 'wildcard';
}

function buildExceptionsFeedUrl(endpointId, formatTag) {
  const tokenSecret = issuedFeedTokens.get(endpointId);
  if (!tokenSecret || !supportsCompanionUrls(formatTag)) return '';
  return `${window.location.origin}${requestBase()}/feed/v1/${encodeURIComponent(tokenSecret)}/${encodeURIComponent(formatTag)}/exceptions.txt`;
}

function buildStandaloneFeedUrl(endpointId, formatTag) {
  const tokenSecret = issuedFeedTokens.get(endpointId);
  if (!tokenSecret || !supportsCompanionUrls(formatTag)) return '';
  return `${window.location.origin}${requestBase()}/feed/v1/${encodeURIComponent(tokenSecret)}/${encodeURIComponent(formatTag)}/list.txt?mode=standalone`;
}

const OUTPUT_FORMATS = [
  { tag: 'onlydomains', label: 'onlydomains — OPNsense DNSBL' },
  { tag: 'wildcard', label: 'wildcard — *.ads.example.com' },
  { tag: 'adblock', label: 'adblock — ||ads.example.com^' },
  { tag: 'dnsmasq', label: 'dnsmasq — local=/domain/' },
  { tag: 'rpz', label: 'rpz — BIND RPZ' },
  { tag: 'hosts', label: 'hosts — 0.0.0.0 domain' },
  { tag: 'unbound', label: 'unbound — local-zone' },
  { tag: 'controld', label: 'controld — Control D Folder JSON', extension: 'json' },
  { tag: 'squid', label: 'squid — OPNsense Squid ACL', extension: 'acl' },
  { tag: 'squiddot', label: 'squiddot — Squid leading-dot ACL', extension: 'acl' },
  { tag: 'squidguard', label: 'squidguard — SquidGuard category archive', extension: 'tar.gz' },
];

const PRESET_SECONDS = new Set(['900', '3600', '14400', '43200', '86400']);

// ── Application State ───────────────────────────────────────────────────────
let me = null;
let groupsCache = [];
let selectedGroupId = null;
let selectedGroupDetail = null;

let exclusionsCache = [];
let editingExclusionGroup = null;
let selectedExclusionId = null;
let selectedExclusionEntries = [];
let selectedExclusionSources = [];

let endpointsCache = [];
const issuedFeedTokens = new Map();
let keysCache = [];

let previewEndpointTarget = null;
let revealedApiKeyRaw = '';
let revealedSecretRaw = '';

const PAGE_SIZE = 50;
let syncOffset = 0;
let syncHasMore = false;
let auditOffset = 0;
let auditHasMore = false;

// ── RBAC Helpers ────────────────────────────────────────────────────────────
function canManageGroupSources(groupId) {
  if (!me) return false;
  if (me.is_master) return true;
  return (me.permissions || []).some((p) => p.list_group_id === groupId && p.can_manage_sources);
}

function canExportGroup(groupId) {
  if (!me) return false;
  if (me.is_master) return true;
  return (me.permissions || []).some((p) => p.list_group_id === groupId && p.can_export);
}

// ── Authentication & Navigation ─────────────────────────────────────────────
function renderIdentity() {
  if (!me) return;
  const pill = el('identity-pill');
  const tierEl = el('identity-pill-tier');
  const nameEl = el('identity-pill-name');

  const isMaster = Boolean(me.is_master);
  pill.className = isMaster ? 'identity-pill identity-pill-master' : 'identity-pill';
  tierEl.textContent = isMaster ? 'Master' : 'Daughter';
  nameEl.textContent = `${me.name} (${me.prefix}…)`;
  pill.title = isMaster
    ? `Master key: ${me.name} (${me.prefix}…)`
    : `Daughter key: ${me.name} (${me.prefix}…) — ${(me.permissions || []).length} group grant(s)`;

  el('keys-tab-btn').classList.toggle('hidden', !isMaster);
  el('audit-tab-btn').classList.toggle('hidden', !isMaster);
  el('btn-open-create-group').classList.toggle('hidden', !isMaster);
  el('btn-open-create-exclusion').classList.toggle('hidden', !isMaster);
  el('btn-open-bulk-domains').classList.toggle('hidden', !isMaster);
}

const TAB_PANELS = {
  groups: () => el('tab-groups'),
  exclusions: () => el('tab-exclusions'),
  endpoints: () => el('tab-endpoints'),
  'sync-logs': () => el('tab-sync-logs'),
  keys: () => el('tab-keys'),
  'audit-logs': () => el('tab-audit-logs'),
};

function activateTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => panel.classList.remove('active'));
  const getter = TAB_PANELS[tabName];
  const targetPanel = getter ? getter() : null;
  if (targetPanel) targetPanel.classList.add('active');
}

async function loadActiveTabData(tabName) {
  if (tabName === 'groups') {
    await loadGroups();
  } else if (tabName === 'exclusions') {
    await loadExclusions();
  } else if (tabName === 'endpoints') {
    await Promise.all([loadGroupsQuiet(), loadExclusionsQuiet(), loadEndpoints()]);
    if (me && me.is_master) await loadKeysQuiet();
  } else if (tabName === 'sync-logs') {
    await loadGroupsQuiet();
    populateSyncGroupFilter();
    await loadSyncLogs();
  } else if (tabName === 'keys' && me && me.is_master) {
    await Promise.all([loadGroupsQuiet(), loadKeys(), loadSettings()]);
  } else if (tabName === 'audit-logs' && me && me.is_master) {
    await loadAuditLogs();
  }
}

let loginInFlight = false;

async function tryLogin(apiKey, signingSecret) {
  if (loginInFlight) return;
  if (!apiKey || !signingSecret) {
    Session.clear();
    me = null;
    showError('login-error', 'Enter both API Key and Signing Secret.');
    return;
  }

  loginInFlight = true;
  const submitBtn = el('login-form').querySelector('button[type="submit"]');
  if (submitBtn) submitBtn.disabled = true;
  Session.set(apiKey, signingSecret);
  hideError('login-error');

  try {
    me = await apiCall('GET', '/api/auth/me');
  } catch (err) {
    Session.clear();
    me = null;
    showError('login-error', `Authentication failed: ${err.message}`);
    if (submitBtn) submitBtn.disabled = false;
    loginInFlight = false;
    return;
  }

  try {
    el('login-screen').classList.add('hidden');
    el('login-screen').setAttribute('aria-hidden', 'true');
    el('dashboard-container').classList.remove('hidden');
    el('dashboard-container').removeAttribute('aria-hidden');
    renderIdentity();
    activateTab('groups');
    const results = await Promise.allSettled([
      loadGroups(),
      loadExclusions(),
      loadEndpoints(),
      me.is_master ? loadKeys() : Promise.resolve(),
      me.is_master ? loadSettings() : Promise.resolve(),
    ]);
    populateSyncGroupFilter();
    const failed = results.find((r) => r.status === 'rejected');
    if (failed) {
      showToast(`Partial dashboard load error: ${failed.reason?.message || 'request failed'}`, 'error');
    }
  } finally {
    if (submitBtn) submitBtn.disabled = false;
    loginInFlight = false;
  }
}

function logout() {
  Session.clear();
  me = null;
  groupsCache = [];
  selectedGroupId = null;
  selectedGroupDetail = null;
  exclusionsCache = [];
  editingExclusionGroup = null;
  selectedExclusionId = null;
  selectedExclusionEntries = [];
  selectedExclusionSources = [];
  endpointsCache = [];
  issuedFeedTokens.clear();
  keysCache = [];
  previewEndpointTarget = null;
  syncOffset = 0;
  syncHasMore = false;
  auditOffset = 0;
  auditHasMore = false;

  closeAllModals();
  el('selected-group-card').classList.add('hidden');
  el('selected-exclusion-sources-card').classList.add('hidden');
  el('selected-exclusion-card').classList.add('hidden');
  el('groups-body').innerHTML = '';
  el('sources-body').innerHTML = '';
  el('exclusions-body').innerHTML = '';
  el('exclusion-sources-body').innerHTML = '';
  el('exclusion-entries-body').innerHTML = '';
  el('endpoints-body').innerHTML = '';
  el('sync-logs-body').innerHTML = '';
  el('keys-body').innerHTML = '';
  el('settings-grid').innerHTML = '';
  el('audit-logs-body').innerHTML = '';

  el('dashboard-container').classList.add('hidden');
  el('dashboard-container').setAttribute('aria-hidden', 'true');
  el('login-screen').classList.remove('hidden');
  el('login-screen').removeAttribute('aria-hidden');
  el('login-api-key').value = '';
  el('login-signing-secret').value = '';
  hideError('login-error');
  activateTab('groups');
}

// ── 1. Source Groups & List Sources ─────────────────────────────────────────
async function loadGroupsQuiet() {
  try {
    groupsCache = await apiCall('GET', '/api/groups');
  } catch {
    // Keep last cached list if transient failure
  }
}

async function loadGroups() {
  groupsCache = await apiCall('GET', '/api/groups');
  renderGroupsSummaryAndTable();

  if (groupsCache.length === 0) {
    selectedGroupId = null;
    selectedGroupDetail = null;
    el('selected-group-card').classList.add('hidden');
    return;
  }

  if (!selectedGroupId || !groupsCache.some((g) => g.id === selectedGroupId)) {
    selectedGroupId = groupsCache[0].id;
  }
  await loadSelectedGroupDetail(selectedGroupId);
}

function renderGroupsSummaryAndTable() {
  let activeSources = 0;
  let totalSources = 0;
  let exactSum = 0;
  let wildcardSum = 0;

  for (const g of groupsCache) {
    activeSources += Number(g.active_source_count || 0);
    totalSources += Number(g.source_count || 0);
    exactSum += Number(g.cached_exact_count || 0);
    wildcardSum += Number(g.cached_wildcard_count || 0);
  }

  el('stat-groups-count').textContent = formatNumber(groupsCache.length);
  el('stat-sources-count').textContent = `${formatNumber(activeSources)} / ${formatNumber(totalSources)}`;
  el('stat-exact-count').textContent = formatNumber(exactSum);
  el('stat-wildcard-count').textContent = formatNumber(wildcardSum);

  const tbody = el('groups-body');
  tbody.innerHTML = '';
  if (groupsCache.length === 0) {
    const msg = me && me.is_master
      ? 'No source groups defined yet — click "+ Create Group" above to add your first DNS list group.'
      : 'No source groups have been granted to your API key yet.';
    tbody.innerHTML = `<tr><td colspan="9" class="table-empty">${escapeHtml(msg)}</td></tr>`;
    return;
  }

  for (const g of groupsCache) {
    const isSelected = g.id === selectedGroupId;
    const mayManage = canManageGroupSources(g.id);
    const tr = document.createElement('tr');
    if (isSelected) tr.classList.add('row-selected');

    const statusBadge = g.is_active
      ? '<span class="badge badge-status-success">Active</span>'
      : '<span class="badge badge-muted">Disabled</span>';

    const lastStr = g.last_refreshed_at ? formatTimestamp(g.last_refreshed_at) : 'Never';
    const nextStr = g.next_refresh_at ? formatTimestamp(g.next_refresh_at) : '—';

    const actionButtons = [
      `<button type="button" class="btn btn-sm ${isSelected ? 'btn-highlight' : 'btn-secondary'}" data-select-group="${g.id}">${isSelected ? 'Viewing' : 'Sources'}</button>`,
      mayManage ? `<button type="button" class="btn btn-secondary btn-sm" data-refresh-group="${g.id}">Refresh Now</button>` : '',
      mayManage ? `<button type="button" class="btn btn-secondary btn-sm" data-add-source="${g.id}">+ Add Source</button>` : '',
      me && me.is_master ? `<button type="button" class="btn btn-secondary btn-sm" data-edit-group="${g.id}">Edit</button>` : '',
      me && me.is_master ? `<button type="button" class="btn btn-danger btn-sm" data-delete-group="${g.id}">Delete</button>` : '',
    ].filter(Boolean).join('');

    tr.innerHTML = `
      <td>
        <strong class="cell-truncate" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</strong>
        ${g.description ? `<span class="cell-sub" title="${escapeHtml(g.description)}">${escapeHtml(g.description)}</span>` : ''}
      </td>
      <td>${formatIntervalBadge(g.refresh_interval_seconds)}</td>
      <td>${statusBadge}</td>
      <td class="font-mono">${formatNumber(g.cached_exact_count)}</td>
      <td class="font-mono">${formatNumber(g.cached_wildcard_count)}</td>
      <td class="font-mono"><strong>${formatNumber(g.cached_total_count)}</strong></td>
      <td class="font-mono">${formatNumber(g.active_source_count)} / ${formatNumber(g.source_count)}</td>
      <td class="text-sm">
        <div>Last: <span class="text-muted">${escapeHtml(lastStr)}</span></div>
        <div>Next: <span class="text-muted">${escapeHtml(nextStr)}</span></div>
      </td>
      <td class="row-actions"><div class="row-actions-group">${actionButtons}</div></td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-select-group]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      selectedGroupId = btn.dataset.selectGroup;
      renderGroupsSummaryAndTable();
      await loadSelectedGroupDetail(selectedGroupId);
    });
  });

  tbody.querySelectorAll('[data-refresh-group]').forEach((btn) => {
    btn.addEventListener('click', () => triggerGroupRefresh(btn.dataset.refreshGroup, btn));
  });

  tbody.querySelectorAll('[data-add-source]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      selectedGroupId = btn.dataset.addSource;
      renderGroupsSummaryAndTable();
      await loadSelectedGroupDetail(selectedGroupId);
      openSourceModal(selectedGroupId, null, false);
    });
  });

  tbody.querySelectorAll('[data-edit-group]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = groupsCache.find((g) => g.id === btn.dataset.editGroup);
      if (target) openGroupModal(target);
    });
  });

  tbody.querySelectorAll('[data-delete-group]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = groupsCache.find((g) => g.id === btn.dataset.deleteGroup);
      if (!target) return;
      if (!confirm(`Delete source group "${target.name}" and all of its child sources?`)) return;
      try {
        await apiCall('DELETE', `/api/groups/${target.id}`);
        showToast(`Deleted group "${target.name}"`, 'success');
        if (selectedGroupId === target.id) selectedGroupId = null;
        await Promise.all([loadGroups(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

async function loadSelectedGroupDetail(groupId) {
  if (!groupId) {
    el('selected-group-card').classList.add('hidden');
    return;
  }
  try {
    const detail = await apiCall('GET', `/api/groups/${groupId}`);
    if (selectedGroupId !== groupId) return;
    selectedGroupDetail = detail;
    renderSelectedGroupSources();
  } catch (err) {
    showToast(`Failed to load group sources: ${err.message}`, 'error');
  }
}

function renderSelectedGroupSources() {
  const detail = selectedGroupDetail;
  if (!detail) {
    el('selected-group-card').classList.add('hidden');
    return;
  }
  el('selected-group-card').classList.remove('hidden');
  el('selected-group-title').textContent = `Sources in "${detail.name}"`;
  el('selected-group-meta').textContent =
    `${formatNumber(detail.cached_exact_count)} exact · ${formatNumber(detail.cached_wildcard_count)} wildcard · ${formatNumber(detail.cached_total_count)} deduplicated total`;

  const mayManage = canManageGroupSources(detail.id);
  el('btn-refresh-selected-group').classList.toggle('hidden', !mayManage);
  el('btn-open-add-source').classList.toggle('hidden', !mayManage);

  const tbody = el('sources-body');
  tbody.innerHTML = '';
  const sources = detail.sources || [];
  if (sources.length === 0) {
    const emptyMsg = mayManage
      ? 'No sources in this group yet — click "+ Add Source" above to add a remote feed or paste manual domains.'
      : 'No sources configured in this group.';
    tbody.innerHTML = `<tr><td colspan="10" class="table-empty">${escapeHtml(emptyMsg)}</td></tr>`;
    return;
  }

  for (const src of sources) {
    const tr = document.createElement('tr');
    const kindBadge = src.source_kind === 'MANUAL'
      ? '<span class="badge badge-muted">MANUAL</span>'
      : '<span class="badge badge-info">REMOTE_URL</span>';

    const manualLines = src.manual_content
      ? src.manual_content.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).length
      : 0;
    const summaryText = src.source_kind === 'MANUAL'
      ? `Inline manual list (${manualLines} non-empty line${manualLines === 1 ? '' : 's'})`
      : (src.has_source_url ? 'Remote URL configured' : '—');

    const detected = src.last_detected_format && src.last_detected_format !== src.parser_mode
      ? ` → ${src.last_detected_format}`
      : '';

    const activePill = src.is_active
      ? ''
      : ' <span class="badge badge-muted">Inactive</span>';

    const errSnippet = src.last_error
      ? `<span class="cell-error-hint" title="${escapeHtml(src.last_error)}">${escapeHtml(src.last_error)}</span>`
      : '';

    const actions = mayManage
      ? `<button type="button" class="btn btn-secondary btn-sm" data-refresh-source="${src.id}">Refresh</button>
         <button type="button" class="btn btn-highlight btn-sm" data-test-source="${src.id}">Test</button>
         <button type="button" class="btn btn-secondary btn-sm" data-edit-source="${src.id}">Edit</button>
         <button type="button" class="btn btn-danger btn-sm" data-delete-source="${src.id}">Delete</button>`
      : '<span class="text-muted text-sm">Read-only</span>';

    tr.innerHTML = `
      <td>
        <strong class="cell-truncate" title="${escapeHtml(src.name)}">${escapeHtml(src.name)}</strong>${activePill}
      </td>
      <td>${kindBadge}</td>
      <td class="font-mono text-sm">
        <span class="cell-truncate" title="${escapeHtml(summaryText)}">${escapeHtml(summaryText)}</span>
      </td>
      <td class="font-mono text-sm">${escapeHtml(src.parser_mode)}${escapeHtml(detected)}</td>
      <td title="${src.last_error ? escapeHtml(src.last_error) : ''}">
        ${renderSyncStatusBadge(src.last_status)}
        ${errSnippet}
      </td>
      <td class="font-mono">${formatNumber(src.last_exact_count)}</td>
      <td class="font-mono">${formatNumber(src.last_wildcard_count)}</td>
      <td class="font-mono text-muted">${formatNumber(src.last_skipped_count)}</td>
      <td class="text-sm text-muted">${escapeHtml(formatTimestamp(src.last_synced_at))}</td>
      <td class="row-actions"><div class="row-actions-group">${actions}</div></td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-refresh-source]').forEach((btn) => {
    btn.addEventListener('click', () => triggerSourceRefresh(btn.dataset.refreshSource, btn));
  });
  tbody.querySelectorAll('[data-test-source]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = sources.find((s) => s.id === btn.dataset.testSource);
      if (target) openSourceModal(detail.id, target, true);
    });
  });
  tbody.querySelectorAll('[data-edit-source]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = sources.find((s) => s.id === btn.dataset.editSource);
      if (target) openSourceModal(detail.id, target, false);
    });
  });
  tbody.querySelectorAll('[data-delete-source]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = sources.find((s) => s.id === btn.dataset.deleteSource);
      if (!target) return;
      if (!confirm(`Delete source "${target.name}"?`)) return;
      try {
        await apiCall('DELETE', `/api/sources/${target.id}`);
        showToast(`Deleted source "${target.name}"`, 'success');
        await Promise.all([loadGroups(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

async function triggerGroupRefresh(groupId, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await apiCall('POST', `/api/groups/${groupId}/refresh`);
    showToast(
      `Group refresh ${res.status}: ${formatNumber(res.total_domains_count)} domains (${res.duration_ms} ms)`,
      res.status === 'FAILED' ? 'error' : 'success'
    );
    await Promise.all([loadGroups(), loadEndpoints()]);
  } catch (err) {
    showToast(`Refresh failed: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function triggerSourceRefresh(sourceId, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await apiCall('POST', `/api/sources/${sourceId}/refresh`);
    showToast(
      `Source ${res.status}: ${formatNumber(res.exact_domains_count)} exact, ${formatNumber(res.wildcard_domains_count)} wildcard (${res.duration_ms} ms)`,
      res.status === 'FAILED' ? 'error' : 'success'
    );
    await Promise.all([loadGroups(), loadEndpoints()]);
  } catch (err) {
    showToast(`Source refresh failed: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// Group Modal
function syncIntervalPresetToInput(presetEl, secondsEl) {
  if (presetEl.value !== 'custom') {
    secondsEl.value = presetEl.value;
  }
}

function syncIntervalInputToPreset(presetEl, secondsEl) {
  const val = String(secondsEl.value || '').trim();
  presetEl.value = PRESET_SECONDS.has(val) ? val : 'custom';
}

function openGroupModal(existing) {
  hideError('gm-error');
  el('gm-id').value = existing ? existing.id : '';
  el('group-modal-title').textContent = existing ? `Edit Source Group: ${existing.name}` : 'Create Source Group';
  el('gm-submit-btn').textContent = existing ? 'Save Changes' : 'Create Group';
  el('gm-name').value = existing ? existing.name : '';
  el('gm-description').value = existing ? (existing.description || '') : '';
  const interval = String(existing ? existing.refresh_interval_seconds : 3600);
  el('gm-interval-seconds').value = interval;
  el('gm-interval-preset').value = PRESET_SECONDS.has(interval) ? interval : 'custom';
  el('gm-active').checked = existing ? Boolean(existing.is_active) : true;
  el('group-modal').classList.remove('hidden');
}

function closeGroupModal() {
  el('group-modal').classList.add('hidden');
}

async function submitGroupForm(event) {
  event.preventDefault();
  hideError('gm-error');
  const id = el('gm-id').value;
  const interval = parseInt(el('gm-interval-seconds').value, 10);
  if (!Number.isFinite(interval) || interval < 60) {
    showError('gm-error', 'Refresh interval must be at least 60 seconds.');
    return;
  }

  try {
    if (id) {
      await apiCall('PUT', `/api/groups/${id}`, {
        name: el('gm-name').value.trim(),
        description: el('gm-description').value.trim(),
        refresh_interval_seconds: interval,
        is_active: el('gm-active').checked,
      });
      showToast('Source group updated', 'success');
    } else {
      const created = await apiCall('POST', '/api/groups', {
        name: el('gm-name').value.trim(),
        description: el('gm-description').value.trim() || null,
        refresh_interval_seconds: interval,
        is_active: el('gm-active').checked,
      });
      selectedGroupId = created.id;
      showToast(`Created group "${created.name}"`, 'success');
    }
    closeGroupModal();
    await Promise.all([loadGroups(), loadEndpoints()]);
    populateSyncGroupFilter();
  } catch (err) {
    showError('gm-error', err.message);
  }
}

// Source Modal + Dry-Run Test Fetch
function updateSourceKindVisibility() {
  const isManual = el('sm-kind').value === 'MANUAL';
  el('sm-url-group').classList.toggle('hidden', isManual);
  el('sm-ua-group').classList.toggle('hidden', isManual);
  el('sm-headers-group').classList.toggle('hidden', isManual);
  el('sm-clear-ua-group').classList.toggle('hidden', isManual || el('sm-clear-ua').disabled);
  el('sm-manual-group').classList.toggle('hidden', !isManual);
  el('btn-source-test-fetch').textContent = isManual ? 'Test Parse' : 'Test URL';
}

function updateSourceSampleViewMode() {
  const mode = el('sm-test-view-mode').value;
  el('sm-exact-box').classList.toggle('hidden', mode === 'wildcard');
  el('sm-wildcard-box').classList.toggle('hidden', mode === 'exact');
}

function openSourceModal(groupId, existing, autoRunTest = false) {
  hideError('sm-error');
  hideError('sm-test-error');
  el('sm-test-panel').classList.add('hidden');
  el('sm-group-id').value = groupId;
  el('sm-source-id').value = existing ? existing.id : '';
  el('source-modal-title').textContent = existing ? `Edit Source: ${existing.name}` : 'Add Source';
  el('sm-submit-btn').textContent = existing ? 'Save Source' : 'Add Source';

  el('sm-name').value = existing ? existing.name : '';
  el('sm-kind').value = existing ? existing.source_kind : 'REMOTE_URL';
  el('sm-url').value = '';
  el('sm-url').placeholder = existing?.has_source_url
    ? 'Leave blank to keep the configured URL' : 'https://feeds.example.org/blocklist.txt';
  el('sm-headers').value = '';
  el('sm-clear-ua').checked = false;
  el('sm-clear-ua').disabled = !existing?.has_user_agent;
  el('sm-manual-content').value = existing ? (existing.manual_content || '') : '';
  el('sm-parser-mode').value = existing ? (existing.parser_mode || 'AUTO') : 'AUTO';
  el('sm-parser-config').value = existing ? (existing.parser_config_json || '') : '';
  el('sm-user-agent').value = '';
  el('sm-user-agent').placeholder = existing?.has_user_agent ? 'Leave blank to keep saved value' : 'simply_dns_list/0.1';
  el('sm-active').checked = existing ? Boolean(existing.is_active) : true;
  el('sm-test-view-mode').value = 'both';
  updateSourceKindVisibility();
  updateSourceSampleViewMode();

  el('source-modal').classList.remove('hidden');
  if (autoRunTest && existing?.source_kind === 'MANUAL') runSourceTestFetch();
  if (autoRunTest && existing?.source_kind === 'REMOTE_URL') el('sm-url').focus();
}

function closeSourceModal() {
  el('source-modal').classList.add('hidden');
}

function sourceOutboundFields(isManual) {
  if (isManual) return {};
  const rawHeaders = el('sm-headers').value.trim();
  const userAgent = el('sm-user-agent').value.trim();
  const fields = {};
  if (rawHeaders) {
    let parsed;
    try {
      parsed = JSON.parse(rawHeaders);
    } catch {
      throw new Error('Outbound Headers must be a JSON object.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Outbound Headers must be a JSON object.');
    }
    fields.outbound_headers = parsed;
  }
  if (el('sm-clear-ua').checked) fields.user_agent = '';
  else if (userAgent) fields.user_agent = userAgent;
  return fields;
}

async function runSourceTestFetch() {
  hideError('sm-error');
  hideError('sm-test-error');
  const isManual = el('sm-kind').value === 'MANUAL';
  const urlVal = el('sm-url').value.trim();
  const manualVal = el('sm-manual-content').value;

  if (!isManual && !urlVal) {
    showError('sm-error', 'Enter a Remote Feed URL to test.');
    return;
  }
  if (isManual && !manualVal.trim()) {
    showError('sm-error', 'Paste at least one domain or rule to test parsing.');
    return;
  }

  const btn = el('btn-source-test-fetch');
  btn.disabled = true;
  const origLabel = btn.textContent;
  btn.textContent = 'Testing...';

  try {
    const payload = {
      source_url: isManual ? null : urlVal,
      manual_content: isManual ? manualVal : null,
      parser_mode: el('sm-parser-mode').value,
      parser_config_json: el('sm-parser-config').value.trim() || null,
      ...sourceOutboundFields(isManual),
    };
    const res = await apiCall('POST', '/api/sources/test-fetch', payload);
    el('sm-test-panel').classList.remove('hidden');
    el('sm-test-http').textContent = res.http_status != null ? `HTTP ${res.http_status}` : 'INLINE';
    el('sm-test-format').textContent = res.detected_format || '—';
    el('sm-test-exact').textContent = formatNumber(res.exact_domains_count);
    el('sm-test-wildcard').textContent = formatNumber(res.wildcard_domains_count);
    el('sm-test-skipped').textContent = formatNumber(res.skipped_lines_count);
    const breakdown = res.skip_breakdown;
    el('sm-test-breakdown').classList.toggle('hidden', !breakdown);
    if (breakdown) {
      el('sm-skip-ip').textContent = formatNumber(breakdown.ip_literals);
      el('sm-skip-local').textContent = formatNumber(breakdown.reserved_local);
      el('sm-skip-adblock').textContent = formatNumber(breakdown.scoped_adblock);
      el('sm-skip-controld').textContent = formatNumber(breakdown.inactive_controld);
      el('sm-skip-malformed').textContent = formatNumber(breakdown.malformed);
      el('sm-skip-suffix').textContent = formatNumber(breakdown.protected_suffixes);
      el('sm-skip-duplicates').textContent = formatNumber(breakdown.duplicates);
    }
    el('sm-test-duration').textContent = `${res.duration_ms} ms`;

    if (res.error) {
      showError('sm-test-error', res.error);
    } else {
      hideError('sm-test-error');
    }

    const exactList = el('sm-exact-sample-list');
    const exactSample = res.exact_sample || [];
    el('sm-exact-sample-count').textContent = `${exactSample.length} sample(s)`;
    exactList.innerHTML = exactSample.length
      ? exactSample.map((d) => `<li title="${escapeHtml(d)}">${escapeHtml(d)}</li>`).join('')
      : '<li class="text-muted">No exact domains in sample</li>';

    const wildList = el('sm-wildcard-sample-list');
    const wildSample = res.wildcard_sample || [];
    el('sm-wildcard-sample-count').textContent = `${wildSample.length} sample(s)`;
    wildList.innerHTML = wildSample.length
      ? wildSample.map((d) => `<li title="*.${escapeHtml(d)}">*.${escapeHtml(d)}</li>`).join('')
      : '<li class="text-muted">No wildcard domains in sample</li>';
  } catch (err) {
    showError('sm-error', err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = origLabel;
  }
}

async function submitSourceForm(event) {
  event.preventDefault();
  hideError('sm-error');
  const groupId = el('sm-group-id').value;
  const sourceId = el('sm-source-id').value;
  const kind = el('sm-kind').value;
  const isManual = kind === 'MANUAL';

  if (!sourceId && !isManual && !el('sm-url').value.trim()) {
    showError('sm-error', 'Enter a Remote Feed URL.');
    return;
  }

  try {
    if (sourceId) {
      await apiCall('PUT', `/api/sources/${sourceId}`, {
        name: el('sm-name').value.trim(),
        source_kind: kind,
        source_url: isManual ? null : el('sm-url').value.trim() || undefined,
        manual_content: isManual ? el('sm-manual-content').value : null,
        parser_mode: el('sm-parser-mode').value,
        parser_config_json: el('sm-parser-config').value.trim(),
        ...sourceOutboundFields(isManual),
        is_active: el('sm-active').checked,
      });
      showToast('Source updated', 'success');
    } else {
      const created = await apiCall('POST', `/api/groups/${groupId}/sources`, {
        name: el('sm-name').value.trim(),
        source_kind: kind,
        source_url: isManual ? null : el('sm-url').value.trim() || undefined,
        manual_content: isManual ? el('sm-manual-content').value : null,
        parser_mode: el('sm-parser-mode').value,
        parser_config_json: el('sm-parser-config').value.trim() || null,
        ...sourceOutboundFields(isManual),
        is_active: el('sm-active').checked,
      });
      showToast(`Added source "${created.name}"`, 'success');
    }
    closeSourceModal();
    await Promise.all([loadGroups(), loadEndpoints()]);
  } catch (err) {
    showError('sm-error', err.message);
  }
}

// ── 2. Exclusions (Allowlists / Whitelists) ─────────────────────────────────
async function loadExclusionsQuiet() {
  try {
    exclusionsCache = await apiCall('GET', '/api/exclusions');
  } catch {
    // Keep cached
  }
}

async function loadExclusions() {
  exclusionsCache = await apiCall('GET', '/api/exclusions');
  renderExclusionsTable();

  if (exclusionsCache.length === 0) {
    selectedExclusionId = null;
    selectedExclusionEntries = [];
    selectedExclusionSources = [];
    el('selected-exclusion-sources-card').classList.add('hidden');
    el('selected-exclusion-card').classList.add('hidden');
    return;
  }

  if (!selectedExclusionId || !exclusionsCache.some((x) => x.id === selectedExclusionId)) {
    selectedExclusionId = exclusionsCache[0].id;
  }
  await loadSelectedExclusionEntries(selectedExclusionId);
}

function renderExclusionsTable() {
  const tbody = el('exclusions-body');
  tbody.innerHTML = '';
  if (exclusionsCache.length === 0) {
    const msg = me && me.is_master
      ? 'No exclusion lists defined yet — click "+ Create Exclusion List" above to protect allowlisted domains.'
      : 'No exclusion lists configured.';
    tbody.innerHTML = `<tr><td colspan="8" class="table-empty">${escapeHtml(msg)}</td></tr>`;
    return;
  }

  for (const x of exclusionsCache) {
    const isSelected = x.id === selectedExclusionId;
    const tr = document.createElement('tr');
    if (isSelected) tr.classList.add('row-selected');

    const scopeBadge = x.is_global
      ? '<span class="badge badge-status-success" title="Applied to every Export Endpoint automatically">Global (All Endpoints)</span>'
      : '<span class="badge badge-muted" title="Applied when linked on an Export Endpoint">Per-Endpoint</span>';

    const sourceCount = x.source_count || 0;
    const activeSourceCount = x.active_source_count || 0;
    const hasRemote = Boolean(x.has_source_url || sourceCount > 0);
    let remoteInfo = '<span class="text-muted text-sm">Manual only</span>';
    if (sourceCount > 0) {
      const legacySuffix = x.has_source_url ? ' + legacy URL' : '';
      remoteInfo = `<span class="text-sm">${formatNumber(activeSourceCount)}/${formatNumber(sourceCount)} source${sourceCount === 1 ? '' : 's'}${legacySuffix}</span>`;
    } else if (x.has_source_url) {
      remoteInfo = '<span class="text-muted text-sm">Legacy remote URL</span>';
    }
    const statusCell = hasRemote
      ? `${renderSyncStatusBadge(x.last_status)}${x.last_error ? `<span class="cell-error-hint" title="${escapeHtml(x.last_error)}">${escapeHtml(x.last_error)}</span>` : ''}`
      : '<span class="badge badge-muted">MANUAL</span>';

    const actions = [
      `<button type="button" class="btn btn-sm ${isSelected ? 'btn-highlight' : 'btn-secondary'}" data-select-exclusion="${x.id}">${isSelected ? 'Viewing' : 'Inspect'}</button>`,
      me && me.is_master && hasRemote ? `<button type="button" class="btn btn-secondary btn-sm" data-refresh-exclusion="${x.id}">Refresh</button>` : '',
      me && me.is_master ? `<button type="button" class="btn btn-secondary btn-sm" data-bulk-add-exclusion="${x.id}">+ Domains</button>` : '',
      me && me.is_master ? `<button type="button" class="btn btn-secondary btn-sm" data-edit-exclusion="${x.id}">Edit</button>` : '',
      me && me.is_master ? `<button type="button" class="btn btn-danger btn-sm" data-delete-exclusion="${x.id}">Delete</button>` : '',
    ].filter(Boolean).join('');

    tr.innerHTML = `
      <td>
        <strong class="cell-truncate" title="${escapeHtml(x.name)}">${escapeHtml(x.name)}</strong>
        ${x.description ? `<span class="cell-sub" title="${escapeHtml(x.description)}">${escapeHtml(x.description)}</span>` : ''}
      </td>
      <td>${scopeBadge}</td>
      <td>${remoteInfo}</td>
      <td>${statusCell}</td>
      <td class="font-mono">${formatNumber(x.manual_entry_count)}</td>
      <td class="font-mono"><strong>${formatNumber(x.cached_count)}</strong></td>
      <td class="text-sm text-muted">${escapeHtml(formatTimestamp(x.last_synced_at))}</td>
      <td class="row-actions"><div class="row-actions-group">${actions}</div></td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-select-exclusion]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      selectedExclusionId = btn.dataset.selectExclusion;
      renderExclusionsTable();
      await loadSelectedExclusionEntries(selectedExclusionId);
    });
  });

  tbody.querySelectorAll('[data-refresh-exclusion]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const res = await apiCall('POST', `/api/exclusions/${btn.dataset.refreshExclusion}/refresh`);
        showToast(
          `Exclusion sync ${res.status}: ${formatNumber(res.total_domains_count)} remote domains (${res.duration_ms} ms)`,
          res.status === 'FAILED' ? 'error' : 'success'
        );
        await Promise.all([loadExclusions(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });

  tbody.querySelectorAll('[data-bulk-add-exclusion]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      selectedExclusionId = btn.dataset.bulkAddExclusion;
      renderExclusionsTable();
      await loadSelectedExclusionEntries(selectedExclusionId);
      openBulkDomainsModal(selectedExclusionId);
    });
  });

  tbody.querySelectorAll('[data-edit-exclusion]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = exclusionsCache.find((x) => x.id === btn.dataset.editExclusion);
      if (target) openExclusionModal(target);
    });
  });

  tbody.querySelectorAll('[data-delete-exclusion]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = exclusionsCache.find((x) => x.id === btn.dataset.deleteExclusion);
      if (!target) return;
      if (!confirm(`Delete exclusion list "${target.name}"?`)) return;
      try {
        await apiCall('DELETE', `/api/exclusions/${target.id}`);
        showToast(`Deleted exclusion list "${target.name}"`, 'success');
        if (selectedExclusionId === target.id) selectedExclusionId = null;
        await Promise.all([loadExclusions(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

async function loadSelectedExclusionEntries(exclusionId) {
  if (!exclusionId) {
    el('selected-exclusion-sources-card').classList.add('hidden');
    el('selected-exclusion-card').classList.add('hidden');
    return;
  }
  try {
    const detail = await apiCall('GET', `/api/exclusions/${exclusionId}`);
    if (selectedExclusionId !== exclusionId) return;
    selectedExclusionEntries = detail.entries || [];
    selectedExclusionSources = detail.sources || [];

    el('selected-exclusion-sources-card').classList.remove('hidden');
    el('selected-exclusion-sources-title').textContent = `Remote Allowlist Sources in "${detail.name}"`;
    const cadenceLabel = detail.refresh_interval_seconds
      ? `refresh every ${formatNumber(detail.refresh_interval_seconds)}s`
      : 'manual refresh';
    el('selected-exclusion-sources-meta').textContent =
      `${formatNumber(detail.source_count || 0)} remote source(s) (${formatNumber(detail.active_source_count || 0)} active) · ${cadenceLabel}`;
    const isMaster = Boolean(me && me.is_master);
    el('btn-open-add-exclusion-source').classList.toggle('hidden', !isMaster);
    el('btn-refresh-selected-exclusion').classList.toggle('hidden', !isMaster);
    el('btn-refresh-selected-exclusion').disabled = !detail.has_source_url && selectedExclusionSources.length === 0;
    renderExclusionSourcesTable();

    el('selected-exclusion-card').classList.remove('hidden');
    el('selected-exclusion-title').textContent = `Manual Entries in "${detail.name}"`;
    el('selected-exclusion-meta').textContent =
      `${detail.is_global ? 'Global allowlist' : 'Per-endpoint allowlist'} · ${formatNumber(detail.source_count || 0)} remote source(s) · ${formatNumber(detail.manual_entry_count)} manual · ${formatNumber(detail.cached_count)} total cached`;
    renderFilteredExclusionEntries();
  } catch (err) {
    showToast(`Failed to load exclusion entries: ${err.message}`, 'error');
  }
}

function renderExclusionSourcesTable() {
  const tbody = el('exclusion-sources-body');
  tbody.innerHTML = '';
  if (selectedExclusionSources.length === 0) {
    const msg = me && me.is_master
      ? 'No remote allowlist sources in this exclusion group yet — click "+ Add Remote Source" above.'
      : 'No remote allowlist sources configured in this exclusion group.';
    tbody.innerHTML = `<tr><td colspan="7" class="table-empty">${escapeHtml(msg)}</td></tr>`;
    return;
  }

  for (const src of selectedExclusionSources) {
    const tr = document.createElement('tr');
    const stateBadge = src.is_active
      ? '<span class="badge badge-status-success">Active</span>'
      : '<span class="badge badge-muted">Paused</span>';
    const emptyBadge = src.allow_empty
      ? ' <span class="badge badge-info">Allow empty</span>'
      : '';
    const authLabel = src.auth_header_name
      ? `${escapeHtml(src.auth_header_name)} (sealed)`
      : (src.has_auth_header ? 'Configured' : 'None');
    const statusCell = `${renderSyncStatusBadge(src.last_status)}${src.last_error ? `<span class="cell-error-hint" title="${escapeHtml(src.last_error)}">${escapeHtml(src.last_error)}</span>` : ''}`;

    const actions = me && me.is_master
      ? [
          `<button type="button" class="btn btn-secondary btn-sm" data-refresh-excl-source="${src.id}">Refresh</button>`,
          `<button type="button" class="btn btn-secondary btn-sm" data-edit-excl-source="${src.id}">Edit</button>`,
          `<button type="button" class="btn btn-danger btn-sm" data-delete-excl-source="${src.id}">Delete</button>`,
        ].join('')
      : '';

    tr.innerHTML = `
      <td>
        <div class="form-row-inline">
          <strong class="cell-truncate" title="${escapeHtml(src.name)}">${escapeHtml(src.name)}</strong>
          ${stateBadge}${emptyBadge}
        </div>
      </td>
      <td class="font-mono text-sm">${escapeHtml(src.parser_mode || 'AUTO')}</td>
      <td class="font-mono text-sm text-muted">${authLabel}</td>
      <td>${statusCell}</td>
      <td class="font-mono"><strong>${formatNumber(src.cached_count)}</strong></td>
      <td class="text-sm text-muted">${escapeHtml(formatTimestamp(src.last_synced_at))}</td>
      <td class="row-actions">${actions ? `<div class="row-actions-group">${actions}</div>` : ''}</td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-refresh-excl-source]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sourceId = btn.dataset.refreshExclSource;
      btn.disabled = true;
      try {
        const res = await apiCall('POST', `/api/exclusion-sources/${sourceId}/refresh`);
        showToast(
          `Exclusion source sync ${res.status}: ${formatNumber(res.total_domains_count)} domains (${res.duration_ms} ms)`,
          res.status === 'FAILED' ? 'error' : 'success'
        );
        await Promise.all([loadExclusions(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });

  tbody.querySelectorAll('[data-edit-excl-source]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = selectedExclusionSources.find((s) => s.id === btn.dataset.editExclSource);
      if (target) openExclusionSourceModal(selectedExclusionId, target);
    });
  });

  tbody.querySelectorAll('[data-delete-excl-source]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = selectedExclusionSources.find((s) => s.id === btn.dataset.deleteExclSource);
      if (!target) return;
      if (!confirm(`Delete remote exclusion source "${target.name}"?`)) return;
      try {
        await apiCall('DELETE', `/api/exclusion-sources/${target.id}`);
        showToast(`Deleted remote source "${target.name}"`, 'success');
        await Promise.all([loadExclusions(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

function openExclusionSourceModal(groupId, existing) {
  hideError('xsm-error');
  el('xsm-id').value = existing ? existing.id : '';
  el('xsm-group-id').value = groupId || '';
  el('exclusion-source-modal-title').textContent = existing
    ? `Edit Remote Source: ${existing.name}`
    : 'Add Remote Exclusion Source';
  el('xsm-submit-btn').textContent = existing ? 'Save Remote Source' : 'Add Remote Source';

  el('xsm-name').value = existing ? existing.name : '';
  el('xsm-url').value = '';
  el('xsm-url').required = !existing;
  el('xsm-url').placeholder = existing?.has_source_url
    ? 'Leave blank to keep the configured URL'
    : 'https://feeds.example.org/allowlist.txt';
  el('xsm-parser-mode').value = existing ? (existing.parser_mode || 'AUTO') : 'AUTO';
  el('xsm-parser-config').value = existing ? (existing.parser_config_json || '') : '';
  el('xsm-auth-header-name').value = existing ? (existing.auth_header_name || '') : '';
  el('xsm-auth-header-value').value = '';
  el('xsm-auth-header-value').placeholder = existing?.has_auth_header
    ? 'Leave blank to keep saved value'
    : 'Bearer ...';
  const hasSavedAuth = Boolean(existing && (existing.has_auth_header || existing.auth_header_name));
  el('xsm-clear-auth').checked = false;
  el('xsm-clear-auth-group').classList.toggle('hidden', !hasSavedAuth);
  el('xsm-active').checked = existing ? Boolean(existing.is_active) : true;
  el('xsm-allow-empty').checked = existing ? Boolean(existing.allow_empty) : false;

  el('exclusion-source-modal').classList.remove('hidden');
}

function closeExclusionSourceModal() {
  el('exclusion-source-modal').classList.add('hidden');
}

async function submitExclusionSourceForm(event) {
  event.preventDefault();
  hideError('xsm-error');
  const sourceId = el('xsm-id').value;
  const groupId = el('xsm-group-id').value;
  const name = el('xsm-name').value.trim();
  const url = el('xsm-url').value.trim();
  const parserMode = el('xsm-parser-mode').value;
  const parserConfig = el('xsm-parser-config').value.trim();
  const authName = el('xsm-auth-header-name').value.trim();
  const authValue = el('xsm-auth-header-value').value.trim();
  const clearAuth = el('xsm-clear-auth').checked;
  const isActive = el('xsm-active').checked;
  const allowEmpty = el('xsm-allow-empty').checked;

  if (!sourceId && !url) {
    showError('xsm-error', 'Enter a Remote Allowlist URL.');
    return;
  }

  try {
    if (sourceId) {
      const payload = {
        name,
        parser_mode: parserMode,
        parser_config_json: parserConfig || '',
        is_active: isActive,
        allow_empty: allowEmpty,
      };
      if (url) payload.source_url = url;
      if (clearAuth) {
        payload.auth_header_name = '';
        payload.auth_header_value = '';
      } else {
        if (authName) payload.auth_header_name = authName;
        if (authValue) payload.auth_header_value = authValue;
      }
      await apiCall('PUT', `/api/exclusion-sources/${sourceId}`, payload);
      showToast(`Updated remote source "${name}"`, 'success');
    } else {
      const payload = {
        name,
        source_url: url,
        parser_mode: parserMode,
        is_active: isActive,
        allow_empty: allowEmpty,
      };
      if (parserConfig) payload.parser_config_json = parserConfig;
      if (authName) payload.auth_header_name = authName;
      if (authValue) payload.auth_header_value = authValue;
      await apiCall('POST', `/api/exclusions/${groupId}/sources`, payload);
      showToast(`Added remote source "${name}"`, 'success');
    }
    closeExclusionSourceModal();
    await Promise.all([loadExclusions(), loadEndpoints()]);
  } catch (err) {
    showError('xsm-error', err.message);
  }
}

function renderFilteredExclusionEntries() {
  const query = (el('exclusion-entry-filter').value || '').trim().toLowerCase();
  const filtered = query
    ? selectedExclusionEntries.filter((e) =>
        e.domain.toLowerCase().includes(query) ||
        (e.comment && e.comment.toLowerCase().includes(query))
      )
    : selectedExclusionEntries;

  el('exclusion-entry-count').textContent =
    filtered.length === selectedExclusionEntries.length
      ? `${formatNumber(filtered.length)} entries`
      : `${formatNumber(filtered.length)} of ${formatNumber(selectedExclusionEntries.length)} entries`;

  const tbody = el('exclusion-entries-body');
  tbody.innerHTML = '';
  if (filtered.length === 0) {
    const emptyMsg = selectedExclusionEntries.length === 0
      ? 'No manual domains in this exclusion list yet — click "+ Bulk Add Domains" above to add domains.'
      : 'No manual exclusion entries match your filter.';
    tbody.innerHTML = `<tr><td colspan="5" class="table-empty">${escapeHtml(emptyMsg)}</td></tr>`;
    return;
  }

  for (const entry of filtered) {
    const tr = document.createElement('tr');
    const subBadge = entry.match_subdomains
      ? '<span class="badge badge-scope">Exact + *.subdomains</span>'
      : '<span class="badge badge-muted">Exact domain only</span>';

    const delBtn = me && me.is_master
      ? `<button type="button" class="btn btn-danger btn-sm" data-delete-entry="${entry.id}">Delete</button>`
      : '';

    tr.innerHTML = `
      <td class="font-mono">${escapeHtml(entry.domain)}</td>
      <td>${subBadge}</td>
      <td class="text-sm text-muted" title="${entry.comment ? escapeHtml(entry.comment) : ''}">${entry.comment ? escapeHtml(entry.comment) : '—'}</td>
      <td class="text-sm text-muted">${escapeHtml(formatTimestamp(entry.created_at))}</td>
      <td class="row-actions">${delBtn ? `<div class="row-actions-group">${delBtn}</div>` : ''}</td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-delete-entry]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const entryId = btn.dataset.deleteEntry;
      try {
        await apiCall('DELETE', `/api/exclusions/${selectedExclusionId}/entries/${entryId}`);
        showToast('Exclusion entry removed', 'success');
        await Promise.all([loadExclusions(), loadEndpoints()]);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

function openExclusionModal(existing) {
  editingExclusionGroup = existing || null;
  hideError('xm-error');
  hideError('xm-test-error');
  el('xm-test-panel').classList.add('hidden');
  el('xm-id').value = existing ? existing.id : '';
  el('exclusion-modal-title').textContent = existing ? `Edit Exclusion List: ${existing.name}` : 'Create Exclusion List';
  el('xm-submit-btn').textContent = existing ? 'Save Changes' : 'Create Exclusion List';
  el('xm-name').value = existing ? existing.name : '';
  el('xm-description').value = existing ? (existing.description || '') : '';
  el('xm-global').checked = existing ? Boolean(existing.is_global) : false;
  el('xm-url').value = '';
  el('xm-url').placeholder = existing?.has_source_url
    ? 'Leave blank to keep the configured URL' : 'https://feeds.example.org/allowlist.txt';
  el('xm-clear-url').checked = false;
  el('xm-clear-url-group').classList.toggle('hidden', !existing?.has_source_url);
  const existingInterval = existing ? Number(existing.refresh_interval_seconds) : NaN;
  const interval = String(Number.isFinite(existingInterval) && existingInterval >= 60 ? existingInterval : 3600);
  el('xm-interval-seconds').value = interval;
  el('xm-interval-preset').value = PRESET_SECONDS.has(interval) ? interval : 'custom';
  el('exclusion-modal').classList.remove('hidden');
}

function closeExclusionModal() {
  editingExclusionGroup = null;
  el('exclusion-modal').classList.add('hidden');
}

async function runExclusionTestUrl() {
  hideError('xm-error');
  hideError('xm-test-error');
  const urlVal = el('xm-url').value.trim();
  if (!urlVal) {
    showError('xm-error', 'Enter a Remote Allowlist URL to test.');
    return;
  }
  const btn = el('btn-exclusion-test-url');
  btn.disabled = true;
  btn.textContent = 'Testing...';
  try {
    const res = await apiCall('POST', '/api/sources/test-fetch', {
      source_url: urlVal,
      parser_mode: 'AUTO',
    });
    el('xm-test-panel').classList.remove('hidden');
    el('xm-test-summary').textContent =
      `HTTP ${res.http_status || '—'} · Format: ${res.detected_format || '—'} · ${formatNumber(res.total_domains_count)} allowlist domains (${formatNumber(res.exact_domains_count)} exact, ${formatNumber(res.wildcard_domains_count)} wildcard) · ${res.duration_ms} ms`;
    if (res.error) {
      showError('xm-test-error', res.error);
    } else {
      hideError('xm-test-error');
    }
    const combined = [
      ...(res.wildcard_sample || []).map((d) => `*.${d}`),
      ...(res.exact_sample || []),
    ].slice(0, 50);
    el('xm-test-sample-list').innerHTML = combined.length
      ? combined.map((d) => `<li>${escapeHtml(d)}</li>`).join('')
      : '<li class="text-muted">No sample domains extracted</li>';
  } catch (err) {
    showError('xm-error', err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Test URL';
  }
}

async function submitExclusionForm(event) {
  event.preventDefault();
  hideError('xm-error');
  const id = el('xm-id').value;
  const urlVal = el('xm-url').value.trim();
  const rawInterval = parseInt(el('xm-interval-seconds').value, 10);
  const clearUrl = el('xm-clear-url').checked;
  const existing = id
    ? ((editingExclusionGroup && editingExclusionGroup.id === id)
        ? editingExclusionGroup
        : exclusionsCache.find((x) => x.id === id))
    : null;
  const hasUrl = !clearUrl && (Boolean(urlVal) || !el('xm-clear-url-group').classList.contains('hidden'));
  const hasChildSources = Boolean(
    existing && (
      (Number(existing.active_source_count) || 0) > 0 ||
      (Number(existing.source_count) || 0) > 0 ||
      (existing.id === selectedExclusionId && selectedExclusionSources.length > 0)
    )
  );
  const hasExistingInterval = Boolean(
    !clearUrl && existing && Number(existing.refresh_interval_seconds) > 0
  );
  const hasRemote = hasUrl || hasChildSources || hasExistingInterval;

  if (hasRemote && (!Number.isFinite(rawInterval) || rawInterval < 60)) {
    showError('xm-error', 'Remote refresh interval must be at least 60 seconds.');
    return;
  }

  try {
    if (id) {
      await apiCall('PUT', `/api/exclusions/${id}`, {
        name: el('xm-name').value.trim(),
        description: el('xm-description').value.trim(),
        is_global: el('xm-global').checked,
        source_url: clearUrl ? '' : urlVal || undefined,
        refresh_interval_seconds: hasRemote ? rawInterval : 0,
      });
      showToast('Exclusion list updated', 'success');
    } else {
      const created = await apiCall('POST', '/api/exclusions', {
        name: el('xm-name').value.trim(),
        description: el('xm-description').value.trim() || null,
        is_global: el('xm-global').checked,
        source_url: urlVal || null,
        refresh_interval_seconds: urlVal ? rawInterval : null,
      });
      selectedExclusionId = created.id;
      showToast(`Created exclusion list "${created.name}"`, 'success');
    }
    closeExclusionModal();
    await Promise.all([loadExclusions(), loadEndpoints()]);
  } catch (err) {
    showError('xm-error', err.message);
  }
}

function openBulkDomainsModal(exclusionId) {
  hideError('bdm-error');
  const target = exclusionsCache.find((x) => x.id === exclusionId);
  el('bdm-exclusion-id').value = exclusionId;
  el('bulk-domains-modal-title').textContent = target
    ? `Add / Bulk Paste Domains — ${target.name}`
    : 'Add / Bulk Paste Domains';
  el('bdm-domains').value = '';
  el('bdm-match-subdomains').checked = true;
  el('bdm-comment').value = '';
  el('bulk-domains-modal').classList.remove('hidden');
}

function closeBulkDomainsModal() {
  el('bulk-domains-modal').classList.add('hidden');
}

async function submitBulkDomainsForm(event) {
  event.preventDefault();
  hideError('bdm-error');
  const exclusionId = el('bdm-exclusion-id').value;
  try {
    const res = await apiCall('POST', `/api/exclusions/${exclusionId}/entries`, {
      domains: [el('bdm-domains').value],
      match_subdomains: el('bdm-match-subdomains').checked,
      comment: el('bdm-comment').value.trim() || null,
    });
    const invalidCount = Array.isArray(res.invalid_domains) ? res.invalid_domains.length : 0;
    showToast(
      `Added ${res.added_count} domain(s) (${res.skipped_count} duplicate(s) skipped${invalidCount ? `, ${invalidCount} invalid ignored` : ''})`,
      'success'
    );
    closeBulkDomainsModal();
    await Promise.all([loadExclusions(), loadEndpoints()]);
  } catch (err) {
    showError('bdm-error', err.message);
  }
}

// ── 3. Export Endpoints ─────────────────────────────────────────────────────
async function loadEndpoints() {
  endpointsCache = await apiCall('GET', '/api/endpoints');
  const visibleIds = new Set(endpointsCache.map((endpoint) => endpoint.id));
  for (const id of issuedFeedTokens.keys()) {
    if (!visibleIds.has(id)) issuedFeedTokens.delete(id);
  }
  renderEndpointsTable();
}

const missingFeedUrl = 'Use your saved feed URL or rotate the token.';

function renderEndpointsTable() {
  const tbody = el('endpoints-body');
  tbody.innerHTML = '';
  if (endpointsCache.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">No export endpoints yet — click "+ New Export Endpoint" above to publish a DNS feed.</td></tr>';
    return;
  }

  const groupNameMap = new Map(groupsCache.map((g) => [g.id, g.name]));
  const exclNameMap = new Map(exclusionsCache.map((x) => [x.id, x]));
  const globalCount = exclusionsCache.filter((x) => x.is_global).length;

  for (const ep of endpointsCache) {
    const tr = document.createElement('tr');
    const activeBadge = ep.is_active
      ? '<span class="badge badge-status-success">Active</span>'
      : '<span class="badge badge-status-failed">Disabled</span>';

    const groupBadges = (ep.group_ids || []).map((gid) => {
      const label = groupNameMap.get(gid) || String(gid).slice(0, 8);
      return `<span class="badge badge-scope">${escapeHtml(label)}</span>`;
    }).join('');

    const exclBadges = (ep.exclusion_group_ids || []).map((eid) => {
      const ex = exclNameMap.get(eid);
      const label = ex ? ex.name : String(eid).slice(0, 8);
      return `<span class="badge badge-info">${escapeHtml(label)}</span>`;
    }).join('');

    const globalHint = globalCount > 0
      ? `<span class="badge badge-muted" title="Global exclusion lists apply automatically">+${globalCount} Global Allowlist${globalCount === 1 ? '' : 's'}</span>`
      : '';

    const optionsList = [
      `<span class="badge badge-info">default: ${escapeHtml(ep.default_format)}</span>`,
      ep.dedupe_subdomains_on_plain ? '<span class="badge badge-scope">dedupe plain</span>' : '',
      ep.include_header_comments ? '<span class="badge badge-muted">headers</span>' : '<span class="badge badge-muted">bare</span>',
    ].filter(Boolean).join('');

    const initialTag = ep.default_format || 'onlydomains';
    const initialUrl = buildTaggedFeedUrl(ep.id, initialTag);
    const initialExceptionsUrl = buildExceptionsFeedUrl(ep.id, initialTag);
    const initialStandaloneUrl = buildStandaloneFeedUrl(ep.id, initialTag);
    const showCompanion = supportsCompanionUrls(initialTag);
    const showSquidGuardNote = initialTag === 'squidguard';
    const formatOptionsHtml = OUTPUT_FORMATS.map((f) =>
      `<option value="${f.tag}" ${f.tag === initialTag ? 'selected' : ''}>${escapeHtml(f.label)}</option>`
    ).join('');

    const actions = [
      `<button type="button" class="btn btn-highlight btn-sm" data-preview-ep="${ep.id}">Preview Output</button>`,
      `<button type="button" class="btn btn-secondary btn-sm" data-rotate-ep="${ep.id}">Rotate Token</button>`,
      me && me.is_master ? `<button type="button" class="btn btn-secondary btn-sm" data-transfer-ep="${ep.id}">Transfer Owner</button>` : '',
      `<button type="button" class="btn btn-secondary btn-sm" data-edit-ep="${ep.id}">Edit</button>`,
      `<button type="button" class="btn btn-danger btn-sm" data-delete-ep="${ep.id}">Delete</button>`,
    ].filter(Boolean).join('');

    tr.innerHTML = `
      <td>
        <div class="form-row-inline">
          <strong class="cell-truncate" title="${escapeHtml(ep.name)}">${escapeHtml(ep.name)}</strong>
          ${activeBadge}
        </div>
        ${ep.description ? `<span class="cell-sub" title="${escapeHtml(ep.description)}">${escapeHtml(ep.description)}</span>` : ''}
        <div class="rights-badges mt-2">
          ${groupBadges || '<span class="text-muted text-sm">No source groups linked</span>'}
          ${exclBadges}
          ${globalHint}
        </div>
      </td>
      <td>
        <div class="rights-badges">${optionsList}</div>
        <div class="text-sm text-muted mt-2">Owner: <span class="font-mono">${escapeHtml(ep.owner_key_name || String(ep.owner_key_id).slice(0, 8))}</span></div>
      </td>
      <td class="font-mono">
        <div><strong class="compiled-count">${formatNumber(ep.compiled_domains_count)}</strong> domains</div>
        <div class="text-sm text-muted">${formatNumber(ep.excluded_domains_count)} excluded</div>
      </td>
      <td>
        <div class="feed-copy-box" data-feed-box="${ep.id}">
          <div class="feed-copy-controls">
            <select class="select-field feed-format-select" data-ep-format-select="${ep.id}" aria-label="Select feed format for ${escapeHtml(ep.name)}">
              ${formatOptionsHtml}
            </select>
            <button type="button" class="btn btn-primary btn-sm" data-copy-ep-url="${ep.id}" ${initialUrl ? '' : 'disabled'}>Copy URL</button>
            <span class="badge badge-opnsense ${initialTag === 'onlydomains' || initialTag === 'controld' ? '' : 'hidden'}" data-opnsense-pill="${ep.id}">${initialTag === 'controld' ? 'Control D JSON' : 'OPNsense DNSBL'}</span>
          </div>
          <code class="feed-url-code" data-ep-url-display="${ep.id}" title="${escapeHtml(initialUrl)}">${escapeHtml(initialUrl || missingFeedUrl)}</code>
          <div class="feed-companion-list ${showCompanion ? '' : 'hidden'}" data-ep-companion-box="${ep.id}">
            <div class="feed-companion-row">
              <span class="badge badge-info">Cas B</span>
              <code class="feed-url-code" data-ep-exceptions-url="${ep.id}" title="${escapeHtml(initialExceptionsUrl)}">${escapeHtml(initialExceptionsUrl || missingFeedUrl)}</code>
              <button type="button" class="btn btn-secondary btn-sm" data-copy-ep-exceptions="${ep.id}" ${initialExceptionsUrl ? '' : 'disabled'}>Copy</button>
            </div>
            <div class="feed-companion-row">
              <span class="badge badge-scope">Cas C</span>
              <code class="feed-url-code" data-ep-standalone-url="${ep.id}" title="${escapeHtml(initialStandaloneUrl)}">${escapeHtml(initialStandaloneUrl || missingFeedUrl)}</code>
              <button type="button" class="btn btn-secondary btn-sm" data-copy-ep-standalone="${ep.id}" ${initialStandaloneUrl ? '' : 'disabled'}>Copy</button>
            </div>
          </div>
          <div class="feed-companion-note ${showSquidGuardNote ? '' : 'hidden'}" data-ep-squidguard-note="${ep.id}">
            SquidGuard archive categories reflect linked banlist (<code>ListSource</code>) names.
          </div>
        </div>
      </td>
      <td class="font-mono text-sm">
        ${ep.bound_ips ? `<span class="cell-truncate" title="${escapeHtml(ep.bound_ips)}">${escapeHtml(ep.bound_ips)}</span>` : '<span class="text-muted">Unrestricted</span>'}
      </td>
      <td class="row-actions"><div class="row-actions-group">${actions}</div></td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-ep-format-select]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const epId = sel.dataset.epFormatSelect;
      const ep = endpointsCache.find((item) => item.id === epId);
      if (!ep) return;
      const newUrl = buildTaggedFeedUrl(ep.id, sel.value);
      const codeEl = tbody.querySelector(`[data-ep-url-display="${epId}"]`);
      const pillEl = tbody.querySelector(`[data-opnsense-pill="${epId}"]`);
      const companionBox = tbody.querySelector(`[data-ep-companion-box="${epId}"]`);
      const exceptionsEl = tbody.querySelector(`[data-ep-exceptions-url="${epId}"]`);
      const standaloneEl = tbody.querySelector(`[data-ep-standalone-url="${epId}"]`);
      const copyExceptionsBtn = tbody.querySelector(`[data-copy-ep-exceptions="${epId}"]`);
      const copyStandaloneBtn = tbody.querySelector(`[data-copy-ep-standalone="${epId}"]`);
      const squidGuardNote = tbody.querySelector(`[data-ep-squidguard-note="${epId}"]`);
      if (codeEl) {
        codeEl.textContent = newUrl || missingFeedUrl;
        codeEl.title = newUrl;
      }
      if (companionBox) {
        const hasCompanion = supportsCompanionUrls(sel.value);
        companionBox.classList.toggle('hidden', !hasCompanion);
        const excUrl = buildExceptionsFeedUrl(ep.id, sel.value);
        const stdUrl = buildStandaloneFeedUrl(ep.id, sel.value);
        if (exceptionsEl) {
          exceptionsEl.textContent = excUrl || missingFeedUrl;
          exceptionsEl.title = excUrl;
        }
        if (standaloneEl) {
          standaloneEl.textContent = stdUrl || missingFeedUrl;
          standaloneEl.title = stdUrl;
        }
        if (copyExceptionsBtn) copyExceptionsBtn.disabled = !excUrl;
        if (copyStandaloneBtn) copyStandaloneBtn.disabled = !stdUrl;
      }
      if (squidGuardNote) {
        squidGuardNote.classList.toggle('hidden', sel.value !== 'squidguard');
      }
      if (pillEl) {
        if (sel.value === 'onlydomains') {
          pillEl.textContent = 'OPNsense DNSBL';
          pillEl.classList.remove('hidden');
        } else if (sel.value === 'controld') {
          pillEl.textContent = 'Control D JSON';
          pillEl.classList.remove('hidden');
        } else {
          pillEl.classList.add('hidden');
        }
      }
    });
  });

  tbody.querySelectorAll('[data-copy-ep-url]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const epId = btn.dataset.copyEpUrl;
      const codeEl = tbody.querySelector(`[data-ep-url-display="${epId}"]`);
      if (codeEl) copyText(codeEl.textContent, btn);
    });
  });

  tbody.querySelectorAll('[data-copy-ep-exceptions]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const epId = btn.dataset.copyEpExceptions;
      const codeEl = tbody.querySelector(`[data-ep-exceptions-url="${epId}"]`);
      if (codeEl) copyText(codeEl.textContent, btn);
    });
  });

  tbody.querySelectorAll('[data-copy-ep-standalone]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const epId = btn.dataset.copyEpStandalone;
      const codeEl = tbody.querySelector(`[data-ep-standalone-url="${epId}"]`);
      if (codeEl) copyText(codeEl.textContent, btn);
    });
  });

  tbody.querySelectorAll('[data-preview-ep]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ep = endpointsCache.find((item) => item.id === btn.dataset.previewEp);
      const sel = tbody.querySelector(`[data-ep-format-select="${btn.dataset.previewEp}"]`);
      if (ep) openPreviewEndpointModal(ep, sel ? sel.value : ep.default_format);
    });
  });

  tbody.querySelectorAll('[data-rotate-ep]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ep = endpointsCache.find((item) => item.id === btn.dataset.rotateEp);
      if (!ep) return;
      if (!confirm(`Rotate feed token for "${ep.name}"? Existing firewall/resolver feed URLs will immediately return 404 until updated.`)) return;
      try {
        const rotated = await apiCall('POST', `/api/endpoints/${ep.id}/rotate`);
        issuedFeedTokens.set(ep.id, rotated.token_secret);
        showToast(`Rotated feed token for "${ep.name}"`, 'success');
        await loadEndpoints();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  tbody.querySelectorAll('[data-transfer-ep]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ep = endpointsCache.find((item) => item.id === btn.dataset.transferEp);
      if (ep) openTransferOwnerModal(ep);
    });
  });

  tbody.querySelectorAll('[data-edit-ep]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ep = endpointsCache.find((item) => item.id === btn.dataset.editEp);
      if (ep) openEndpointModal(ep);
    });
  });

  tbody.querySelectorAll('[data-delete-ep]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ep = endpointsCache.find((item) => item.id === btn.dataset.deleteEp);
      if (!ep) return;
      if (!confirm(`Delete export endpoint "${ep.name}"?`)) return;
      try {
        await apiCall('DELETE', `/api/endpoints/${ep.id}`);
        showToast(`Deleted endpoint "${ep.name}"`, 'success');
        await loadEndpoints();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

async function openEndpointModal(existing) {
  hideError('epm-error');
  await Promise.all([loadGroupsQuiet(), loadExclusionsQuiet()]);

  el('epm-id').value = existing ? existing.id : '';
  el('endpoint-modal-title').textContent = existing ? `Edit Export Endpoint: ${existing.name}` : 'New Export Endpoint';
  el('epm-submit-btn').textContent = existing ? 'Save Changes' : 'Create Endpoint';
  el('epm-name').value = existing ? existing.name : '';
  el('epm-description').value = existing ? (existing.description || '') : '';
  el('epm-default-format').value = existing ? (existing.default_format || 'onlydomains') : 'onlydomains';
  el('epm-bound-ips').value = existing ? (existing.bound_ips || '') : '';
  el('epm-dedupe-plain').checked = existing ? Boolean(existing.dedupe_subdomains_on_plain) : false;
  el('epm-header-comments').checked = existing ? Boolean(existing.include_header_comments) : true;
  el('epm-active').checked = existing ? Boolean(existing.is_active) : true;

  const selectedGroups = new Set(existing ? (existing.group_ids || []) : []);
  const exportableGroups = groupsCache.filter((g) => canExportGroup(g.id));
  const groupsBox = el('epm-groups-list');
  if (exportableGroups.length === 0) {
    groupsBox.innerHTML = '<span class="text-muted text-sm">No export-permitted Source Groups available.</span>';
    el('epm-groups-hint').textContent = me && me.is_master
      ? 'Create a Source Group first to attach blocklist feeds.'
      : 'Ask a Master administrator to grant can_export on one or more Source Groups.';
  } else {
    groupsBox.innerHTML = exportableGroups.map((g) => `
      <label class="checkbox-label">
        <input type="checkbox" value="${g.id}" ${selectedGroups.has(g.id) ? 'checked' : ''}>
        <span>${escapeHtml(g.name)} <span class="text-muted text-sm">(${formatNumber(g.cached_total_count)})</span></span>
      </label>`).join('');
    el('epm-groups-hint').textContent = 'Select one or more Source Groups whose domains will be merged into this endpoint.';
  }

  const selectedExcls = new Set(existing ? (existing.exclusion_group_ids || []) : []);
  const exclBox = el('epm-exclusions-list');
  if (exclusionsCache.length === 0) {
    exclBox.innerHTML = '<span class="text-muted text-sm">No Exclusion Lists configured.</span>';
    el('epm-exclusions-hint').textContent = '';
  } else {
    exclBox.innerHTML = exclusionsCache.map((x) => {
      if (x.is_global) {
        return `
          <label class="checkbox-label" title="Global exclusion lists are applied automatically to every endpoint">
            <input type="checkbox" checked disabled>
            <span>${escapeHtml(x.name)} <span class="badge badge-status-success">Global</span></span>
          </label>`;
      }
      return `
        <label class="checkbox-label">
          <input type="checkbox" data-epm-excl="1" value="${x.id}" ${selectedExcls.has(x.id) ? 'checked' : ''}>
          <span>${escapeHtml(x.name)} <span class="text-muted text-sm">(${formatNumber(x.cached_count)})</span></span>
        </label>`;
    }).join('');
    el('epm-exclusions-hint').textContent = 'Global allowlists protect all endpoints automatically; check any additional per-endpoint allowlists above.';
  }

  el('endpoint-modal').classList.remove('hidden');
}

function closeEndpointModal() {
  el('endpoint-modal').classList.add('hidden');
}

async function submitEndpointForm(event) {
  event.preventDefault();
  hideError('epm-error');
  const id = el('epm-id').value;

  const groupIds = Array.from(el('epm-groups-list').querySelectorAll('input[type="checkbox"]:checked'))
    .map((cb) => cb.value)
    .filter(Boolean);
  const exclusionGroupIds = Array.from(el('epm-exclusions-list').querySelectorAll('input[data-epm-excl="1"]:checked'))
    .map((cb) => cb.value)
    .filter(Boolean);

  try {
    if (id) {
      await apiCall('PUT', `/api/endpoints/${id}`, {
        name: el('epm-name').value.trim(),
        description: el('epm-description').value.trim(),
        default_format: el('epm-default-format').value,
        dedupe_subdomains_on_plain: el('epm-dedupe-plain').checked,
        include_header_comments: el('epm-header-comments').checked,
        bound_ips: el('epm-bound-ips').value.trim(),
        is_active: el('epm-active').checked,
        group_ids: groupIds,
        exclusion_group_ids: exclusionGroupIds,
      });
      showToast('Export endpoint updated', 'success');
    } else {
      const created = await apiCall('POST', '/api/endpoints', {
        name: el('epm-name').value.trim(),
        description: el('epm-description').value.trim() || null,
        default_format: el('epm-default-format').value,
        dedupe_subdomains_on_plain: el('epm-dedupe-plain').checked,
        include_header_comments: el('epm-header-comments').checked,
        bound_ips: el('epm-bound-ips').value.trim() || null,
        is_active: el('epm-active').checked,
        group_ids: groupIds,
        exclusion_group_ids: exclusionGroupIds,
      });
      issuedFeedTokens.set(created.id, created.token_secret);
      showToast(`Created export endpoint "${created.name}"`, 'success');
    }
    closeEndpointModal();
    await loadEndpoints();
    if (me && me.is_master) await loadKeysQuiet();
  } catch (err) {
    showError('epm-error', err.message);
  }
}

// Endpoint Preview Modal
async function openPreviewEndpointModal(ep, initialFormat) {
  previewEndpointTarget = ep;
  hideError('pm-error');
  el('pm-endpoint-id').value = ep.id;
  el('preview-endpoint-modal-title').textContent = `Preview Output: ${ep.name}`;
  el('pm-format-select').value = initialFormat || ep.default_format || 'onlydomains';
  el('pm-limit-select').value = '100';
  el('preview-endpoint-modal').classList.remove('hidden');
  await refreshEndpointPreview();
}

function closePreviewEndpointModal() {
  el('preview-endpoint-modal').classList.add('hidden');
  previewEndpointTarget = null;
}

async function refreshEndpointPreview() {
  if (!previewEndpointTarget) return;
  const targetId = previewEndpointTarget.id;
  hideError('pm-error');
  const fmt = el('pm-format-select').value;
  const limit = el('pm-limit-select').value;
  const feedUrl = buildTaggedFeedUrl(targetId, fmt);
  const exceptionsUrl = buildExceptionsFeedUrl(targetId, fmt);
  const standaloneUrl = buildStandaloneFeedUrl(targetId, fmt);
  const showCompanion = supportsCompanionUrls(fmt);
  el('pm-feed-url').textContent = feedUrl || missingFeedUrl;
  el('btn-pm-copy-url').disabled = !feedUrl;
  el('pm-companion-box').classList.toggle('hidden', !showCompanion);
  el('pm-exceptions-url').textContent = exceptionsUrl || missingFeedUrl;
  el('pm-standalone-url').textContent = standaloneUrl || missingFeedUrl;
  el('btn-pm-copy-exceptions').disabled = !exceptionsUrl;
  el('btn-pm-copy-standalone').disabled = !standaloneUrl;
  el('pm-squidguard-note').classList.toggle('hidden', fmt !== 'squidguard');
  el('pm-output-pre').textContent = 'Rendering preview...';

  try {
    const params = new URLSearchParams({ format: fmt, limit });
    const res = await apiCall('GET', `/api/endpoints/${targetId}/preview?${params.toString()}`);
    if (!previewEndpointTarget || previewEndpointTarget.id !== targetId) return;
    el('pm-total-count').textContent = formatNumber(res.total_domains_count);
    el('pm-excluded-count').textContent = formatNumber(res.excluded_count);
    el('pm-etag').textContent = res.etag || '—';
    el('pm-etag').title = res.etag || '';
    el('pm-output-pre').textContent = res.preview_text || '(empty output — link active Source Groups with synced domains)';
  } catch (err) {
    if (!previewEndpointTarget || previewEndpointTarget.id !== targetId) return;
    el('pm-output-pre').textContent = '';
    showError('pm-error', err.message);
  }
}

// Transfer Endpoint Owner Modal (Master-only)
async function openTransferOwnerModal(ep) {
  hideError('tom-error');
  await loadKeysQuiet();
  el('tom-endpoint-id').value = ep.id;
  el('tom-summary').textContent =
    `Reassign endpoint "${ep.name}" (currently owned by ${ep.owner_key_name || ep.owner_key_id}) to another API key.`;
  el('tom-owner-select').innerHTML = keysCache.map((k) =>
    `<option value="${k.id}" ${k.id === ep.owner_key_id ? 'selected' : ''}>${escapeHtml(k.name)} (${escapeHtml(k.prefix)}…)${k.is_master ? ' — Master' : ''}</option>`
  ).join('');
  el('transfer-owner-modal').classList.remove('hidden');
}

function closeTransferOwnerModal() {
  el('transfer-owner-modal').classList.add('hidden');
}

async function submitTransferOwnerForm(event) {
  event.preventDefault();
  hideError('tom-error');
  const epId = el('tom-endpoint-id').value;
  try {
    await apiCall('PUT', `/api/endpoints/${epId}/owner`, {
      owner_key_id: el('tom-owner-select').value,
    });
    showToast('Endpoint ownership transferred', 'success');
    closeTransferOwnerModal();
    await Promise.all([loadEndpoints(), loadKeys()]);
  } catch (err) {
    showError('tom-error', err.message);
  }
}

// ── 4. Sync Logs ────────────────────────────────────────────────────────────
function populateSyncGroupFilter() {
  const select = el('sync-group-filter');
  const current = select.value;
  select.innerHTML = '<option value="">All Visible Source Groups</option>' +
    groupsCache.map((g) => `<option value="${g.id}">${escapeHtml(g.name)}</option>`).join('');
  if (current && groupsCache.some((g) => g.id === current)) {
    select.value = current;
  }
}

function updateSyncPaginationUI() {
  el('sync-btn-prev').disabled = syncOffset === 0;
  el('sync-btn-next').disabled = !syncHasMore;
  el('sync-page-indicator').textContent = `Page ${Math.floor(syncOffset / PAGE_SIZE) + 1}`;
}

async function loadSyncLogs() {
  hideError('sync-logs-error');
  try {
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(syncOffset),
    });
    const gid = el('sync-group-filter').value;
    const status = el('sync-status-filter').value;
    const trigger = el('sync-trigger-filter').value;
    if (gid) params.set('group_id', gid);
    if (status) params.set('status', status);
    if (trigger) params.set('trigger_type', trigger);

    const rows = await apiCall('GET', `/api/sync-logs?${params.toString()}`);
    syncHasMore = rows.length === PAGE_SIZE;
    updateSyncPaginationUI();

    const groupMap = new Map(groupsCache.map((g) => [g.id, g.name]));
    const tbody = el('sync-logs-body');
    tbody.innerHTML = '';
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="11" class="table-empty">No sync log records match the current filters.</td></tr>';
      return;
    }

    for (const row of rows) {
      const tr = document.createElement('tr');
      const groupLabel = row.group_id
        ? groupMap.get(row.group_id) || 'Group'
        : (row.exclusion_group_id ? 'Exclusion List' : 'System');
      const targetDisplay = groupLabel && groupLabel !== row.target_name
        ? `${groupLabel} / ${row.target_name}`
        : row.target_name;

      tr.innerHTML = `
        <td class="text-sm text-muted" title="${escapeHtml(row.created_at)}">${escapeHtml(formatTimestamp(row.created_at))}</td>
        <td><span class="cell-truncate" title="${escapeHtml(targetDisplay)}">${escapeHtml(targetDisplay)}</span></td>
        <td class="font-mono text-sm">${escapeHtml(row.trigger_type)}</td>
        <td class="font-mono text-sm">${escapeHtml(row.detected_format || '—')}</td>
        <td class="font-mono">${formatNumber(row.exact_domains_count)}</td>
        <td class="font-mono">${formatNumber(row.wildcard_domains_count)}</td>
        <td class="font-mono"><strong>${formatNumber(row.total_domains_count)}</strong></td>
        <td class="font-mono text-muted">${formatNumber(row.skipped_lines_count)}</td>
        <td class="font-mono text-sm">${formatNumber(row.duration_ms)} ms</td>
        <td>${renderSyncStatusBadge(row.status)}</td>
        <td class="text-sm" title="${row.error_message ? escapeHtml(row.error_message) : ''}">
          ${row.error_message ? `<span class="cell-error-hint">${escapeHtml(row.error_message)}</span>` : '<span class="text-muted">—</span>'}
        </td>`;
      tbody.appendChild(tr);
    }
  } catch (err) {
    showError('sync-logs-error', err.message);
  }
}

// ── 5. API Keys & Runtime Settings (Master-only) ────────────────────────────
async function loadKeysQuiet() {
  if (!me || !me.is_master) return;
  try {
    keysCache = await apiCall('GET', '/api/keys');
  } catch {
    // Keep cached
  }
}

async function loadKeys() {
  if (!me || !me.is_master) return;
  keysCache = await apiCall('GET', '/api/keys');
  const tbody = el('keys-body');
  tbody.innerHTML = '';

  if (keysCache.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="table-empty">No API keys found.</td></tr>';
    return;
  }

  for (const k of keysCache) {
    const tr = document.createElement('tr');
    const statusBadge = k.is_active
      ? '<span class="badge badge-status-success">Active</span>'
      : '<span class="badge badge-status-failed">Disabled</span>';

    const globalRightsHtml = k.is_master
      ? '<div class="rights-badges"><span class="badge badge-scope badge-scope-master">Master</span><span class="badge badge-scope">full_admin</span></div>'
      : '<div class="rights-badges"><span class="badge badge-muted">Daughter</span></div>';

    let groupPermsHtml = '';
    if (k.is_master) {
      groupPermsHtml = '<div class="rights-badges"><span class="badge badge-scope">All Source Groups (manage + export)</span></div>';
    } else if (!k.permissions || k.permissions.length === 0) {
      groupPermsHtml = '<span class="text-muted text-sm">None granted</span>';
    } else {
      groupPermsHtml = `<div class="rights-badges">${k.permissions.map((p) => {
        const flags = [p.can_manage_sources && 'manage', p.can_export && 'export'].filter(Boolean).join('+');
        return `<span class="badge badge-scope">${escapeHtml(p.list_group_name)} (${escapeHtml(flags)})</span>`;
      }).join('')}</div>`;
    }

    const actions = k.is_master
      ? `<button type="button" class="btn btn-secondary btn-sm" data-edit-key="${k.id}">Edit Bound IPs</button>`
      : `<button type="button" class="btn btn-highlight btn-sm" data-perms-key="${k.id}">Permissions</button>
         <button type="button" class="btn btn-secondary btn-sm" data-toggle-key="${k.id}">${k.is_active ? 'Disable' : 'Enable'}</button>
         <button type="button" class="btn btn-secondary btn-sm" data-edit-key="${k.id}">Edit</button>
         <button type="button" class="btn btn-secondary btn-sm" data-reveal-secret="${k.id}">Secret</button>
         <button type="button" class="btn btn-secondary btn-sm" data-rotate-secret="${k.id}">Rotate Secret</button>
         <button type="button" class="btn btn-secondary btn-sm" data-rotate-key="${k.id}">Rotate Key</button>
         <button type="button" class="btn btn-danger btn-sm" data-delete-key="${k.id}">Delete</button>`;

    tr.innerHTML = `
      <td><strong>${escapeHtml(k.name)}</strong></td>
      <td class="font-mono text-sm">${escapeHtml(k.prefix)}…</td>
      <td>${statusBadge}</td>
      <td>${globalRightsHtml}</td>
      <td>${groupPermsHtml}</td>
      <td class="font-mono">${formatNumber(k.owned_endpoint_count)}</td>
      <td class="font-mono text-sm">${k.bound_ips ? `<span class="cell-truncate" title="${escapeHtml(k.bound_ips)}">${escapeHtml(k.bound_ips)}</span>` : '<span class="text-muted">Any</span>'}</td>
      <td class="row-actions"><div class="row-actions-group">${actions}</div></td>`;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('[data-edit-key]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = keysCache.find((k) => k.id === btn.dataset.editKey);
      if (target) openKeyModal(target);
    });
  });

  tbody.querySelectorAll('[data-perms-key]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = keysCache.find((k) => k.id === btn.dataset.permsKey);
      if (target) openKeyPermissionsModal(target);
    });
  });

  tbody.querySelectorAll('[data-toggle-key]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = keysCache.find((k) => k.id === btn.dataset.toggleKey);
      if (!target) return;
      try {
        await apiCall('PUT', `/api/keys/${target.id}`, { is_active: !target.is_active });
        showToast(`Key "${target.name}" ${target.is_active ? 'disabled' : 'enabled'}`, 'success');
        await loadKeys();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  tbody.querySelectorAll('[data-reveal-secret]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = keysCache.find((k) => k.id === btn.dataset.revealSecret);
      if (!target) return;
      try {
        const res = await apiCall('GET', `/api/keys/${target.id}/secret`);
        openSecretRevealModal(
          `Signing Secret — ${res.name}`,
          `Audited secret reveal for key prefix ${res.prefix}….`,
          '',
          res.signing_secret
        );
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  tbody.querySelectorAll('[data-rotate-secret]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = keysCache.find((k) => k.id === btn.dataset.rotateSecret);
      if (!target) return;
      if (!confirm(`Rotate HMAC signing secret for "${target.name}"? Its X-API-Key stays unchanged, but the previous signing secret stops working immediately.`)) return;
      try {
        const res = await apiCall('POST', `/api/keys/${target.id}/rotate-secret`);
        await loadKeys();
        openSecretRevealModal(
          `Signing Secret Rotated — ${res.name}`,
          'Copy the new HMAC signing secret now.',
          '',
          res.signing_secret
        );
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  tbody.querySelectorAll('[data-rotate-key]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = keysCache.find((k) => k.id === btn.dataset.rotateKey);
      if (!target) return;
      if (!confirm(`Rotate both API key and signing secret for "${target.name}"? Previous credentials stop working immediately.`)) return;
      try {
        const minted = await apiCall('POST', `/api/keys/${target.id}/rotate`);
        await loadKeys();
        openSecretRevealModal(
          `Credentials Rotated — ${minted.name}`,
          'Copy both rotated values now — the plaintext API key is shown only once.',
          minted.api_key,
          minted.signing_secret
        );
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });

  tbody.querySelectorAll('[data-delete-key]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = keysCache.find((k) => k.id === btn.dataset.deleteKey);
      if (!target) return;
      if (!confirm(`Delete Daughter API key "${target.name}"?`)) return;
      await attemptDeleteKey(target.id);
    });
  });
}

async function attemptDeleteKey(keyId) {
  try {
    await apiCall('DELETE', `/api/keys/${keyId}`);
    showToast('API key deleted', 'success');
    await Promise.all([loadKeys(), loadEndpoints()]);
  } catch (err) {
    if (err.status === 409 && err.body && Array.isArray(err.body.owned_endpoints)) {
      openReassignKeyModal(keyId, err.body.owned_endpoints);
    } else {
      showToast(err.message, 'error');
    }
  }
}

async function openKeyModal(existing) {
  hideError('key-error');
  await loadGroupsQuiet();
  const isEditingMaster = Boolean(existing && existing.is_master);

  el('kf-id').value = existing ? existing.id : '';
  el('create-key-modal-title').textContent = existing ? `Edit Key: ${existing.name}` : 'Create API Key';
  el('create-key-modal-subtitle').textContent = existing
    ? 'Update network CIDR bindings or active status for this API key.'
    : 'Issue a scoped Daughter API key with optional IP/CIDR bindings and initial List Group permissions.';
  el('kf-submit-btn').textContent = existing ? 'Save Changes' : 'Create Key';

  el('kf-name').value = existing ? existing.name : '';
  el('kf-name').disabled = isEditingMaster;
  el('kf-bound-ips').value = existing ? (existing.bound_ips || '') : '';
  el('kf-active').checked = existing ? Boolean(existing.is_active) : true;

  el('kf-active-group').classList.toggle('hidden', isEditingMaster);
  el('kf-master-note').classList.toggle('hidden', !isEditingMaster);
  el('kf-initial-perms-section').classList.toggle('hidden', Boolean(existing));

  if (!existing) {
    const permsList = el('kf-initial-perms-list');
    if (groupsCache.length === 0) {
      permsList.innerHTML = '<span class="text-muted text-sm">No Source Groups created yet — permissions can also be granted later.</span>';
    } else {
      permsList.innerHTML = groupsCache.map((g) => `
        <div class="perm-matrix-row" data-init-perm-group="${g.id}">
          <strong>${escapeHtml(g.name)}</strong>
          <div class="perm-matrix-toggles">
            <label class="checkbox-label">
              <input type="checkbox" data-init-manage="${g.id}">
              <span>can_manage_sources</span>
            </label>
            <label class="checkbox-label">
              <input type="checkbox" data-init-export="${g.id}">
              <span>can_export</span>
            </label>
          </div>
        </div>`).join('');
    }
  }

  el('create-key-modal').classList.remove('hidden');
}

function closeKeyModal() {
  el('create-key-modal').classList.add('hidden');
}

async function submitKeyForm(event) {
  event.preventDefault();
  hideError('key-error');
  const id = el('kf-id').value;
  const existing = id ? keysCache.find((k) => k.id === id) : null;

  try {
    if (existing) {
      const updatePayload = existing.is_master
        ? { bound_ips: el('kf-bound-ips').value.trim() }
        : {
            name: el('kf-name').value.trim(),
            bound_ips: el('kf-bound-ips').value.trim(),
            is_active: el('kf-active').checked,
          };
      await apiCall('PUT', `/api/keys/${existing.id}`, updatePayload);
      showToast('API key updated', 'success');
      closeKeyModal();
      await loadKeys();
    } else {
      const permissions = [];
      el('kf-initial-perms-list').querySelectorAll('[data-init-perm-group]').forEach((row) => {
        const gid = row.dataset.initPermGroup;
        const canManage = row.querySelector(`[data-init-manage="${gid}"]`)?.checked || false;
        const canExport = row.querySelector(`[data-init-export="${gid}"]`)?.checked || false;
        if (canManage || canExport) {
          permissions.push({
            list_group_id: gid,
            can_manage_sources: canManage,
            can_export: canExport,
          });
        }
      });

      const minted = await apiCall('POST', '/api/keys', {
        name: el('kf-name').value.trim(),
        bound_ips: el('kf-bound-ips').value.trim() || null,
        is_active: el('kf-active').checked,
        permissions,
      });
      closeKeyModal();
      await loadKeys();
      openSecretRevealModal(
        `API Key Created — ${minted.name}`,
        'Copy both values now — the plaintext API key cannot be displayed again.',
        minted.api_key,
        minted.signing_secret
      );
    }
  } catch (err) {
    showError('key-error', err.message);
  }
}

// Daughter Key Permissions Modal
async function openKeyPermissionsModal(targetKey) {
  hideError('kpm-error');
  el('kpm-key-id').value = targetKey.id;
  el('key-permissions-title').textContent = `Permissions: ${targetKey.name}`;
  el('kpm-subtitle').textContent = `Toggle (can_manage_sources, can_export) grants per Source Group for ${targetKey.prefix}….`;
  el('key-permissions-modal').classList.remove('hidden');
  await renderKeyPermissionsMatrix(targetKey.id);
}

async function renderKeyPermissionsMatrix(keyId) {
  const listEl = el('kpm-list');
  listEl.innerHTML = '<span class="text-muted text-sm">Loading permissions...</span>';
  hideError('kpm-error');

  try {
    const [allGroups, grants] = await Promise.all([
      apiCall('GET', '/api/groups'),
      apiCall('GET', `/api/keys/${keyId}/permissions`),
    ]);
    groupsCache = allGroups;

    if (allGroups.length === 0) {
      listEl.innerHTML = '<span class="text-muted text-sm">No Source Groups exist yet.</span>';
      return;
    }

    const grantByGroup = new Map(grants.map((p) => [p.list_group_id, p]));
    listEl.innerHTML = allGroups.map((g) => {
      const perm = grantByGroup.get(g.id);
      const manageChecked = perm && perm.can_manage_sources ? 'checked' : '';
      const exportChecked = perm && perm.can_export ? 'checked' : '';
      return `
        <div class="perm-matrix-row" data-kpm-row="${g.id}">
          <div>
            <strong>${escapeHtml(g.name)}</strong>
            <span class="cell-sub font-mono">${g.id}</span>
          </div>
          <div class="perm-matrix-toggles">
            <label class="checkbox-label">
              <input type="checkbox" data-kpm-manage="${g.id}" ${manageChecked}>
              <span>can_manage_sources</span>
            </label>
            <label class="checkbox-label">
              <input type="checkbox" data-kpm-export="${g.id}" ${exportChecked}>
              <span>can_export</span>
            </label>
          </div>
        </div>`;
    }).join('');

    listEl.querySelectorAll('[data-kpm-row]').forEach((row) => {
      const gid = row.dataset.kpmRow;
      const manageCb = row.querySelector(`[data-kpm-manage="${gid}"]`);
      const exportCb = row.querySelector(`[data-kpm-export="${gid}"]`);

      const onToggle = async () => {
        manageCb.disabled = true;
        exportCb.disabled = true;
        hideError('kpm-error');
        try {
          const currentPerm = grantByGroup.get(gid);
          if (!manageCb.checked && !exportCb.checked) {
            if (currentPerm) {
              await apiCall('DELETE', `/api/keys/${keyId}/permissions/${currentPerm.id}`);
              showToast('Revoked group permission', 'success');
            }
          } else {
            await apiCall('POST', `/api/keys/${keyId}/permissions`, {
              list_group_id: gid,
              can_manage_sources: manageCb.checked,
              can_export: exportCb.checked,
            });
            showToast('Updated group permission', 'success');
          }
          await renderKeyPermissionsMatrix(keyId);
          await loadKeys();
        } catch (err) {
          showError('kpm-error', err.message);
          await renderKeyPermissionsMatrix(keyId);
        }
      };

      manageCb.addEventListener('change', onToggle);
      exportCb.addEventListener('change', onToggle);
    });
  } catch (err) {
    listEl.innerHTML = '';
    showError('kpm-error', err.message);
  }
}

function closeKeyPermissionsModal() {
  el('key-permissions-modal').classList.add('hidden');
}

// Secret Reveal Modal
function openSecretRevealModal(title, subtitle, apiKeyPlain, signingSecretPlain) {
  revealedApiKeyRaw = apiKeyPlain || '';
  revealedSecretRaw = signingSecretPlain || '';

  el('secret-reveal-title').textContent = title;
  el('secret-reveal-subtitle').textContent = subtitle;

  const keyRow = el('minted-api-key-row');
  if (revealedApiKeyRaw) {
    keyRow.classList.remove('hidden');
    el('minted-api-key').textContent = revealedApiKeyRaw;
  } else {
    keyRow.classList.add('hidden');
    el('minted-api-key').textContent = '';
  }

  el('minted-signing-secret').textContent = revealedSecretRaw;
  el('secret-reveal-modal').classList.remove('hidden');
}

function closeSecretRevealModal() {
  revealedApiKeyRaw = '';
  revealedSecretRaw = '';
  el('minted-api-key').textContent = '';
  el('minted-signing-secret').textContent = '';
  el('secret-reveal-modal').classList.add('hidden');
}

// Reassign Key Modal (409 Conflict resolution)
function openReassignKeyModal(keyId, ownedEndpoints) {
  hideError('rkm-error');
  el('rkm-key-id').value = keyId;
  el('rkm-summary').textContent =
    `This Daughter key still owns ${ownedEndpoints.length} export endpoint(s). Select another key to inherit them atomically before deletion:`;
  el('rkm-endpoint-list').innerHTML = ownedEndpoints
    .map((ep) => `<li>${escapeHtml(ep.name)} <span class="text-muted text-sm font-mono">(${ep.id})</span></li>`)
    .join('');

  const candidates = keysCache.filter((k) => k.id !== keyId);
  el('rkm-target-select').innerHTML = candidates
    .map((k) => `<option value="${k.id}">${escapeHtml(k.name)} (${escapeHtml(k.prefix)}…)${k.is_master ? ' — Master' : ''}</option>`)
    .join('');
  el('reassign-key-modal').classList.remove('hidden');
}

function closeReassignKeyModal() {
  el('reassign-key-modal').classList.add('hidden');
}

async function confirmReassignAndDeleteKey() {
  hideError('rkm-error');
  const keyId = el('rkm-key-id').value;
  const targetId = el('rkm-target-select').value;
  if (!targetId) {
    showError('rkm-error', 'Select a target API key.');
    return;
  }
  try {
    await apiCall('DELETE', `/api/keys/${keyId}?reassign_to=${encodeURIComponent(targetId)}`);
    closeReassignKeyModal();
    showToast('Reassigned endpoints and deleted API key', 'success');
    await Promise.all([loadKeys(), loadEndpoints()]);
  } catch (err) {
    showError('rkm-error', err.message);
  }
}

// Runtime Settings
async function loadSettings() {
  if (!me || !me.is_master) return;
  try {
    const s = await apiCall('GET', '/api/settings');
    const grid = el('settings-grid');
    const proxiesHtml = s.trusted_proxies && s.trusted_proxies.length
      ? `<div class="rights-badges">${s.trusted_proxies.map((p) => `<span class="badge badge-scope">${escapeHtml(p)}</span>`).join('')}</div>`
      : '<span class="text-muted">None configured</span>';

    const encHtml = s.encryption_enabled
      ? '<span class="badge badge-status-success">XChaCha20-Poly1305 Active</span>'
      : '<span class="badge badge-status-degraded">Plaintext (Dev Mode)</span>';

    const maxMb = (Number(s.max_decompressed_bytes || 0) / (1024 * 1024)).toFixed(1);
    const kv = (label, valHtml) => `
      <div class="kv-item">
        <span class="kv-key">${escapeHtml(label)}</span>
        <span class="kv-value">${valHtml}</span>
      </div>`;

    grid.innerHTML = [
      kv('Secrets At Rest', encHtml),
      kv('Trusted Proxies', proxiesHtml),
      kv('Cached Unique Domains', `<span class="font-mono">${formatNumber(s.cached_unique_domains_count)}</span>`),
      kv('Signature Max Skew', `<span class="font-mono">${s.signature_max_age_seconds}s</span>`),
      kv('Max Decompressed Feed', `<span class="font-mono">${maxMb} MiB</span>`),
      kv('Fetch Timeout', `<span class="font-mono">${s.fetch_timeout_seconds}s</span>`),
      kv('Feed Rate Limit', `<span class="font-mono">${s.feed_rate_limit_max_requests} req / ${s.feed_rate_limit_window_seconds}s</span>`),
      kv('Scheduler Cadence', `<span class="font-mono">${s.scheduler_tick_seconds}s</span>`),
      kv('Sync Log Retention', `<span class="font-mono">${s.sync_log_retention_days > 0 ? s.sync_log_retention_days + ' days' : 'Unlimited'}</span>`),
      kv('Audit Log Retention', `<span class="font-mono">${s.audit_log_retention_days > 0 ? s.audit_log_retention_days + ' days' : 'Unlimited'}</span>`),
      kv('Entities (Groups / Sources / Endpoints)', `<span class="font-mono">${s.group_count} / ${s.source_count} / ${s.endpoint_count}</span>`),
      kv('Logs Stored (Sync / Audit)', `<span class="font-mono">${formatNumber(s.sync_log_count)} / ${formatNumber(s.audit_log_count)}</span>`),
    ].join('');
  } catch {
    // Non-fatal
  }
}

// ── 6. Audit Logs (Master-only, 6/6 Suite Parity) ───────────────────────────
function toIsoBound(localValue, isUpperInclusive) {
  if (!localValue) return '';
  let normalized = localValue.trim();
  if (!normalized) return '';
  if (isUpperInclusive) {
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(normalized)) {
      normalized += ':59.999';
    } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(normalized)) {
      normalized += '.999';
    }
  }
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString();
}

function updateAuditPaginationUI() {
  el('audit-btn-prev').disabled = auditOffset === 0;
  el('audit-btn-next').disabled = !auditHasMore;
  el('audit-page-indicator').textContent = `Page ${Math.floor(auditOffset / PAGE_SIZE) + 1}`;
}

async function triggerAuditSearch() {
  auditOffset = 0;
  await loadAuditLogs();
}

async function clearAuditFilters() {
  el('audit-key-filter').value = '';
  el('audit-action-filter').value = '';
  el('audit-target-filter').value = '';
  el('audit-ip-filter').value = '';
  el('audit-from-filter').value = '';
  el('audit-until-filter').value = '';
  await triggerAuditSearch();
}

async function loadAuditLogs() {
  if (!me || !me.is_master) return;
  hideError('audit-error');
  try {
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(auditOffset),
    });

    const keyVal = el('audit-key-filter').value.trim();
    const actionVal = el('audit-action-filter').value.trim();
    const targetVal = el('audit-target-filter').value.trim();
    const ipVal = el('audit-ip-filter').value.trim();
    const fromIso = toIsoBound(el('audit-from-filter').value, false);
    const untilIso = toIsoBound(el('audit-until-filter').value, true);

    if (keyVal) params.set('api_key', keyVal);
    if (actionVal) params.set('action_exact', actionVal);
    if (targetVal) params.set('target_resource', targetVal);
    if (ipVal) params.set('client_ip', ipVal);
    if (fromIso) params.set('from', fromIso);
    if (untilIso) params.set('until', untilIso);

    const rows = await apiCall('GET', `/api/audit-logs?${params.toString()}`);
    auditHasMore = rows.length === PAGE_SIZE;
    updateAuditPaginationUI();

    const tbody = el('audit-logs-body');
    tbody.innerHTML = '';
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="table-empty">No audit log entries match the active filters.</td></tr>';
      return;
    }

    for (const entry of rows) {
      const tr = document.createElement('tr');
      const ts = entry.timestamp || entry.created_at;
      const actorTitle = `${entry.api_key_name} (${entry.api_key_prefix}…)`;
      const targetStr = entry.target_resource || '—';
      const detailsStr = entry.details || '—';

      tr.innerHTML = `
        <td class="text-sm text-muted" title="${escapeHtml(ts)}">${escapeHtml(formatTimestamp(ts))}</td>
        <td class="text-sm" title="${escapeHtml(actorTitle)}">${escapeHtml(entry.api_key_name)} <span class="text-muted font-mono">(${escapeHtml(entry.api_key_prefix)}…)</span></td>
        <td class="font-mono text-sm" title="${escapeHtml(entry.client_ip)}">${escapeHtml(entry.client_ip)}</td>
        <td><span class="badge ${getAuditBadgeClass(entry.action)}">${escapeHtml(entry.action)}</span></td>
        <td class="font-mono text-sm" title="${escapeHtml(targetStr)}">${escapeHtml(targetStr)}</td>
        <td class="text-sm" title="${escapeHtml(detailsStr)}">${escapeHtml(detailsStr)}</td>`;
      tbody.appendChild(tr);
    }
  } catch (err) {
    showError('audit-error', err.message);
  }
}

// ── Modal Close & Event Wiring ──────────────────────────────────────────────
function closeAllModals() {
  closeGroupModal();
  closeSourceModal();
  closeExclusionModal();
  closeExclusionSourceModal();
  closeBulkDomainsModal();
  closeEndpointModal();
  closePreviewEndpointModal();
  closeTransferOwnerModal();
  closeKeyModal();
  closeKeyPermissionsModal();
  closeSecretRevealModal();
  closeReassignKeyModal();
}

function wireBackdropClose(modalId, closeFn) {
  el(modalId).addEventListener('click', (event) => {
    if (event.target.id === modalId) closeFn();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  if (window.location.protocol === 'file:') {
    showError(
      'login-error',
      'Open Simply DNS List via its HTTP/HTTPS server URL rather than file:// so signed API calls can execute.'
    );
    el('login-form').querySelectorAll('input, button').forEach((node) => { node.disabled = true; });
    return;
  }

  el('login-api-base').value = Session.apiBaseOverride;

  el('login-form').addEventListener('submit', (event) => {
    event.preventDefault();
    Session.setApiBaseOverride(el('login-api-base').value);
    tryLogin(el('login-api-key').value.trim(), el('login-signing-secret').value.trim());
  });

  el('refresh-btn').addEventListener('click', async () => {
    const activeBtn = document.querySelector('.tab-btn.active');
    if (!activeBtn) return;
    const btn = el('refresh-btn');
    btn.disabled = true;
    try {
      await loadActiveTabData(activeBtn.dataset.tab);
      showToast('Dashboard refreshed', 'success');
    } catch (err) {
      showToast(`Refresh failed: ${err.message}`, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  el('logout-btn').addEventListener('click', logout);

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      activateTab(btn.dataset.tab);
      try {
        await loadActiveTabData(btn.dataset.tab);
      } catch (err) {
        showToast(`Failed to load tab: ${err.message}`, 'error');
      }
    });
  });

  window.addEventListener('scroll', () => {
    el('top-bar').classList.toggle('stuck', window.scrollY > 4);
  }, { passive: true });

  // 1. Source Groups & Sources wiring
  el('btn-open-create-group').addEventListener('click', () => openGroupModal(null));
  el('group-modal-close').addEventListener('click', closeGroupModal);
  el('gm-cancel-btn').addEventListener('click', closeGroupModal);
  wireBackdropClose('group-modal', closeGroupModal);
  el('group-form').addEventListener('submit', submitGroupForm);
  el('gm-interval-preset').addEventListener('change', () =>
    syncIntervalPresetToInput(el('gm-interval-preset'), el('gm-interval-seconds'))
  );
  el('gm-interval-seconds').addEventListener('input', () =>
    syncIntervalInputToPreset(el('gm-interval-preset'), el('gm-interval-seconds'))
  );

  el('btn-refresh-selected-group').addEventListener('click', () => {
    if (selectedGroupId) triggerGroupRefresh(selectedGroupId, el('btn-refresh-selected-group'));
  });
  el('btn-open-add-source').addEventListener('click', () => {
    if (selectedGroupId) openSourceModal(selectedGroupId, null, false);
  });
  el('source-modal-close').addEventListener('click', closeSourceModal);
  el('sm-cancel-btn').addEventListener('click', closeSourceModal);
  wireBackdropClose('source-modal', closeSourceModal);
  el('sm-kind').addEventListener('change', updateSourceKindVisibility);
  el('sm-test-view-mode').addEventListener('change', updateSourceSampleViewMode);
  el('btn-source-test-fetch').addEventListener('click', runSourceTestFetch);
  el('source-form').addEventListener('submit', submitSourceForm);

  // 2. Exclusions wiring
  el('btn-open-create-exclusion').addEventListener('click', () => openExclusionModal(null));
  el('exclusion-modal-close').addEventListener('click', closeExclusionModal);
  el('xm-cancel-btn').addEventListener('click', closeExclusionModal);
  wireBackdropClose('exclusion-modal', closeExclusionModal);
  el('xm-interval-preset').addEventListener('change', () =>
    syncIntervalPresetToInput(el('xm-interval-preset'), el('xm-interval-seconds'))
  );
  el('xm-interval-seconds').addEventListener('input', () =>
    syncIntervalInputToPreset(el('xm-interval-preset'), el('xm-interval-seconds'))
  );
  el('btn-exclusion-test-url').addEventListener('click', runExclusionTestUrl);
  el('exclusion-form').addEventListener('submit', submitExclusionForm);

  el('btn-refresh-selected-exclusion').addEventListener('click', async () => {
    if (!selectedExclusionId) return;
    const btn = el('btn-refresh-selected-exclusion');
    btn.disabled = true;
    try {
      const res = await apiCall('POST', `/api/exclusions/${selectedExclusionId}/refresh`);
      showToast(
        `Exclusion sync ${res.status}: ${formatNumber(res.total_domains_count)} remote domains (${res.duration_ms} ms)`,
        res.status === 'FAILED' ? 'error' : 'success'
      );
      await Promise.all([loadExclusions(), loadEndpoints()]);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });
  el('btn-open-add-exclusion-source').addEventListener('click', () => {
    if (selectedExclusionId) openExclusionSourceModal(selectedExclusionId, null);
  });
  el('exclusion-source-modal-close').addEventListener('click', closeExclusionSourceModal);
  el('xsm-cancel-btn').addEventListener('click', closeExclusionSourceModal);
  wireBackdropClose('exclusion-source-modal', closeExclusionSourceModal);
  el('exclusion-source-form').addEventListener('submit', submitExclusionSourceForm);

  el('btn-open-bulk-domains').addEventListener('click', () => {
    if (selectedExclusionId) openBulkDomainsModal(selectedExclusionId);
  });
  el('bulk-domains-modal-close').addEventListener('click', closeBulkDomainsModal);
  el('bdm-cancel-btn').addEventListener('click', closeBulkDomainsModal);
  wireBackdropClose('bulk-domains-modal', closeBulkDomainsModal);
  el('bulk-domains-form').addEventListener('submit', submitBulkDomainsForm);
  el('exclusion-entry-filter').addEventListener('input', renderFilteredExclusionEntries);

  // 3. Export Endpoints wiring
  el('btn-open-create-endpoint').addEventListener('click', () => openEndpointModal(null));
  el('endpoint-modal-close').addEventListener('click', closeEndpointModal);
  el('epm-cancel-btn').addEventListener('click', closeEndpointModal);
  wireBackdropClose('endpoint-modal', closeEndpointModal);
  el('endpoint-form').addEventListener('submit', submitEndpointForm);

  el('preview-endpoint-close').addEventListener('click', closePreviewEndpointModal);
  el('pm-done-btn').addEventListener('click', closePreviewEndpointModal);
  wireBackdropClose('preview-endpoint-modal', closePreviewEndpointModal);
  el('pm-format-select').addEventListener('change', refreshEndpointPreview);
  el('pm-limit-select').addEventListener('change', refreshEndpointPreview);
  el('btn-pm-copy-url').addEventListener('click', () =>
    copyText(el('pm-feed-url').textContent, el('btn-pm-copy-url'))
  );
  el('btn-pm-copy-exceptions').addEventListener('click', () =>
    copyText(el('pm-exceptions-url').textContent, el('btn-pm-copy-exceptions'))
  );
  el('btn-pm-copy-standalone').addEventListener('click', () =>
    copyText(el('pm-standalone-url').textContent, el('btn-pm-copy-standalone'))
  );
  el('btn-pm-copy-body').addEventListener('click', () =>
    copyText(el('pm-output-pre').textContent, el('btn-pm-copy-body'))
  );

  el('transfer-owner-close').addEventListener('click', closeTransferOwnerModal);
  el('tom-cancel-btn').addEventListener('click', closeTransferOwnerModal);
  wireBackdropClose('transfer-owner-modal', closeTransferOwnerModal);
  el('transfer-owner-form').addEventListener('submit', submitTransferOwnerForm);

  // 4. Sync Logs wiring
  const triggerSyncSearch = async () => {
    syncOffset = 0;
    await loadSyncLogs();
  };
  el('sync-group-filter').addEventListener('change', triggerSyncSearch);
  el('sync-status-filter').addEventListener('change', triggerSyncSearch);
  el('sync-trigger-filter').addEventListener('change', triggerSyncSearch);
  el('sync-refresh-btn').addEventListener('click', loadSyncLogs);
  el('sync-clear-btn').addEventListener('click', async () => {
    el('sync-group-filter').value = '';
    el('sync-status-filter').value = '';
    el('sync-trigger-filter').value = '';
    await triggerSyncSearch();
  });
  el('sync-btn-prev').addEventListener('click', () => {
    syncOffset = Math.max(0, syncOffset - PAGE_SIZE);
    loadSyncLogs();
  });
  el('sync-btn-next').addEventListener('click', () => {
    if (!syncHasMore) return;
    syncOffset += PAGE_SIZE;
    loadSyncLogs();
  });

  // 5. API Keys & Modals wiring
  el('btn-open-create-key').addEventListener('click', () => openKeyModal(null));
  el('create-key-close-x').addEventListener('click', closeKeyModal);
  el('kf-cancel').addEventListener('click', closeKeyModal);
  wireBackdropClose('create-key-modal', closeKeyModal);
  el('key-form').addEventListener('submit', submitKeyForm);

  el('key-permissions-close').addEventListener('click', closeKeyPermissionsModal);
  el('kpm-done-btn').addEventListener('click', closeKeyPermissionsModal);
  wireBackdropClose('key-permissions-modal', closeKeyPermissionsModal);

  el('secret-reveal-close').addEventListener('click', closeSecretRevealModal);
  el('minted-key-dismiss').addEventListener('click', closeSecretRevealModal);
  wireBackdropClose('secret-reveal-modal', closeSecretRevealModal);
  el('btn-copy-minted-key').addEventListener('click', () =>
    copyText(revealedApiKeyRaw, el('btn-copy-minted-key'))
  );
  el('btn-copy-minted-secret').addEventListener('click', () =>
    copyText(revealedSecretRaw, el('btn-copy-minted-secret'))
  );

  el('reassign-key-close').addEventListener('click', closeReassignKeyModal);
  el('rkm-cancel-btn').addEventListener('click', closeReassignKeyModal);
  wireBackdropClose('reassign-key-modal', closeReassignKeyModal);
  el('rkm-confirm-btn').addEventListener('click', confirmReassignAndDeleteKey);

  // 6. Audit Logs wiring
  el('audit-search-btn').addEventListener('click', triggerAuditSearch);
  el('audit-clear-btn').addEventListener('click', clearAuditFilters);
  ['audit-key-filter', 'audit-action-filter', 'audit-target-filter', 'audit-ip-filter'].forEach((id) => {
    el(id).addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        triggerAuditSearch();
      }
    });
  });
  ['audit-from-filter', 'audit-until-filter'].forEach((id) => {
    el(id).addEventListener('change', triggerAuditSearch);
  });
  el('audit-btn-prev').addEventListener('click', () => {
    auditOffset = Math.max(0, auditOffset - PAGE_SIZE);
    loadAuditLogs();
  });
  el('audit-btn-next').addEventListener('click', () => {
    if (!auditHasMore) return;
    auditOffset += PAGE_SIZE;
    loadAuditLogs();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && document.querySelector('.modal-overlay:not(.hidden)')) {
      closeAllModals();
    }
  });

  if (Session.isSet()) {
    tryLogin(Session.apiKey, Session.signingSecret);
  }
});
