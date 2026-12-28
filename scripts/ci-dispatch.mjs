#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all required peer Layer checks/runs are success.
import { execFileSync } from 'node:child_process';

const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  GITHUB_REF = '',
  GITHUB_EVENT_NAME = '',
  GITHUB_EVENT_BEFORE = '',
  HEAD_SHA,
  GITHUB_SHA,
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  WAIT_RUN_TITLES = '',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
  FILTER_PEERS_BY_PATHS = 'false',
} = process.env;

const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const waitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);

if (!GITHUB_SERVER_URL || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}
if (!GITHUB_SERVER_URL.startsWith('https://')) {
  console.error(`GITHUB_SERVER_URL must use https://: ${GITHUB_SERVER_URL}`);
  process.exit(1);
}
if (!/^[0-9a-f]{40}$/i.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9._-]+\.yml$/.test(file)) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = body.workflow_runs || [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload,
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

const RUST_PATH_RE = /^(src\/|tests\/|vendor\/|Cargo\.toml$|Cargo\.lock$|\.cargo\/|\.githooks\/|\.forgejo\/workflows\/|\.github\/workflows\/|scripts\/|Dockerfile|docker-compose\.yml$|\.dockerignore$)/;
const WEB_PATH_RE = /^(static\/|public\/|frontend\/|tests_blackbox\/|scripts\/|\.forgejo\/workflows\/|\.github\/workflows\/|.*\.(html|css|js|mjs)$)/;
const ZERO_SHA = '0000000000000000000000000000000000000000';

function detectChangedFiles() {
  if (FILTER_PEERS_BY_PATHS !== 'true') return null;
  if (GITHUB_EVENT_NAME === 'workflow_dispatch' || GITHUB_REF.startsWith('refs/tags/')) {
    return null;
  }
  const before = GITHUB_EVENT_BEFORE.trim();
  if (!/^[0-9a-f]{40}$/i.test(before) || before === ZERO_SHA) {
    return null;
  }
  try {
    const out = execFileSync('git', ['diff', '--name-only', before, sha], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const files = out.split('\n').map((s) => s.trim()).filter(Boolean);
    return files.length > 0 ? files : null;
  } catch {
    return null;
  }
}

function isContextRequired(ctx, changedFiles) {
  if (!changedFiles) return true;
  if (ctx.startsWith('CI Rust') || ctx.startsWith('CI Fmt') || ctx.startsWith('CI Audit')) {
    return changedFiles.some((f) => RUST_PATH_RE.test(f));
  }
  if (ctx.startsWith('CI Web')) {
    return changedFiles.some((f) => WEB_PATH_RE.test(f));
  }
  return true;
}

async function main() {
  let byCtx = new Map();
  let byTitle = new Map();
  const changedFiles = detectChangedFiles();
  if (changedFiles) {
    console.log(`Changed files (${changedFiles.length}): ${changedFiles.slice(0, 10).join(', ')}`);
  }

  if (waitCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    byCtx = new Map((body.statuses || []).map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of waitCtxs) {
    if (!isContextRequired(ctx, changedFiles)) {
      console.log(`Peer status ${ctx}: not required for changed paths; skipping.`);
      continue;
    }
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  const branchUrl = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/branches/${encodeURIComponent(DISPATCH_REF)}`;
  const branch = await fetchJsonWithFallback(branchUrl).catch(() => null);
  const tip = typeof branch?.commit?.id === 'string' ? branch.commit.id.trim() : '';
  if (/^[0-9a-f]{40}$/i.test(tip) && tip.toLowerCase() !== sha.toLowerCase()) {
    console.log(`Branch ${DISPATCH_REF} moved to ${tip}; skipping stale dispatch for ${sha}.`);
    return;
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
