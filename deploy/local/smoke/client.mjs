// Runs inside the `clients` container (no route to the internet, trusts only the local CA): real terraform, npm
// and crane flows through Yardlock. Progress goes to stderr, the result table as JSON to stdout.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const HOST = process.env.YARDLOCK_LOCAL_HOSTPORT;
const BASE = `https://${HOST}`;
const TF = { name: 'hashicorp/null', ok: '3.2.4', blocked: '3.2.3' };
const NPM = { name: 'is-number', ok: '7.0.0', blocked: '6.0.0' };
const OCI = { name: 'docker.io/library/hello-world', tag: 'latest', blocked: 'library/alpine:3.20' };
const WAIT_MS = 8 * 60 * 1000;

const tokens = {};
for (const line of fs.readFileSync('/run/secrets/yardlock/tokens.env', 'utf8').split('\n')) {
  const i = line.indexOf('=');
  if (i > 0) tokens[line.slice(0, i).replace(/_TOKEN$/, '').toLowerCase()] = line.slice(i + 1).trim();
}

const results = [];
const log = (msg) => process.stderr.write(`${msg}\n`);
function record(step, ok, detail = '') {
  results.push({ step, ok, detail });
  log(`${ok ? 'PASS' : 'FAIL'}  ${step}${detail ? ` (${detail})` : ''}`);
  return ok;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function http(user, method, url, body) {
  const headers = { Authorization: `Bearer ${tokens[user]}` };
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(url.startsWith('http') ? url : BASE + url, {
    method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'manual',
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text, headers: res.headers };
}
const api = (user, method, p, body) => http(user, method, `/api/v1${p}`, body);

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 10 * 60 * 1000, ...opts });
  return { code: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
}

function tempDir(name) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `${name}-`));
  return d;
}

// --- terraform / npm / crane helpers ---------------------------------------------------------------

function terraform(feed, version, user = 'alice') {
  const dir = tempDir(`tf-${feed}-${version}`);
  const rc = path.join(dir, 'cli.tfrc');
  fs.writeFileSync(rc, `provider_installation {
  network_mirror { url = "${BASE}/${feed}/terraform/providers/" }
  direct { exclude = ["*/*"] }
}
credentials "${HOST}" { token = "${tokens[user]}" }
`, { mode: 0o600 });
  fs.writeFileSync(path.join(dir, 'main.tf'), `terraform {
  required_providers {
    null = { source = "${TF.name}", version = "= ${version}" }
  }
}
`);
  const r = run('terraform', ['init', '-input=false', '-no-color'], { cwd: dir, env: { ...process.env, TF_CLI_CONFIG_FILE: rc, TF_IN_AUTOMATION: '1' } });
  let lock = '';
  try { lock = fs.readFileSync(path.join(dir, '.terraform.lock.hcl'), 'utf8'); } catch { /* none */ }
  return { ...r, lock };
}

function npmInstall(feed, version, user = 'alice') {
  const dir = tempDir(`npm-${feed}-${version}`);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'smoke', version: '1.0.0', private: true }));
  fs.writeFileSync(path.join(dir, '.npmrc'), `registry=${BASE}/${feed}/npm/
//${HOST}/${feed}/npm/:_authToken=${tokens[user]}
`, { mode: 0o600 });
  const r = run('npm', ['install', '--no-save', '--prefer-online', '--cache', path.join(dir, '.cache'), `${NPM.name}@${version}`], { cwd: dir });
  if (r.code === 0) {
    const check = run('node', ['-e', `process.exit(require('${NPM.name}')(5) ? 0 : 1)`], { cwd: dir });
    if (check.code !== 0) return { code: 1, out: `${r.out}\nmodule does not work: ${check.out}` };
  }
  return r;
}

let craneReady = false;
function crane(args) {
  if (!craneReady) {
    const r = run('crane', ['auth', 'login', HOST, '-u', 'alice', '--password-stdin'], { input: tokens.alice });
    if (r.code !== 0) throw new Error(`crane auth login: ${r.out}`);
    craneReady = true;
  }
  return run('crane', args);
}

// --- request flow --------------------------------------------------------------------------------

async function createRequest(user, feed, items, reason) {
  const r = await api(user, 'POST', '/requests', { items, feeds: [feed], reason });
  if (r.status !== 201) throw new Error(`create ${feed} request: ${r.status} ${r.text}`);
  return r.json;
}

const itemKey = (it) => `${it.version.format}:${it.version.package}`;

// waitItems polls until every item is decided; items needing review are approved by `approver` (if given).
async function waitItems(id, approver) {
  const deadline = Date.now() + WAIT_MS;
  let approved = false;
  for (;;) {
    const r = await api('alice', 'GET', `/requests/${id}`);
    const items = r.json?.items || [];
    const pending = items.filter((it) => it.status === 'pending');
    const review = pending.filter((it) => it.outcome && it.outcome.kind === 'needs_review');
    if (pending.length === 0) return r.json;
    if (approver && !approved && review.length === pending.length) {
      const d = await api(approver, 'POST', `/requests/${id}/decision`, { kind: 'approve', reason: 'local smoke', item_ids: review.map((it) => it.id) });
      if (d.status !== 200) throw new Error(`${approver} approve: ${d.status} ${d.text}`);
      log(`      ${approver} approved ${review.map(itemKey).join(', ')}`);
      approved = true;
    }
    if (Date.now() > deadline) throw new Error(`request ${id} still pending: ${JSON.stringify(items.map((it) => [itemKey(it), it.status, it.version.state, it.outcome?.kind]))}`);
    await sleep(2000);
  }
}

async function until(what, fn) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const last = await fn();
    if (last.ok) return last;
    if (Date.now() > deadline) return last;
    await sleep(3000);
  }
}

const requestURL = (text) => (text.match(new RegExp(`${BASE.replace(/[.]/g, '\\.')}/requests/new\\?[^\\s"'<>;]+`)) || [])[0];

async function main() {
  for (const [user, group] of [['alice', 'developers'], ['bob', 'sandbox-approvers'], ['carol', 'prod-approvers'], ['dana', 'revokers'], ['eve', 'admins']]) {
    const r = await api(user, 'GET', '/me');
    record(`/me as ${user}`, r.status === 200 && (r.json?.groups || []).includes(group), `${r.status} ${(r.json?.groups || []).join(',')}`);
  }

  // Unapproved versions are refused with the request link.
  const tfMeta = await http('alice', 'GET', `/sandbox/terraform/providers/registry.terraform.io/${TF.name}/${TF.blocked}.json`);
  record(`terraform ${TF.name} ${TF.blocked} blocked in sandbox`, tfMeta.status === 404 && !!tfMeta.headers.get('x-yardlock-request-url'),
    `${tfMeta.status} ${tfMeta.headers.get('x-yardlock-request-url') || 'no request URL'}`);
  const tfBlocked = terraform('sandbox', TF.blocked);
  record(`terraform init ${TF.blocked} fails`, tfBlocked.code !== 0 && /not found|could not|no available/i.test(tfBlocked.out), `exit ${tfBlocked.code}`);
  const npmBlocked = npmInstall('sandbox', NPM.blocked);
  // Once another version is approved npm only sees a filtered packument (ETARGET); the tarball route carries the link.
  const npmTarball = await http('alice', 'GET', `/sandbox/npm/${NPM.name}/-/${NPM.name}-${NPM.blocked}.tgz`);
  const npmLink = requestURL(npmBlocked.out) || npmTarball.headers.get('x-yardlock-request-url');
  record(`npm install ${NPM.name}@${NPM.blocked} blocked with request URL`, npmBlocked.code !== 0 && npmTarball.status === 404 && !!npmLink, npmLink || npmBlocked.out.slice(-300));
  const ociBlocked = crane(['manifest', `${HOST}/sandbox/${OCI.blocked}`]);
  record(`crane manifest ${OCI.blocked} blocked with request URL`, ociBlocked.code !== 0 && !!requestURL(ociBlocked.out), requestURL(ociBlocked.out) || ociBlocked.out.slice(-300));

  // alice requests one version per format into sandbox; the policy auto-approves clean scans, bob approves the rest.
  const sandbox = await createRequest('alice', 'sandbox', [
    { format: 'terraform', package: TF.name, version: TF.ok },
    { format: 'npm', package: NPM.name, version: NPM.ok },
    { format: 'oci', package: OCI.name, version: OCI.tag },
  ], 'local smoke: sandbox');
  log(`      sandbox request ${sandbox.id}`);
  const decided = await waitItems(sandbox.id, 'bob');
  const ociDigest = decided.items.find((it) => it.version.format === 'oci')?.version.version;
  for (const it of decided.items) {
    const how = (decided.decisions || []).some((d) => d.request_item_id === it.id && d.decider?.subject === 'oidc:bob') ? 'approved by bob' : 'auto-approved by policy';
    const scans = (decided.scans || []).filter((s) => s.version_id === it.version.id).map((s) => `${s.scanner}=${s.status}`).join(' ');
    record(`sandbox ${itemKey(it)} ${it.version.version.slice(0, 19)} approved`, it.status === 'approved', `${how}; ${scans || 'no scans'}`);
  }

  // Clients fetch through Yardlock (blob promotion to approved/ can lag the decision by a few seconds).
  const tfOK = await until('terraform', async () => {
    const r = terraform('sandbox', TF.ok);
    return { ok: r.code === 0 && r.lock.includes(`version     = "${TF.ok}"`) && r.lock.includes('h1:'), r };
  });
  record(`terraform init ${TF.name} ${TF.ok} via sandbox mirror`, tfOK.ok, tfOK.ok ? 'lock file pins the version with h1:' : tfOK.r.out.slice(-400));
  const npmOK = await until('npm', async () => {
    const r = npmInstall('sandbox', NPM.ok);
    return { ok: r.code === 0, r };
  });
  record(`npm install ${NPM.name}@${NPM.ok} via sandbox`, npmOK.ok, npmOK.ok ? 'module loads' : npmOK.r.out.slice(-400));
  const ref = `${HOST}/sandbox/library/hello-world@${ociDigest}`;
  const ociOK = await until('crane', async () => {
    const r = crane(['pull', '--platform', 'linux/arm64', ref, path.join(tempDir('oci'), 'img.tar')]);
    return { ok: r.code === 0, r };
  });
  record(`crane pull hello-world@${(ociDigest || '').slice(0, 19)} via sandbox`, ociOK.ok, ociOK.ok ? 'image pulled' : ociOK.r.out.slice(-400));

  // prod: same npm version, policy sends it to review; only carol (prod-approvers) may approve.
  const prod = await createRequest('alice', 'prod', [{ format: 'npm', package: NPM.name, version: NPM.ok }], 'local smoke: prod');
  log(`      prod request ${prod.id}`);
  const review = await until('prod review', async () => {
    const r = await api('alice', 'GET', `/requests/${prod.id}`);
    const it = r.json?.items?.[0];
    return { ok: it?.outcome?.kind === 'needs_review', it };
  });
  record('prod request needs review', review.ok, review.it?.outcome?.kind || review.it?.status);
  const npmProdBlocked = npmInstall('prod', NPM.ok);
  record('npm install from prod blocked before approval', npmProdBlocked.code !== 0 && !!requestURL(npmProdBlocked.out), requestURL(npmProdBlocked.out) || '');
  const self = await api('alice', 'POST', `/requests/${prod.id}/decision`, { kind: 'approve', reason: 'self' });
  record('alice cannot approve her own request', self.status === 403, `${self.status} ${self.json?.code || ''}`);
  const byBob = await api('bob', 'POST', `/requests/${prod.id}/decision`, { kind: 'approve', reason: 'not my feed' });
  record('bob (sandbox+staging approver) cannot approve prod', byBob.status === 403, `${byBob.status} ${byBob.json?.code || ''}`);
  const byCarol = await api('carol', 'POST', `/requests/${prod.id}/decision`, { kind: 'approve', reason: 'local smoke prod', expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString() });
  record('carol (prod approver) approves prod', byCarol.status === 200, `${byCarol.status}`);
  const npmProd = await until('npm prod', async () => {
    const r = npmInstall('prod', NPM.ok);
    return { ok: r.code === 0, r };
  });
  record(`npm install ${NPM.name}@${NPM.ok} via prod`, npmProd.ok, npmProd.ok ? 'module loads' : npmProd.r.out.slice(-400));

  const verify = await api('eve', 'GET', '/audit/verify');
  record('audit chain verifies (API, as eve)', verify.status === 200 && verify.json?.ok !== false, `${verify.status} ${verify.text.slice(0, 120)}`);
}

try {
  await main();
} catch (e) {
  record('smoke aborted', false, String(e?.message || e).slice(0, 500));
}
process.stdout.write(JSON.stringify(results));
process.exit(results.every((r) => r.ok) ? 0 : 1);
