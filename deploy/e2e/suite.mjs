// End-to-end suite against a running Yardlock (deploy/e2e/run.sh). Node 22, no dependencies.
// Env: E2E_URL, E2E_CREDS (dir with passwords + tokens.env), E2E_RESULTS (dir), E2E_HOOK (hook.sh), E2E_CLEANUP=1
// (revoke what the suite approved and its tokens, reject its held requests, then exit). E2E_NPM_REGISTRY (registry
// read for publish times, default registry.npmjs.org). Writes suite.junit.xml and suite.md; exit 1 on any failure.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const URL_ = (process.env.E2E_URL || '').replace(/\/$/, '');
const HOST = new URL(URL_).host;
const CREDS = process.env.E2E_CREDS;
const OUT = process.env.E2E_RESULTS;
const HOOK = process.env.E2E_HOOK;
const WAIT_MS = Number(process.env.E2E_WAIT_MS || 10 * 60 * 1000);
const STATE = path.join(OUT, 'state.json'); // versions approved by earlier runs, for cleanup

// Dedicated e2e package set (the local smoke uses hashicorp/null 3.2.3-3.2.4, is-number, hello-world, alpine).
// Revoked versions can never be requested again (ADR 0004), so each slot rotates to its next candidate.
const SLOTS = {
  npm: { format: 'npm', name: 'ms', versions: ['2.1.3', '2.1.2', '2.1.1', '2.1.0', '2.0.0', '1.0.0', '0.7.3', '0.7.2', '0.7.1'], blocked: '0.7.0' },
  // Each run revokes one version for good, so this slot takes every stable kleur version the catalog knows (21).
  revoke: { format: 'npm', name: 'kleur', versions: 'catalog' },
  tf: { format: 'terraform', name: 'hashicorp/null', versions: ['3.2.2', '3.2.1', '3.2.0', '3.1.1', '3.1.0', '3.0.0'] },
  oci: { format: 'oci', name: 'docker.io/library/busybox', versions: ['1.37.0', '1.36.1', '1.36.0', '1.35.0', '1.34.1'] },
  go: { format: 'go', name: 'github.com/google/uuid', versions: ['v1.6.0', 'v1.5.0', 'v1.4.0', 'v1.3.1', 'v1.3.0', 'v1.2.0'], blocked: 'v1.1.0' },
  // A module with no providers, so terraform init downloads only the module (GitHub source, codeload tarball).
  // Chart repository alias jetstack (the local stack's YARDLOCK_HELM_REPOSITORIES; config.helm.repositories in k8s).
  helm: { format: 'helm', name: 'jetstack/cert-manager', versions: ['v1.19.6', 'v1.19.5', 'v1.19.4', 'v1.19.3', 'v1.19.2', 'v1.19.1'], blocked: 'v1.18.6' },
  tfmod: { format: 'terraform-module', name: 'cloudposse/label/null', versions: ['0.25.0', '0.24.1', '0.24.0', '0.23.0', '0.22.1', '0.22.0'], blocked: '0.21.0' },
};
// End-of-life image, one platform only (linux/arm64 manifest of node:14-alpine) to keep the download small.
const EOL = { format: 'oci', name: 'docker.io/library/node', version: 'sha256:3380ed827b250d2db2bd38c15f090af2b303b3c9ebb42f5927cb5b9adeea7a6e' };
const REJECT = { format: 'terraform', name: 'hashicorp/time', version: '0.12.1' };
// Publishes several times a week (small, no dependencies), so some version is always inside a 7d release-age gate.
const HOLD = { format: 'npm', name: 'electron-to-chromium' };
const NPM_REGISTRY = (process.env.E2E_NPM_REGISTRY || 'https://registry.npmjs.org').replace(/\/$/, '');
const TOKEN_RE = /^ylk_[0-9A-Za-z]{43}$/;
const PREASSIGN = 'e2e-preassign@yardlock.test';
const ALL_FEEDS = ['sandbox', 'staging', 'prod'];
// The deployed policy's required_scanners (check kinds or names), as in examples/policy/standard.yaml.
const REQUIRED = { oci: ['integrity', 'vulnerability', 'eol'], npm: ['integrity', 'vulnerability', 'malware'], terraform: ['integrity'],
  go: ['integrity', 'vulnerability'], 'terraform-module': ['integrity'], helm: ['integrity', 'misconfiguration'] };

const readKV = (f, sep) => Object.fromEntries(fs.readFileSync(path.join(CREDS, f), 'utf8').split('\n').filter(Boolean)
  .map((l) => { const i = l.indexOf(sep); return [l.slice(0, i).replace(/_TOKEN$/, '').toLowerCase(), l.slice(i + 1).trim()]; }));
const tokens = readKV('tokens.env', '=');
const passwords = readKV('passwords', ' ');

// ---------------------------------------------------------------- results

const cases = [];
let current = 'setup';
const log = (m) => process.stderr.write(`${m}\n`);
function record(name, status, detail = '', ms = 0) {
  cases.push({ group: current, name, status, detail: String(detail).replace(/\s+/g, ' ').slice(0, 600), ms });
  log(`${status.padEnd(4)}  [${current}] ${name}${detail ? `  (${String(detail).slice(0, 200)})` : ''}`);
  return status === 'PASS';
}
const check = (name, ok, detail) => record(name, ok ? 'PASS' : 'FAIL', detail);
const skip = (name, why) => record(name, 'SKIP', why);
async function group(name, fn) {
  current = name;
  const t0 = Date.now();
  try { await fn(); } catch (e) { record(`${name} aborted`, 'FAIL', e?.stack || e); }
  log(`      ${name}: ${((Date.now() - t0) / 1000).toFixed(1)}s`);
}

// ---------------------------------------------------------------- HTTP

class Jar {
  constructor() { this.c = {}; }
  take(res) {
    for (const h of res.headers.getSetCookie()) {
      const [kv, ...attrs] = h.split(';');
      const i = kv.indexOf('=');
      const k = kv.slice(0, i).trim();
      const expired = attrs.some((a) => /max-age=0|expires=thu, 01 jan 1970/i.test(a.trim())) || kv.slice(i + 1) === '';
      if (expired) delete this.c[k]; else this.c[k] = kv.slice(i + 1);
    }
  }
  header() { return Object.entries(this.c).map(([k, v]) => `${k}=${v}`).join('; '); }
}

async function http(method, url, { token, jar, body, form, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  if (jar && Object.keys(jar.c).length) h.Cookie = jar.header();
  if (jar && method !== 'GET') h['X-Yardlock-CSRF'] = '1';
  let payload;
  if (body !== undefined) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(form).toString(); }
  const res = await fetch(url.startsWith('http') ? url : URL_ + url, { method, headers: h, body: payload, redirect: 'manual' });
  if (jar) jar.take(res);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text, headers: res.headers, location: res.headers.get('location') };
}
const api = (user, method, p, body) => http(method, `/api/v1${p}`, { token: tokens[user], body });
const sapi = (jar, method, p, body) => http(method, `/api/v1${p}`, { jar, body });
const tapi = (secret, method, p, body) => http(method, `/api/v1${p}`, { token: secret, body });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const enc = encodeURIComponent;

// OIDC authorization-code flow through the gateway and the test IdP, as a browser does it.
async function login(user, provider = 'default', password = passwords[user]) {
  const jar = new Jar();
  const start = await http('GET', `/auth/login?provider=${provider}`, { jar });
  if (start.status !== 302 || !start.location) throw new Error(`/auth/login: ${start.status}`);
  const authz = new URL(start.location, URL_);
  const page = await http('GET', authz.href, { jar });
  if (page.status !== 200) throw new Error(`IdP authorize page: ${page.status}`);
  const form = {};
  for (const m of page.text.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) form[m[1]] = m[2].replace(/&amp;/g, '&').replace(/&#43;/g, '+');
  const post = await http('POST', authz.origin + authz.pathname, { jar, form: { ...form, username: user, password } });
  if (post.status !== 302) return { jar, status: post.status, error: 'idp_refused' };
  const cb = await http('GET', post.location, { jar });
  const to = cb.location ? new URL(cb.location, URL_) : null;
  return { jar, status: cb.status, error: to?.searchParams.get('login_error') || null, session: Object.keys(jar.c).some((k) => k.endsWith('yardlock_session')) };
}

// ---------------------------------------------------------------- catalog helpers

async function preflight(user, s, version, feeds = ALL_FEEDS) {
  const q = `version=${enc(version)}${feeds.map((f) => `&feed=${f}`).join('')}`;
  const r = await api(user, 'GET', `/packages/${s.format}/${enc(s.name)}/versions/resolve?${q}`);
  if (r.status !== 200) throw new Error(`resolve ${s.name} ${version}: ${r.status} ${r.text.slice(0, 200)}`);
  r.json.state = Object.fromEntries(r.json.feeds.map((f) => [f.feed, f.state]));
  return r.json;
}

// npm versions enter the catalog through the metadata crawl a client triggers (Terraform and OCI are discovered
// upstream on request), so fetch the packument once, as a blocked `npm install` would.
async function crawl(s) {
  if (s.format !== 'npm') return;
  const r = await http('GET', `/sandbox/npm/${s.name}`, { token: tokens.alice });
  if (r.status !== 200 && !(r.status === 404 && r.json?.request_url)) throw new Error(`npm packument ${s.name}: ${r.status}`);
}

// pick returns the slot's first candidate that may still be requested (not revoked).
async function pick(s) {
  await crawl(s);
  let versions = s.versions;
  if (versions === 'catalog') {
    const r = await api('alice', 'GET', `/packages/${s.format}/${enc(s.name)}/versions?limit=200`);
    versions = (r.json?.items || []).filter((x) => x.state !== 'revoked' && !x.version.includes('-')).map((x) => x.version);
  }
  for (const v of versions) {
    const p = await preflight('alice', s, v);
    if (p.can_request) return { version: v, pre: p };
  }
  throw new Error(`every candidate of ${s.format}:${s.name} is revoked; add versions to SLOTS in deploy/e2e/suite.mjs`);
}

// createRequest files a request; with a target it is decided feed by feed along the promotion chain up to it.
async function createRequest(user, feeds, items, reason, target) {
  const r = await api(user, 'POST', '/requests', { items, reason, ...(feeds ? { feeds } : {}), ...(target ? { target } : {}) });
  if (r.status !== 201) throw new Error(`create request: ${r.status} ${r.text.slice(0, 300)}`);
  return r.json;
}

// Who decides a chain step in each feed (deploy/local/users.json).
const STEP_APPROVER = { sandbox: 'bob', staging: 'bob', prod: 'carol' };

// waitDecided polls until no item is pending; needs_review items are decided by `approver` (if given): a user, or
// STEP_APPROVER to decide each chain step by its feed's approver.
async function waitDecided(id, approver, kind = 'approve') {
  const deadline = Date.now() + WAIT_MS;
  const decided = new Set();
  for (;;) {
    const r = await api('alice', 'GET', `/requests/${id}`);
    const pending = (r.json?.items || []).filter((it) => it.status === 'pending');
    if (pending.length === 0) return r.json;
    const review = pending.filter((it) => it.outcome?.kind === 'needs_review' && !decided.has(it.id));
    for (const it of approver ? review : []) {
      const by = typeof approver === 'string' ? approver : approver[it.feed];
      const d = await api(by, 'POST', `/requests/${id}/decision`, { kind, reason: `e2e ${kind}`, item_ids: [it.id] });
      if (d.status !== 200) throw new Error(`${by} ${kind}: ${d.status} ${d.text.slice(0, 200)}`);
      decided.add(it.id);
    }
    if (Date.now() > deadline) {
      throw new Error(`request ${id} still pending: ${JSON.stringify(pending.map((it) => [it.version.version, it.version.state, it.outcome?.kind]))}`);
    }
    await sleep(2000);
  }
}

const how = (req, it, approver) => ((req.decisions || []).some((d) => d.request_item_id === it.id && d.decider?.subject === `oidc:${approver}`)
  ? `approved by ${approver}` : 'auto-approved by policy');
const reasons = (it) => (it.outcome?.reasons || []).join('; ');

// splitTop splits s on commas outside parentheses.
function splitTop(s) {
  const out = [];
  let depth = 0, cur = '';
  for (const c of s) {
    if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    if (c === '(') depth++;
    else if (c === ')') depth--;
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// parseRequired reads "required: a (by x, y), b; missing: b" into { a: ['x', 'y'], b: [] } and the missing list.
function parseRequired(r) {
  const section = (key) => { const m = r.match(new RegExp(`(?:^|; )${key}: ([^;]+)`)); return m && m[1] !== 'none' ? splitTop(m[1]) : []; };
  const required = {};
  for (const e of section('required')) {
    const m = e.match(/^(.*?)(?: \(by ([^)]*)\))?$/);
    required[m[1]] = m[2] ? m[2].split(',').map((x) => x.trim()) : [];
  }
  return { required, missing: section('missing') };
}

// requireScanners checks the outcome's required-check bookkeeping: each required kind or name of the format is
// listed and satisfied, and an auto-approval never happens with one missing.
function requireScanners(label, it, req, approver) {
  const want = REQUIRED[it.version.format];
  const r = reasons(it);
  const { required, missing } = parseRequired(r);
  check(`${label}: outcome lists the required checks (${want.join(', ')})`, want.every((k) => k in required), r);
  const unmet = want.filter((k) => !required[k]?.length || missing.includes(k));
  check(`${label}: every required check is satisfied`, unmet.length === 0, unmet.length ? `unmet: ${unmet.join(', ')}; ${r}` : r);
  if (how(req, it, approver) === 'auto-approved by policy' && it.status === 'approved') {
    check(`${label}: auto-approved only with every required check run`, !/missing:/.test(r), r);
  }
}

// state.json: approved versions (revoked by cleanup), personal tokens (revoked) and held requests (rejected).
const EMPTY_STATE = () => ({ approved: [], tokens: [], held: [] });
function loadState() {
  try { return { ...EMPTY_STATE(), ...JSON.parse(fs.readFileSync(STATE, 'utf8')) }; } catch { return EMPTY_STATE(); }
}
function note(list, entry) {
  const st = loadState();
  if (!st[list].some((a) => a.id === entry.id)) st[list].push(entry);
  fs.writeFileSync(STATE, JSON.stringify(st, null, 2));
}
const remember = (id, label) => note('approved', { id, label });

// ---------------------------------------------------------------- the suite

const ctx = {};

async function health() {
  for (const p of ['/healthz', '/readyz']) {
    const r = await http('GET', p);
    check(`GET ${p}`, r.status === 200, r.status);
  }
  const prov = await http('GET', '/auth/providers');
  const ids = (prov.json?.providers || []).map((p) => p.id);
  ctx.strict = ids.includes('e2e-strict');
  check('sign-in providers listed', prov.status === 200 && ids.includes('default'), ids.join(', '));
  const feeds = await api('alice', 'GET', '/feeds');
  const byName = Object.fromEntries((feeds.json?.items || []).map((f) => [f.name, f]));
  check('feeds sandbox -> staging -> prod', byName.staging?.promotes_from === 'sandbox' && byName.prod?.promotes_from === 'staging',
    Object.keys(byName).join(', '));
}

async function signIn() {
  const expect = { alice: ['developers'], bob: ['sandbox-approvers', 'staging-approvers'], carol: ['prod-approvers'], dana: ['revokers'], eve: ['admins'], grace: ['staging-approvers', 'prod-approvers'] };
  ctx.jars = {};
  for (const [user, groups] of Object.entries(expect)) {
    const l = await login(user);
    const me = l.session ? await sapi(l.jar, 'GET', '/me') : { status: 0 };
    const got = me.json?.groups || [];
    check(`${user} signs in through the test IdP (OIDC code flow + PKCE)`, l.session && me.status === 200 && groups.every((g) => got.includes(g)),
      `${l.error || ''} ${me.status} groups=${got.join(',')}`);
    ctx.jars[user] = l.jar;
    const t = await api(user, 'GET', '/me');
    check(`${user} API token resolves to the same groups`, t.status === 200 && groups.every((g) => (t.json?.groups || []).includes(g)), t.status);
  }
  const eve = await sapi(ctx.jars.eve, 'GET', '/me');
  check('eve is admin, dana is revoker, carol approves prod', eve.json?.admin === true
    && (await api('dana', 'GET', '/me')).json?.revoker === true
    && (await api('carol', 'GET', '/me')).json?.approver_feeds?.includes('prod'), '');
  const bad = await login('alice', 'default', 'wrong-password');
  check('wrong password is refused by the IdP', bad.status === 401 && !bad.session, bad.status);
  const extra = await login('alice');
  const out = await http('POST', '/auth/logout', { jar: extra.jar });
  const after = await sapi(extra.jar, 'GET', '/me');
  check('logout ends the session', out.status === 204 && after.status === 401, `${out.status} then ${after.status}`);
}

async function usersAndGroups() {
  const eve = ctx.jars.eve;
  const set = (groups, extra = {}) => sapi(eve, 'POST', '/admin/users/groups/set', { provider: 'default', email: PREASSIGN, groups, reason: 'e2e', ...extra });
  await set([]);
  const multi = await set(['developers', 'revokers', 'staging-approvers']);
  check('admin assigns several groups in one change', multi.status === 200 && multi.json.added.length === 3, `${multi.status} added=${multi.json?.added}`);
  const list = await sapi(eve, 'GET', `/admin/users?q=${enc('e2e-preassign')}`);
  const u = (list.json?.users || []).find((x) => x.email === PREASSIGN);
  check('pre-assignment listed as pending with every group (source assigned)', u?.pending === true && u.groups.length === 3
    && u.groups.every((g) => g.sources.includes('assigned')), JSON.stringify(u?.groups?.map((g) => g.name)));
  const narrow = await set(['developers']);
  check('setting a smaller set removes the rest', narrow.status === 200 && narrow.json.removed.length === 2, `removed=${narrow.json?.removed}`);
  const admin = await set(['developers', 'admins']);
  check('admin grants admin to another user (audited as admin.granted)', admin.status === 200 && admin.json.added.includes('admins'), admin.status);
  const ev = await sapi(eve, 'GET', `/admin/users/events?provider=default&email=${enc(PREASSIGN)}`);
  check('user audit trail shows admin.granted', (ev.json?.events || []).some((e) => e.action === 'admin.granted'), (ev.json?.events || []).slice(0, 4).map((e) => e.action).join(','));
  const clear = await set([]);
  check('removing every assigned group (admin.revoked) works while another admin remains', clear.status === 200 && clear.json.removed.includes('admins'), clear.status);
  const me = await sapi(eve, 'GET', '/me');
  const self = await sapi(eve, 'POST', '/admin/users/groups/set', { provider: 'default', subject: me.json.subject, email: '', groups: [], reason: 'e2e self' });
  check('an admin cannot change their own groups (409 self_assignment)', self.status === 409 && self.json?.code === 'self_assignment', `${self.status} ${self.json?.code}`);
  const notAdmin = await sapi(ctx.jars.alice, 'GET', '/admin/users');
  check('non-admins cannot manage users (403)', notAdmin.status === 403, notAdmin.status);
  const bad = await set(['no-such-group']);
  check('unknown groups are not assignable (400 group_not_assignable)', bad.status === 400 && bad.json?.code === 'group_not_assignable', `${bad.status} ${bad.json?.code}`);
  skip('last admin cannot be removed (409 last_admin)', 'unreachable through the API here: the caller must be a signed-in admin of a configured provider and cannot change their own groups, so another admin always remains; covered by internal/auth/pgsession TestChangeGroupsAdminsAtomically');
}

async function waitingForAccess() {
  if (!ctx.strict) { skip('waiting for access', 'no e2e-strict provider on this target'); return; }
  const eve = ctx.jars.eve;
  const subject = 'idp:e2e-strict:frank';
  await sapi(eve, 'POST', '/admin/users/groups/set', { provider: 'e2e-strict', subject, email: '', groups: [], reason: 'e2e reset' });
  const first = await login('frank', 'e2e-strict');
  check('frank (no groups) gets no session but "no_groups"', !first.session && first.error === 'no_groups', `${first.error} session=${first.session}`);
  const pend = await http('GET', '/auth/pending', { jar: first.jar });
  check('/auth/pending shows the signed-in email', pend.status === 200 && /frank@/.test(pend.json?.email || ''), pend.status);
  const reqs = await sapi(eve, 'GET', '/admin/users/access-requests');
  const ar = (reqs.json?.requests || []).find((x) => x.provider === 'e2e-strict' && /frank@/.test(x.email || ''));
  check('access request waits for an admin', !!ar, `${reqs.status} ${(reqs.json?.requests || []).length} open`);
  if (!ar) return;
  const grant = await sapi(eve, 'POST', '/admin/users/access-requests/grant', { provider: 'e2e-strict', subject: ar.subject, groups: ['developers'], reason: 'e2e grant' });
  check('admin grants access (developers)', grant.status === 200 && grant.json.added.includes('developers'), grant.status);
  const again = await login('frank', 'e2e-strict');
  const me = again.session ? await sapi(again.jar, 'GET', '/me') : { json: {} };
  check('frank signs in after the grant with the assigned group', again.session && (me.json.groups || []).includes('developers'), `${again.error} ${(me.json.groups || []).join(',')}`);
  const reset = await sapi(eve, 'POST', '/admin/users/groups/set', { provider: 'e2e-strict', subject: ar.subject, email: '', groups: [], reason: 'e2e cleanup' });
  const gone = again.session ? await sapi(again.jar, 'GET', '/me') : { json: {} };
  check('removing the group takes effect at once in the live session', reset.status === 200 && !(gone.json?.groups || []).includes('developers'),
    `${reset.status} live groups=${(gone.json?.groups || []).join(',')}`);
}

async function newToken(user, name) {
  const r = await sapi(ctx.jars[user], 'POST', '/me/tokens', { name, expires_in_days: 1 });
  if (r.status === 201) note('tokens', { id: r.json.token.id, label: `${user}: ${name}` });
  return r;
}

async function personalTokens() {
  const head = (await api('eve', 'GET', '/audit/verify')).json?.head_seq || 0;
  const me = await sapi(ctx.jars.bob, 'GET', '/me');
  const eveMe = await sapi(ctx.jars.eve, 'GET', '/me');
  const c = await newToken('bob', 'e2e token');
  const secret = c.json?.secret || '';
  check('bob creates a personal API token in his session (201, ylk_ + 43 base62)', c.status === 201 && TOKEN_RE.test(secret), `${c.status} ${c.json?.code || ''}`);
  if (c.status !== 201) return;
  const id = c.json.token.id;
  const mine = await sapi(ctx.jars.bob, 'GET', '/me/tokens');
  const listed = (mine.json?.tokens || []).find((t) => t.id === id);
  check('the token list shows it by prefix, never the secret', !!listed && secret.startsWith(listed.prefix) && !mine.text.includes(secret), `prefix ${listed?.prefix}`);
  const as = await tapi(secret, 'GET', '/me');
  const want = me.json?.groups || [];
  const got = as.json?.groups || [];
  check('the token authenticates as bob with his current groups', as.status === 200 && as.json?.subject === me.json?.subject
    && want.length > 0 && want.length === got.length && want.every((g) => got.includes(g)), `${as.status} ${as.json?.subject} groups=${got.join(',')}`);
  const cur = await tapi(secret, 'GET', '/me/tokens');
  check('listing with the token marks it as the current one', (cur.json?.tokens || []).some((t) => t.id === id && t.current === true), cur.status);
  const nested = await tapi(secret, 'POST', '/me/tokens', { name: 'e2e token from a token', expires_in_days: 1 });
  if (nested.status === 201) note('tokens', { id: nested.json.token.id, label: 'bob: e2e token from a token' });
  check('a token cannot create another token (403)', nested.status === 403, `${nested.status} ${nested.json?.code}`);

  const ec = await newToken('eve', 'e2e admin token');
  const eveSecret = ec.json?.secret || '';
  const adminPaths = ['/admin/tokens', '/admin/users'];
  const adm = await Promise.all(adminPaths.map((p) => tapi(eveSecret, 'GET', p)));
  check(`an admin's token cannot reach admin endpoints (403: ${adminPaths.join(', ')})`, ec.status === 201 && adm.every((r) => r.status === 403),
    `${ec.status} ${adm.map((r) => r.status).join(',')}`);
  if (ec.status === 201) {
    const self = await tapi(eveSecret, 'POST', '/me/tokens/revoke', { id: ec.json.token.id, reason: 'e2e' });
    const gone = await tapi(eveSecret, 'GET', '/me');
    check('a token may revoke itself, then gets 401', self.status === 200 && gone.status === 401, `${self.status} then ${gone.status}`);
  }

  const rv = await sapi(ctx.jars.bob, 'POST', '/me/tokens/revoke', { id, reason: 'e2e' });
  const after = await tapi(secret, 'GET', '/me');
  check('bob revokes the token in his session, then the secret gets 401', rv.status === 200 && after.status === 401, `${rv.status} then ${after.status}`);

  const c2 = await newToken('bob', 'e2e token for admin revoke');
  const secret2 = c2.json?.secret || '';
  const id2 = c2.json?.token?.id;
  const live = await sapi(ctx.jars.eve, 'GET', `/admin/tokens?subject=${enc(me.json?.subject || '')}`);
  check("eve (admin) lists bob's live tokens", c2.status === 201 && (live.json?.tokens || []).some((t) => t.id === id2 && t.subject === me.json?.subject)
    && !live.text.includes(secret2), `${c2.status} ${live.status} ${(live.json?.tokens || []).length} listed`);
  const ar = await sapi(ctx.jars.eve, 'POST', '/admin/tokens/revoke', { id: id2, reason: 'e2e admin revoke' });
  const after2 = await tapi(secret2, 'GET', '/me');
  check("eve revokes bob's token through the admin endpoint, then the secret gets 401", ar.status === 200 && after2.status === 401, `${ar.status} then ${after2.status}`);

  const ex = await api('eve', 'GET', `/audit/export?from_seq=${head + 1}`);
  const events = ex.text.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return {}; } });
  const has = (action, tid, actor) => events.some((e) => e.action === action && e.subject === `api_token:${tid}` && (!actor || e.actor === actor));
  check('audit log shows token.create, token.revoke and token.admin_revoke (by eve)', ex.status === 200 && has('token.create', id, me.json?.subject)
    && has('token.revoke', id, me.json?.subject) && has('token.create', id2) && has('token.admin_revoke', id2, eveMe.json?.subject),
  `${ex.status} ${events.filter((e) => /^token\./.test(e.action || '')).map((e) => `${e.action}:${e.subject}`).join(', ')}`);
  check('the audit log never holds a token secret', ex.status === 200 && [secret, secret2, eveSecret].every((x) => !x || !ex.text.includes(x)), `${events.length} events`);
}

// sandboxFlow requests a slot version for sandbox only (unless already approved there) and returns the decided item.
async function sandboxFlow(label, s, version, pre) {
  if (pre.state.sandbox === 'approved') {
    record(`${label}: ${s.name} ${version} already approved in sandbox (earlier run)`, 'PASS', 'request skipped');
    remember(pre.resolved.id, `${s.format}:${s.name}@${version}`);
    return { versionId: pre.resolved.id, digest: pre.resolved.digest, version: pre.resolved.version };
  }
  const req = await createRequest('alice', null, [{ format: s.format, package: s.name, version }], `e2e ${label}`, 'sandbox');
  const pend = await preflight('alice', s, version, ['sandbox']);
  if (pend.state.sandbox === 'pending') check(`${label}: preflight shows "pending" with the open request`, pend.feeds[0].request_id === req.id, `request ${req.id}`);
  const done = await waitDecided(req.id, 'bob');
  const it = done.items[0];
  const scans = (done.scans || []).filter((v) => v.version_id === it.version.id).map((v) => `${v.scanner}=${v.status}`).join(' ');
  check(`${label}: ${s.name} ${version} fetched, scanned, evaluated, approved in sandbox`, it.status === 'approved' && done.outcome_summary?.state === 'approved',
    `${how(done, it, 'bob')}; ${scans}; outcome ${done.outcome_summary?.state}`);
  requireScanners(label, it, done, 'bob');
  if (it.status === 'approved') remember(it.version.id, `${s.format}:${s.name}@${version}`);
  return { versionId: it.version.id, digest: it.version.digest || it.version.version, version: it.version.version };
}

// stepOf polls until the request's step in `feed` exists and is decided, held or waits for a person.
async function stepOf(id, feed) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const r = await api('alice', 'GET', `/requests/${id}`);
    const it = (r.json?.items || []).find((x) => x.feed === feed);
    if (it && (it.status !== 'pending' || ['needs_review', 'hold'].includes(it.outcome?.kind))) return { req: r.json, it };
    if (Date.now() > deadline) throw new Error(`request ${id}, ${feed} step: ${JSON.stringify(r.json?.chains)}`);
    await sleep(2000);
  }
}

// decideStep lets the feed's approver approve the step if its policy left it for a person.
async function decideStep(label, id, feed) {
  let { req, it } = await stepOf(id, feed);
  if (it.status === 'pending') {
    const by = STEP_APPROVER[feed];
    const d = await api(by, 'POST', `/requests/${id}/decision`, { kind: 'approve', reason: `e2e ${feed} step`, item_ids: [it.id] });
    check(`${label}: ${by} approves the ${feed} step`, d.status === 200, `${d.status} ${d.json?.code || ''}`);
    ({ req, it } = await stepOf(id, feed));
  }
  check(`${label}: approved in ${feed} (${how(req, it, STEP_APPROVER[feed])})`, it.status === 'approved', `${it.outcome?.kind} -> ${it.status}`);
  return { req, it };
}

// promoteStep promotes into `feed` as an approver of that feed. A promotion the policy sends to review reuses the
// request's pending step there (or files a request by the promoter), which a second approver (grace) decides.
async function promoteStep(label, versionId, feed, by, outsider, chainId) {
  const r = await api(by, 'POST', `/versions/${versionId}/promote`, { feed, reason: 'e2e promotion' });
  if (r.status === 200) return check(`${label}: ${by} promotes into ${feed} (auto-approved by policy)`, true, r.json?.kind || '');
  if (r.status === 409 && r.json?.code === 'already_exists') return check(`${label}: ${feed} step already approved by its policy`, true, '');
  if (r.status !== 202) return check(`${label}: ${by} promotes into ${feed}`, false, `${r.status} ${r.json?.code || r.text.slice(0, 120)}`);
  if (r.json.id === chainId) {
    check(`${label}: the promotion is the request's own ${feed} step`, true, `request ${chainId}`);
  } else {
    const own = await api(by, 'POST', `/requests/${r.json.id}/decision`, { kind: 'approve', reason: 'self' });
    check(`${label}: ${by} cannot approve their own ${feed} promotion (403 self_approval)`, own.status === 403 && own.json?.code === 'self_approval', `${own.status} ${own.json?.code}`);
  }
  if (outsider) {
    const o = await api(outsider, 'POST', `/requests/${r.json.id}/decision`, { kind: 'approve', reason: 'not my feed', feeds: [feed] });
    check(`${label}: ${outsider} (not a ${feed} approver) cannot approve it (403)`, o.status === 403, `${o.status} ${o.json?.code}`);
  }
  const done = await waitDecided(r.json.id, 'grace');
  return check(`${label}: grace approves the ${feed} promotion`, done.items.every((x) => x.status === 'approved'),
    `${done.items.at(-1)?.outcome?.kind} -> ${done.outcome_summary?.state}`);
}

// chainFlow requests a slot version once, with target prod: sandbox, staging and prod each decide their step (policy
// or that feed's approvers, never the requester), and an approver's explicit promote stays a way to take a step.
async function chainFlow(label, s, version, pre) {
  const done = (versionId, digest, v) => ({ versionId, digest, version: v });
  if (ALL_FEEDS.every((f) => pre.state[f] === 'approved')) {
    record(`${label}: ${s.name} ${version} already approved in every feed (earlier run)`, 'PASS', 'request skipped');
    remember(pre.resolved.id, `${s.format}:${s.name}@${version}`);
    return done(pre.resolved.id, pre.resolved.digest, pre.resolved.version);
  }
  const req = await createRequest('alice', null, [{ format: s.format, package: s.name, version }], `e2e ${label}`, 'prod');
  check(`${label}: one request, target prod, follows the chain`, req.target === 'prod' && req.feeds.at(-1) === 'prod' && req.items.length === 1,
    `${req.feeds.join(' > ')}, first step ${req.items[0]?.feed}`);
  const first = req.items[0]?.feed;
  if (first === 'sandbox') {
    const pend = await preflight('alice', s, version, ['sandbox']);
    if (pend.state.sandbox === 'pending') check(`${label}: preflight shows "pending" with the open request`, pend.feeds[0].request_id === req.id, `request ${req.id}`);
    const { it } = await stepOf(req.id, 'sandbox');
    if (it.status === 'pending') {
      const own = await api('alice', 'POST', `/requests/${req.id}/decision`, { kind: 'approve', reason: 'self' });
      check(`${label}: the requester cannot approve any step (403 self_approval)`, own.status === 403 && own.json?.code === 'self_approval', `${own.status} ${own.json?.code}`);
      const carol = await api('carol', 'POST', `/requests/${req.id}/decision`, { kind: 'approve', reason: 'not my feed', item_ids: [it.id] });
      check(`${label}: carol (prod only) cannot approve the sandbox step (403)`, carol.status === 403, `${carol.status} ${carol.json?.code}`);
    }
    const sb = await decideStep(label, req.id, 'sandbox');
    const scans = (sb.req.scans || []).filter((v) => v.version_id === sb.it.version.id).map((v) => `${v.scanner}=${v.status}`).join(' ');
    check(`${label}: ${s.name} ${version} fetched, scanned and evaluated`, sb.it.status === 'approved', scans);
    requireScanners(label, sb.it, sb.req, 'bob');
  }
  const { it: v0 } = await stepOf(req.id, first);
  const vid = v0.version.id;
  if (pre.state.staging !== 'approved') {
    const alice = await api('alice', 'POST', `/versions/${vid}/promote`, { feed: 'staging', reason: 'not an approver' });
    check(`${label}: a requester cannot promote (403)`, alice.status === 403, `${alice.status} ${alice.json?.code}`);
    const skipped = await api('carol', 'POST', `/versions/${vid}/promote`, { feed: 'prod', reason: 'skip staging' });
    check(`${label}: no feed is skipped (promote into prod straight from sandbox refused)`, skipped.status >= 400 && skipped.status !== 403,
      `${skipped.status} ${skipped.json?.code}`);
    const early = await api('carol', 'POST', `/requests/${req.id}/decision`, { kind: 'approve', reason: 'skip staging', feeds: ['prod'] });
    check(`${label}: no feed is skipped (the prod step cannot be approved before staging)`, early.status >= 400, `${early.status} ${early.json?.code}`);
    await decideStep(label, req.id, 'staging');
  }
  await promoteStep(label, vid, 'prod', 'carol', 'bob', req.id);
  const final = await waitDecided(req.id, STEP_APPROVER);
  check(`${label}: the request is approved after its last step`, final.outcome_summary?.state === 'approved' && final.status === 'decided',
    `${final.status} ${final.outcome_summary?.state}`);
  remember(vid, `${s.format}:${s.name}@${version}`);
  // "approved" means servable: it follows the promote job copying the blobs, which may still run.
  let after = await preflight('alice', s, version);
  for (const deadline = Date.now() + WAIT_MS; !ALL_FEEDS.every((f) => after.state[f] === 'approved') && Date.now() < deadline;) {
    await sleep(2000);
    after = await preflight('alice', s, version);
  }
  check(`${label}: approved in sandbox, staging and prod`, ALL_FEEDS.every((f) => after.state[f] === 'approved'), JSON.stringify(after.state));
  return done(vid, v0.version.digest || v0.version.version, v0.version.version);
}

async function packages() {
  const npm = await pick(SLOTS.npm);
  ctx.npm = { ...npm, ...(await chainFlow('npm', SLOTS.npm, npm.version, npm.pre)) };

  const tf = await pick(SLOTS.tf);
  ctx.tf = { ...tf, ...(await chainFlow('terraform', SLOTS.tf, tf.version, tf.pre)) };

  const tfmod = await pick(SLOTS.tfmod);
  ctx.tfmod = { ...tfmod, ...(await chainFlow('terraform module', SLOTS.tfmod, tfmod.version, tfmod.pre)) };

  const oci = await pick(SLOTS.oci);
  SLOTS.oci.tag = oci.version;
  ctx.oci = { ...oci, ...(await chainFlow('oci', SLOTS.oci, oci.version, oci.pre)) };

  const gomod = await pick(SLOTS.go);
  ctx.go = { ...gomod, ...(await chainFlow('go', SLOTS.go, gomod.version, gomod.pre)) };

  const chart = await pick(SLOTS.helm);
  ctx.helm = { ...chart, ...(await chainFlow('helm', SLOTS.helm, chart.version, chart.pre)) };
}

async function eolImage() {
  const pre = await preflight('alice', EOL, EOL.version, ['prod']);
  if (!pre.can_request) { skip('end-of-life image rejected in prod', `${EOL.name}@${EOL.version.slice(0, 19)} is revoked here`); return; }
  const req = await createRequest('alice', null, [{ format: 'oci', package: EOL.name, version: EOL.version }], 'e2e: end-of-life image', 'prod');
  const done = await waitDecided(req.id, STEP_APPROVER);
  const it = done.items.find((x) => x.status === 'rejected') || done.items.at(-1);
  check('node:14-alpine (linux/arm64) is rejected by policy on its way to prod', it.status === 'rejected' && done.outcome_summary?.state === 'rejected',
    `${it.feed}: ${it.status} rules=${(it.outcome?.rule_ids || []).join(',')}`);
  // trivy also reports critical CVEs in this image, so reject-failed-scan may win over scan.eol; both reject.
  check('the rejection comes from the scan verdict (scan.eol or reject-failed-scan)',
    (it.outcome?.rule_ids || []).some((r) => r === 'scan.eol' || r === 'reject-failed-scan'), `${(it.outcome?.rule_ids || []).join(',')}: ${reasons(it)}`);
  const scans = await api('alice', 'GET', `/versions/${it.version.id}/scans`);
  const eol = (scans.json?.items?.[0]?.findings || []).filter((f) => f.id.startsWith('eol.'));
  check('scan findings include eol.* (OS and/or runtime)', eol.length > 0, eol.map((f) => `${f.id} ${f.package || ''}`).join(', '));
  requireScanners('eol', it, done, null);
}

async function rejection() {
  const req = await createRequest('alice', null, [{ format: REJECT.format, package: REJECT.name, version: REJECT.version }], 'e2e: reject me', 'staging');
  const done = await waitDecided(req.id, 'bob', 'reject');
  const it = done.items.find((x) => x.status === 'rejected') || done.items[done.items.length - 1];
  check(`${REJECT.name} ${REJECT.version} (target staging) rejected by bob in its ${it.feed} step`, it.status === 'rejected',
    done.items.map((x) => `${x.feed}: ${x.outcome?.kind} -> ${x.status}`).join(', '));
  const pf = await preflight('alice', REJECT, REJECT.version, [it.feed]);
  check(`preflight shows ${it.feed} "rejected" (may be requested again)`, pf.state[it.feed] === 'rejected' && pf.can_request, JSON.stringify(pf.state));
}

// heldCandidate picks the newest HOLD version published inside the staging gate (with room left for the run) and
// past the sandbox gate plus an hour, that no earlier run requested or revoked.
async function heldCandidate(gate, floor) {
  const lo = floor + 3600e3;
  const hi = gate - Math.max(12 * 3600e3, 3 * WAIT_MS);
  const h = (ms) => `${(ms / 3600e3).toFixed(0)}h`;
  if (hi <= lo) return { why: `staging gate ${h(gate)} leaves no window after the sandbox gate ${h(floor)}` };
  const r = await fetch(`${NPM_REGISTRY}/${HOLD.name}`, { headers: { Accept: 'application/json' } });
  if (!r.ok) return { why: `${NPM_REGISTRY}/${HOLD.name}: ${r.status}` };
  const now = Date.now();
  const young = Object.entries((await r.json()).time || {})
    .filter(([v, t]) => /^\d+\.\d+\.\d+$/.test(v) && now - Date.parse(t) >= lo && now - Date.parse(t) <= hi)
    .sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]));
  for (const [v, t] of young.slice(0, 5)) {
    const p = await preflight('alice', HOLD, v);
    if (p.can_request && ALL_FEEDS.every((f) => !['approved', 'pending'].includes(p.state[f]))) return { version: v, published: t };
  }
  return { why: `no ${HOLD.name} version published ${h(lo)}-${h(hi)} ago may still be requested (${young.length} in the window)` };
}

// releaseAgeHold files a prod-target request for a version younger than staging's release-age gate: sandbox
// approves it, staging holds it, and neither the hold nor the unopened prod step can be approved by a person.
async function releaseAgeHold() {
  const feeds = await api('alice', 'GET', '/feeds');
  const by = Object.fromEntries((feeds.json?.items || []).map((f) => [f.name, f]));
  const gate = (by.staging?.min_release_age_seconds || 0) * 1000;
  const floor = (by.sandbox?.min_release_age_seconds || 0) * 1000;
  const title = 'a person cannot waive the staging release-age hold (409 held)';
  if (!gate) { skip(title, 'staging has no release-age gate on this target'); return; }
  let c;
  try {
    await crawl(HOLD);
    c = await heldCandidate(gate, floor);
  } catch (e) { c = { why: e.message }; }
  if (!c.version) { skip(title, c.why); return; }
  const label = `${HOLD.name} ${c.version}`;
  const req = await createRequest('alice', null, [{ format: HOLD.format, package: HOLD.name, version: c.version }], 'e2e: release-age hold', 'prod');
  note('held', { id: req.id, label: `release-age hold ${label}` });
  const sb = await decideStep('hold', req.id, 'sandbox');
  if (sb.it.status !== 'approved') return;
  remember(sb.it.version.id, `${HOLD.format}:${label}`);
  const { it } = await stepOf(req.id, 'staging');
  check(`${label} (published ${c.published}): the staging step is held by the release-age gate`, it.status === 'pending' && it.outcome?.kind === 'hold',
    `${it.status} ${it.outcome?.kind} until ${it.outcome?.until}; ${reasons(it)}`);
  if (it.outcome?.kind !== 'hold') return;
  const d = await api('bob', 'POST', `/requests/${req.id}/decision`, { kind: 'approve', reason: 'e2e waive the hold', item_ids: [it.id] });
  check(title.replace('a person', 'bob (staging approver)'), d.status === 409 && d.json?.code === 'held', `${d.status} ${d.json?.code}`);
  const again = await api('alice', 'GET', `/requests/${req.id}`);
  const still = (again.json?.items || []).find((x) => x.id === it.id);
  check('the held step stays pending with outcome hold', still?.status === 'pending' && still?.outcome?.kind === 'hold', `${still?.status} ${still?.outcome?.kind}`);
  const early = await api('carol', 'POST', `/requests/${req.id}/decision`, { kind: 'approve', reason: 'e2e skip staging', feeds: ['prod'] });
  check('carol cannot approve the prod step before the chain reaches prod (409 step_not_open)', early.status === 409 && early.json?.code === 'step_not_open',
    `${early.status} ${early.json?.code}`);
}

async function revocation() {
  const s = SLOTS.revoke;
  const c = await pick(s);
  const v = await sandboxFlow('revoke', s, c.version, c.pre);
  const byAlice = await api('alice', 'POST', `/versions/${v.versionId}/revoke`, { reason: 'e2e' });
  check('a requester cannot revoke (403)', byAlice.status === 403, byAlice.status);
  const r = await api('dana', 'POST', `/versions/${v.versionId}/revoke`, { reason: 'e2e: revocation test' });
  check(`dana (revoker) revokes ${s.name} ${c.version}`, r.status === 200 && r.json?.state === 'revoked', `${r.status} ${r.json?.state}`);
  const pf = await preflight('alice', s, c.version);
  check('preflight shows "revoked" with who and why, can_request false', pf.state.sandbox === 'revoked' && pf.can_request === false
    && pf.revocation?.revoked_by === 'oidc:dana', JSON.stringify(pf.revocation));
  const again = await api('alice', 'POST', '/requests', { items: [{ format: s.format, package: s.name, version: c.version }], feeds: ['sandbox'], reason: 'e2e: re-request' });
  check('re-requesting a revoked version is refused (409 version_revoked, refused_items)', again.status === 409 && again.json?.code === 'version_revoked'
    && again.json?.refused_items?.length === 1, `${again.status} ${again.json?.code}`);
  const tgz = await http('GET', `/sandbox/npm/${s.name}/-/${s.name}-${c.version}.tgz`, { token: tokens.alice });
  check('a revoked version is no longer served', tgz.status >= 400, tgz.status);
  const unknown = await preflight('alice', SLOTS.npm, '0.0.0-yardlock-e2e', ['sandbox']);
  check('preflight of a version the catalog does not hold is "unknown"', unknown.known === false && unknown.state.sandbox === 'unknown', JSON.stringify(unknown.state));
}

async function rules() {
  const feeds = await api('alice', 'GET', '/feeds');
  const f = Object.fromEntries((feeds.json?.items || []).map((x) => [x.name, x.require_protected_ref]));
  check('protected refs required for pipelines in staging and prod, not sandbox', f.staging === true && f.prod === true && f.sandbox === false, JSON.stringify(f));
  skip('pipelines never promote or decide (403); an unprotected ref may request sandbox-only targets only (403 protected_ref_required)',
    'needs a CI JWT issuer (YARDLOCK_CI_JWT_*), which this target does not configure; covered by internal/api and internal/pipeline tests');
  skip('missing required scanner sends the item to review',
    'every scanner the policy requires runs on this target; needs a worker without one (internal/approval TestPromotionNeedsRequiredScanners, internal/policy tests)');
}

async function clients() {
  if (!ctx.npm || !ctx.tf || !ctx.oci) { skip('client pulls', 'package flows did not finish'); return; }
  const env = {
    E2E_HOST: HOST, ALICE_TOKEN: tokens.alice,
    NPM_PKG: SLOTS.npm.name, NPM_VER: ctx.npm.version, NPM_BLOCKED_VER: SLOTS.npm.blocked, NPM_FEEDS: 'sandbox prod',
    TF_PKG: SLOTS.tf.name, TF_VER: ctx.tf.version, TF_FEEDS: 'sandbox prod',
    TFMOD_PKG: ctx.tfmod ? SLOTS.tfmod.name : '', TFMOD_VER: ctx.tfmod?.version || '', TFMOD_BLOCKED_VER: SLOTS.tfmod.blocked, TFMOD_FEEDS: 'sandbox prod',
    OCI_REPO: SLOTS.oci.name.replace(/^docker\.io\//, ''), OCI_TAG: SLOTS.oci.tag, OCI_DIGEST: ctx.oci.digest, OCI_FEEDS: 'sandbox prod',
    OCI_BLOCKED: `library/node@${EOL.version}`,
    // An empty GO_MOD (go flow did not finish) makes clients/go.sh report nothing.
    GO_MOD: ctx.go ? SLOTS.go.name : '', GO_PKG: SLOTS.go.name, GO_VER: ctx.go?.version || '', GO_BLOCKED_VER: SLOTS.go.blocked, GO_FEEDS: 'sandbox prod',
    HELM_PKG: ctx.helm ? SLOTS.helm.name : '', HELM_VER: ctx.helm?.version || '', HELM_BLOCKED_VER: SLOTS.helm.blocked, HELM_FEEDS: 'sandbox prod',
  };
  runHook(['clients'], env, 'clients');
}

function runHook(args, env, what) {
  const r = spawnSync(HOOK, args, { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 20 * 60 * 1000, maxBuffer: 16 << 20 });
  const lines = (r.stdout || '').split('\n').filter((l) => l.startsWith('RESULT|'));
  for (const l of lines) {
    const [, st, name, detail] = l.split('|');
    record(name, st === 'PASS' ? 'PASS' : 'FAIL', detail);
  }
  if (lines.length === 0) record(`${what} produced no results`, 'FAIL', (r.stderr || r.error?.message || '').slice(-400));
}

async function audit() {
  const v = await api('eve', 'GET', '/audit/verify');
  check('audit chain verifies (API, as eve)', v.status === 200 && v.json?.ok === true, `head ${v.json?.head_seq}`);
  const no = await api('alice', 'GET', '/audit/verify');
  check('audit verify is limited to audit groups (alice 403)', no.status === 403, no.status);
  runHook(['anchor'], {}, 'anchor');
}

async function cleanup() {
  const st = loadState();
  for (const h of st.held) {
    const r = await api('alice', 'GET', `/requests/${h.id}`);
    const open = (r.json?.items || []).filter((it) => it.status === 'pending');
    const ds = [];
    for (const it of open) {
      const d = await api(STEP_APPROVER[it.feed], 'POST', `/requests/${h.id}/decision`, { kind: 'reject', reason: 'e2e cleanup', item_ids: [it.id] });
      ds.push(d.status);
    }
    record(`reject ${h.label} (request ${h.id})`, r.status === 200 && ds.every((x) => x === 200 || x === 409) ? 'PASS' : 'FAIL',
      `${r.status}; ${open.length} open step(s) ${ds.join(',')}`);
  }
  if (st.tokens.length) {
    const eve = await login('eve');
    for (const t of st.tokens) {
      const r = eve.session ? await sapi(eve.jar, 'POST', '/admin/tokens/revoke', { id: t.id, reason: 'e2e cleanup' }) : { status: 0 };
      record(`revoke token ${t.label} (${t.id})`, r.status === 200 || r.status === 404 ? 'PASS' : 'FAIL', r.status);
    }
  }
  let n = 0;
  for (const a of st.approved) {
    const r = await api('dana', 'POST', `/versions/${a.id}/revoke`, { reason: 'e2e cleanup' });
    if (r.status === 200) n++;
    record(`revoke ${a.label}`, r.status === 200 || r.status === 409 ? 'PASS' : 'FAIL', r.status);
  }
  fs.writeFileSync(STATE, JSON.stringify(EMPTY_STATE(), null, 2));
  log(`cleanup: ${n} revoked; next run rotates to the next candidate versions`);
}

// ---------------------------------------------------------------- report

function writeReports(t0) {
  const x = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const fails = cases.filter((c) => c.status === 'FAIL').length;
  const skips = cases.filter((c) => c.status === 'SKIP').length;
  const xml = [`<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuite name="yardlock-e2e" tests="${cases.length}" failures="${fails}" skipped="${skips}" time="${((Date.now() - t0) / 1000).toFixed(1)}" timestamp="${new Date(t0).toISOString()}">`,
    ...cases.map((c) => `  <testcase classname="e2e.${x(c.group)}" name="${x(c.name)}">${c.status === 'FAIL' ? `<failure message="${x(c.detail)}"/>` : c.status === 'SKIP' ? `<skipped message="${x(c.detail)}"/>` : ''}${c.status === 'PASS' && c.detail ? `<system-out>${x(c.detail)}</system-out>` : ''}</testcase>`),
    '</testsuite>', ''].join('\n');
  fs.writeFileSync(path.join(OUT, 'suite.junit.xml'), xml);
  const md = [`## API, sign-in and client suite`, '', `Target ${URL_}, ${new Date(t0).toISOString()}: **${cases.length - fails - skips} passed, ${fails} failed, ${skips} skipped**.`, '',
    '| Result | Group | Check | Detail |', '| --- | --- | --- | --- |',
    ...cases.map((c) => `| ${c.status} | ${c.group} | ${c.name.replace(/\|/g, '/')} | ${c.detail.replace(/\|/g, '/').slice(0, 160)} |`), ''].join('\n');
  fs.writeFileSync(path.join(OUT, 'suite.md'), md);
  return fails;
}

const t0 = Date.now();
fs.mkdirSync(OUT, { recursive: true });
if (process.env.E2E_CLEANUP === '1') {
  await group('cleanup', cleanup);
} else {
  await group('health', health);
  await group('sign-in', signIn);
  if (ctx.jars?.eve) {
    await group('users-and-groups', usersAndGroups);
    await group('waiting-for-access', waitingForAccess);
    await group('personal-tokens', personalTokens);
  }
  await group('packages', packages);
  await group('eol', eolImage);
  await group('reject', rejection);
  await group('release-age-hold', releaseAgeHold);
  await group('revoke', revocation);
  await group('rules', rules);
  await group('clients', clients);
  await group('audit', audit);
}
const failed = writeReports(t0);
process.exit(failed ? 1 : 0);
