import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import { parseQuery, blockedResponse, decodeBase64Url, TYPE } from '../resolver/dns.js';
import { createPolicy, parseList, TEST_HOST } from '../resolver/policy.js';
import { createResolver } from '../resolver/handler.js';
import pair from '../api/device-pair.js';
import status from '../api/device-status.js';
import profile, { profileXml } from '../api/device-profile.js';

const sha = text => createHash('sha256').update(text).digest('hex');
function query(name, type = TYPE.A, id = 0x1234) {
  const labels = name.split('.').flatMap(label => [label.length, ...Buffer.from(label)]);
  return new Uint8Array([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...labels, 0, type >> 8, type & 255, 0, 1]);
}
const rcode = bytes => bytes[3] & 0x0f;
const answers = bytes => (bytes[6] << 8) | bytes[7];
const dnsRequest = (token, bytes) => new Request('https://getproteva.com/api/dns-query?token=' + token, { method: 'POST', headers: { 'content-type': 'application/dns-message' }, body: bytes });
const TOKEN = 'a'.repeat(43);

test('DNS queries are parsed and blocked names answer 0.0.0.0, :: or nothing', () => {
  const q = query('Scam-Test.GetProteva.com');
  const parsed = parseQuery(q);
  assert.equal(parsed.name, 'scam-test.getproteva.com');
  assert.equal(parsed.type, TYPE.A);
  const a = blockedResponse(q, parsed);
  assert.equal(a[0] << 8 | a[1], 0x1234);
  assert.equal(a[2] & 0x80, 0x80); // response
  assert.equal(a[2] & 0x01, 0x01); // recursion desired is kept
  assert.equal(rcode(a), 0);
  assert.equal(answers(a), 1);
  assert.deepEqual([...a.slice(-4)], [0, 0, 0, 0]);
  const aaaa = blockedResponse(query('x.example', TYPE.AAAA), parseQuery(query('x.example', TYPE.AAAA)));
  assert.deepEqual([...aaaa.slice(-16)], new Array(16).fill(0));
  const txt = blockedResponse(query('x.example', 16), parseQuery(query('x.example', 16)));
  assert.equal(answers(txt), 0);
});

test('malformed or oversized DNS messages are rejected', () => {
  assert.equal(parseQuery(new Uint8Array(5)), null);
  const response = query('a.example'); response[2] |= 0x80;
  assert.equal(parseQuery(response), null);
  const twoQuestions = query('a.example'); twoQuestions[5] = 2;
  assert.equal(parseQuery(twoQuestions), null);
  const compressed = query('a.example'); compressed[12] = 0xc0;
  assert.equal(parseQuery(compressed), null);
  assert.equal(parseQuery(new Uint8Array(5000)), null);
  assert.equal(decodeBase64Url('not base64!'), null);
  assert.deepEqual([...decodeBase64Url(Buffer.from(query('a.example')).toString('base64url'))], [...query('a.example')]);
});

test('the policy blocks listed scam hosts and their subdomains, never big companies or platforms', () => {
  const list = parseList('# comment\npaypa1-secure.com\nevil.weebly.com\nsites.google.com\nweebly.com\nAMAZ0N-refunds.top.\n\nnot a host\n');
  assert.ok(!list.has('sites.google.com') && !list.has('weebly.com'), 'protected names are dropped from the list');
  const policy = createPolicy(list);
  assert.deepEqual(policy.decide(TEST_HOST), { host: TEST_HOST, reason: 'test' });
  assert.equal(policy.decide('paypa1-secure.com').reason, 'scam-list');
  assert.equal(policy.decide('login.paypa1-secure.com.').reason, 'scam-list');
  assert.equal(policy.decide('amaz0n-refunds.top').reason, 'scam-list');
  assert.equal(policy.decide('evil.weebly.com').reason, 'scam-list');
  for (const safe of ['sites.google.com', 'www.paypal.com', 'weebly.com', 'www.weebly.com', 'good.weebly.com', 'getproteva.com', 'amazon-adsystem.com', 'cdninstagram.com', 'example.com', 'localhost', ''])
    assert.equal(policy.decide(safe), null, safe);
});

test('legitimate services the public list has named by mistake stay reachable, but scam pages near them do not', () => {
  const policy = createPolicy(parseList(['cdn.ampproject.org', 'cdn.jotfor.ms', 'd.agkn.com', 'bit.ly', 'lgin.msa.trafficmanager.net', 'account-na.docusign.com.akadns.net', 'typeform.com', 'evil.typeform.com', 'evil.trafficmanager.net', 'bit.ly.evil.example', 'ampproject.org.evil.example'].join('\n')));
  for (const safe of ['cdn.ampproject.org', 'cdn.jotfor.ms', 'd.agkn.com', 'bit.ly', 'lgin.msa.trafficmanager.net', 'account-na.docusign.com.akadns.net', 'typeform.com', 'good.typeform.com']) assert.equal(policy.decide(safe), null, safe);
  for (const scam of ['evil.typeform.com', 'evil.trafficmanager.net', 'bit.ly.evil.example', 'ampproject.org.evil.example']) assert.equal(policy.decide(scam)?.reason, 'scam-list', scam);
});

function resolverWith(t, options = {}) {
  const calls = { upstream: 0, recorded: [], touched: 0, lookups: 0 };
  const installation = options.installation === undefined ? { id: 'install-1', user_id: 'user-1', person_id: 'person-1', revoked_at: null, activated_at: null } : options.installation;
  let time = Date.parse('2026-12-21T10:15:00Z');
  const handle = createResolver({
    getPolicy: () => createPolicy(parseList('paypa1-secure.com')),
    async findInstallation(hash) { calls.lookups++; assert.equal(hash, sha(TOKEN)); return installation; },
    async recordBlock(found, decision, key) { calls.recorded.push({ found, decision, key }); },
    async touch() { calls.touched++; },
    fetchImpl: async (url, init) => {
      calls.upstream++;
      assert.equal(url, 'https://dns.quad9.net/dns-query');
      if (options.upstreamFails) throw new Error('down');
      const reply = new Uint8Array(init.body); reply[2] |= 0x80;
      return new Response(reply, { status: 200 });
    },
    now: () => time
  });
  return { handle, calls, advance: ms => { time += ms; } };
}

test('the filter blocks listed names, records one activity per site per hour, and forwards the rest', async t => {
  const { handle, calls, advance } = resolverWith(t);
  for (const type of [TYPE.A, TYPE.AAAA, TYPE.A]) {
    const response = await handle(dnsRequest(TOKEN, query('www.paypa1-secure.com', type)), TOKEN);
    assert.equal(response.headers.get('content-type'), 'application/dns-message');
    const body = new Uint8Array(await response.arrayBuffer());
    assert.equal(rcode(body), 0); assert.equal(answers(body), 1);
  }
  assert.equal(calls.recorded.length, 1);
  assert.equal(calls.recorded[0].decision.host, 'www.paypa1-secure.com');
  assert.equal(calls.recorded[0].key, 'www.paypa1-secure.com 2026-12-21T10');
  assert.equal(calls.upstream, 0);
  advance(3600000);
  await handle(dnsRequest(TOKEN, query('www.paypa1-secure.com')), TOKEN);
  assert.equal(calls.recorded.length, 2, 'a new hour is a new activity');
  const normal = new Uint8Array(await (await handle(dnsRequest(TOKEN, query('example.com')), TOKEN)).arrayBuffer());
  assert.equal(calls.upstream, 1);
  assert.equal(normal[2] & 0x80, 0x80);
  assert.equal(calls.recorded.length, 2, 'normal lookups are never recorded');
  assert.equal(calls.lookups, 2, 'installations are cached for five minutes, then looked up again'); assert.equal(calls.touched, 2);
});

test('the test address counts every 5 minutes, so setup can be tried again quickly', async t => {
  const { handle, calls, advance } = resolverWith(t);
  await handle(dnsRequest(TOKEN, query('scam-test.getproteva.com')), TOKEN);
  await handle(dnsRequest(TOKEN, query('scam-test.getproteva.com')), TOKEN);
  assert.equal(calls.recorded.length, 1);
  assert.equal(calls.recorded[0].key, 'scam-test.getproteva.com 2026-12-21T10:15');
  advance(4 * 60000); // 10:19, same 5-minute window
  await handle(dnsRequest(TOKEN, query('scam-test.getproteva.com')), TOKEN);
  assert.equal(calls.recorded.length, 1);
  advance(60000); // 10:20
  await handle(dnsRequest(TOKEN, query('scam-test.getproteva.com')), TOKEN);
  assert.equal(calls.recorded.length, 2);
  assert.equal(calls.recorded[1].key, 'scam-test.getproteva.com 2026-12-21T10:20');
});

test('GET lookups work, and the upstream failing returns SERVFAIL', async t => {
  const { handle } = resolverWith(t, { upstreamFails: true });
  const url = 'https://getproteva.com/api/dns-query?token=' + TOKEN + '&dns=' + Buffer.from(query('example.com')).toString('base64url');
  const body = new Uint8Array(await (await handle(new Request(url), TOKEN)).arrayBuffer());
  assert.equal(rcode(body), 2);
});

test('unknown credentials are refused without using the upstream, and removed devices are not filtered', async t => {
  const unknown = resolverWith(t, { installation: null });
  const refused = new Uint8Array(await (await unknown.handle(dnsRequest(TOKEN, query('example.com')), TOKEN)).arrayBuffer());
  assert.equal(rcode(refused), 5);
  assert.equal(unknown.calls.upstream, 0);
  const removed = resolverWith(t, { installation: { id: 'i', user_id: 'u', person_id: 'p', revoked_at: '2026-12-01T00:00:00Z' } });
  await removed.handle(dnsRequest(TOKEN, query('paypa1-secure.com')), TOKEN);
  assert.equal(removed.calls.upstream, 1);
  assert.equal(removed.calls.recorded.length, 0);
  assert.equal(removed.calls.touched, 0);
  const bad = resolverWith(t);
  assert.equal((await bad.handle(dnsRequest('short', query('a.example')), 'short')).status, 404);
  assert.equal((await bad.handle(new Request('https://x/?token=' + TOKEN, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x' }), TOKEN)).status, 415);
  assert.equal((await bad.handle(dnsRequest(TOKEN, new Uint8Array(3)), TOKEN)).status, 400);
});

// ---- API handlers, with Supabase's REST API simulated ----
const USER = '11111111-1111-4111-8111-111111111111';
const PERSON = '22222222-2222-4222-8222-222222222222';
function enableDevices(t) {
  const previous = { ...process.env };
  process.env.DEVICE_PROTECTION_ENABLED = 'true';
  process.env.SUPABASE_SECRET_KEY = 'test-secret-key';
  t.after(() => { for (const key of ['DEVICE_PROTECTION_ENABLED', 'SUPABASE_SECRET_KEY']) if (previous[key] === undefined) delete process.env[key]; else process.env[key] = previous[key]; });
}
function json(value, status = 200) { return new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } }); }
function mockSupabase(t, db) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const u = new URL(String(url)), method = init.method || 'GET', body = init.body ? JSON.parse(init.body) : null;
    calls.push({ path: u.pathname, method, query: u.search, body, headers: init.headers });
    if (u.pathname === '/auth/v1/user') return json({ id: db.user || USER, email: 'caregiver@example.test' });
    const table = u.pathname.split('/').pop();
    if (table === 'protected_people') return json(db.person ? { id: PERSON, name: 'Rose' } : null);
    if (table === 'account_plans') return json(db.plan ? { plan: db.plan } : null);
    if (table === 'scam_check_plans') return json({ plan: db.plan || 'free', display_name: db.planName || 'Free', devices_per_person: db.devices ?? 0 });
    if (table === 'device_installations') {
      if (method === 'DELETE') { db.cleared = u.searchParams; return json([]); }
      if (method === 'POST') { db.inserted = body; return json({ id: '33333333-3333-4333-8333-333333333333' }, 201); }
      if (method === 'PATCH') { db.updated = { body, query: u.search }; return json(db.found && !db.raced ? [{ id: db.found }] : []); }
      if (u.search.includes('setup_code_hash')) { db.lookup = u.search; return json(db.found ? { id: db.found, activated_at: db.activated || null, token_hash: db.token || null, setup_expires_at: db.expires || null, setup_opened_at: db.opened || null } : null); }
      return json(db.active || []);
    }
    return json({ message: 'unexpected ' + u.pathname }, 500);
  });
  return calls;
}
function apiResponse() {
  return { statusCode: 200, get code() { return this.statusCode; }, headers: {}, body: null, setHeader(k, v) { this.headers[k] = v; }, status(n) { this.statusCode = n; return this; }, json(v) { this.body = v; return this; }, end(v) { this.body = v; } };
}
const apiRequest = (body, extra = {}) => ({ method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer session', host: 'getproteva.com', ...extra }, body });

test('pairing is off unless enabled on the server', async () => {
  delete process.env.DEVICE_PROTECTION_ENABLED;
  const res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON }), res);
  assert.ok([401, 503].includes(res.code));
});

test('pairing respects the plan: Free has no devices, paid plans have a per-person limit', async t => {
  enableDevices(t);
  mockSupabase(t, { person: true, plan: null, devices: 0 });
  let res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON }), res);
  assert.equal(res.code, 403); assert.equal(res.body.reason, 'plan');
  t.mock.restoreAll();
  mockSupabase(t, { person: true, plan: 'home', planName: 'Home', devices: 2, active: [{ id: 'a' }, { id: 'b' }] });
  res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON }), res);
  assert.equal(res.code, 403); assert.equal(res.body.reason, 'limit');
  assert.match(res.body.error, /Home plan protects 2 devices/);
});

test('pairing returns a one-time setup link and stores only its hash', async t => {
  enableDevices(t);
  const db = { person: true, plan: 'family', devices: 3, active: [{ id: 'a' }] };
  const calls = mockSupabase(t, db);
  const res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON, label: '  Rose\u2019s iPad  ' }), res);
  assert.equal(res.code, 201);
  const code = res.body.setupUrl.split('#')[1];
  assert.match(res.body.setupUrl, /^https:\/\/getproteva\.com\/setup\.html#[A-Za-z0-9_-]{43}$/);
  assert.equal(db.inserted.setup_code_hash, sha(code));
  assert.ok(!JSON.stringify(db.inserted).includes(code));
  assert.equal(db.inserted.label, 'Rose\u2019s iPad');
  assert.equal(db.inserted.user_id, USER);
  assert.ok(calls.some(call => call.method === 'DELETE'), 'an unused earlier link is replaced');
  assert.equal(db.cleared.get('activated_at'), 'is.null', 'a working phone is never cleared');
  assert.match(db.cleared.get('or'), /^\(token_hash\.is\.null,setup_expires_at\.lt\."[^"]+Z"\)$/, 'downloads that ran out are cleared too');
  assert.ok(calls.filter(call => call.path.includes('device_installations')).every(call => call.headers.apikey === 'test-secret-key' || call.headers.get?.('apikey') === 'test-secret-key'));
});

test('pairing rejects other accounts\u2019 people, forged hosts, and removes only the caller\u2019s devices', async t => {
  enableDevices(t);
  mockSupabase(t, { person: false });
  let res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON }), res);
  assert.equal(res.code, 404);
  t.mock.restoreAll();
  mockSupabase(t, { person: true, plan: 'home', devices: 2 });
  res = apiResponse();
  await pair(apiRequest({ action: 'create', personId: PERSON }, { host: 'evil.example', 'x-forwarded-host': 'evil.example' }), res);
  assert.match(res.body.setupUrl, /^https:\/\/getproteva\.com\//);
  t.mock.restoreAll();
  const db = { found: null };
  mockSupabase(t, db);
  res = apiResponse();
  await pair(apiRequest({ action: 'remove', installationId: PERSON }), res);
  assert.equal(res.code, 404);
  assert.match(db.updated.query, /user_id=eq\.11111111/);
  db.found = PERSON;
  res = apiResponse();
  await pair(apiRequest({ action: 'remove', installationId: PERSON }), res);
  assert.equal(res.code, 200);
  assert.ok(db.updated.body.revoked_at);
});

test('renaming needs a sensible name and only reaches the caller\u2019s own devices', async t => {
  enableDevices(t);
  const db = { found: PERSON, user: '55555555-5555-4555-8555-555555555555' }; // its own rate limit
  mockSupabase(t, db);
  const rename = async label => { const res = apiResponse(); await pair(apiRequest({ action: 'rename', installationId: PERSON, label }), res); return res.code; };
  for (const bad of ['', '   ', 'x'.repeat(41), 5]) assert.equal(await rename(bad), 400);
  assert.equal(db.updated, undefined);
  assert.equal(await rename('  Kitchen iPad '), 200);
  assert.deepEqual(db.updated.body, { label: 'Kitchen iPad' });
  assert.match(db.updated.query, /user_id=eq\.55555555/); assert.match(db.updated.query, /revoked_at=is\.null/);
  db.found = null;
  assert.equal(await rename('Kitchen iPad'), 404);
});

test('the profile download needs a valid unexpired code and contains a fresh credential', async t => {
  enableDevices(t);
  const db = { found: null };
  mockSupabase(t, db);
  const code = 'b'.repeat(43);
  const req = body => ({ method: 'POST', headers: { host: 'getproteva.com', 'content-type': 'application/x-www-form-urlencoded' }, body });
  let res = apiResponse();
  await profile(req('code=short'), res);
  assert.equal(res.code, 400);
  res = apiResponse();
  await profile(req('code=' + code), res);
  assert.equal(res.code, 410);
  assert.match(db.lookup, /setup_expires_at=gt\./);
  assert.match(db.lookup, /revoked_at=is\.null/);
  db.found = '33333333-3333-4333-8333-333333333333';
  res = apiResponse();
  await profile(req({ code }), res);
  assert.equal(res.code, 200);
  assert.equal(res.headers['Content-Type'], 'application/x-apple-aspen-config');
  const token = res.body.match(/dns-query\/([A-Za-z0-9_-]{43})</)[1];
  assert.equal(db.updated.body.token_hash, sha(token));
  assert.match(res.body, /<string>com\.apple\.dnsSettings\.managed<\/string>/);
  assert.match(res.body, /<key>PayloadRemovalDisallowed<\/key>\s*<false\/>/);
  assert.match(res.headers['Content-Disposition'], /^inline;/);
  res = apiResponse();
  await profile({ method: 'GET', url: '/api/device-profile?code=' + code, headers: { host: 'getproteva.com' } }, res);
  assert.equal(res.code, 200, 'Safari opens the profile from a plain link');
  assert.match(res.body, /getproteva\.com\/dns-query\/[A-Za-z0-9_-]{43}</);
  res = apiResponse();
  await profile({ method: 'GET', url: '/api/device-profile', headers: {} }, res);
  assert.equal(res.code, 400);
  res = apiResponse();
  await profile({ method: 'PUT', headers: {} }, res);
  assert.equal(res.code, 405);
});

test('the setup status says how far a link has got, and nothing else', async t => {
  enableDevices(t);
  const db = { found: null };
  mockSupabase(t, db);
  const ask = async (code, extra = {}) => { const res = apiResponse(); await status(apiRequest({ code, ...extra }, { authorization: '' }), res); return res; };
  const code = 'g'.repeat(43), later = new Date(Date.now() + 60000).toISOString(), earlier = new Date(Date.now() - 60000).toISOString();
  assert.equal((await ask('short')).code, 400);
  assert.deepEqual((await ask(code)).body, { state: 'gone' });
  assert.match(db.lookup, /revoked_at=is\.null/); assert.ok(!db.lookup.includes(code));
  db.found = PERSON; db.expires = later;
  assert.deepEqual((await ask(code)).body, { state: 'waiting' });
  assert.equal(db.updated, undefined, 'the caregiver looking changes nothing');
  assert.deepEqual((await ask(code, { opened: true })).body, { state: 'opened' });
  assert.deepEqual(Object.keys(db.updated.body), ['setup_opened_at']);
  db.opened = earlier;
  assert.deepEqual((await ask(code)).body, { state: 'opened' });
  db.token = 'x';
  assert.deepEqual((await ask(code)).body, { state: 'downloaded' });
  db.expires = earlier;
  assert.deepEqual((await ask(code)).body, { state: 'gone' });
  db.activated = earlier;
  assert.deepEqual((await ask(code)).body, { state: 'protected' }, 'still says so after the hour is up');
});

test('profile values are escaped', () => {
  assert.match(profileXml({ installationId: 'x', serverUrl: 'https://a/<b>&' }), /https:\/\/a\/&lt;b&gt;&amp;/);
});

// ---- Database: run the real migration against a model of the live tables ----
test('caregivers can read their own devices but never credentials, and device events are de-duplicated', async t => {
  const db = await PGlite.create();
  t.after(() => db.close());
  const owner = USER, other = '44444444-4444-4444-8444-444444444444';
  await db.exec(`
    create role authenticated; create role anon; create role service_role;
    create schema auth;
    create table auth.users (id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to authenticated, anon, service_role;
    alter default privileges in schema public grant all on tables to anon, authenticated;
    insert into auth.users values ('${owner}'), ('${other}');
    create table public.protected_people (id uuid primary key default gen_random_uuid(), user_id uuid not null, name text);
    create table public.activity (id uuid primary key default gen_random_uuid(), user_id uuid not null, person_id uuid references public.protected_people(id) on delete cascade, text text not null, resolved boolean default false);
    insert into public.protected_people values ('${PERSON}', '${owner}', 'Rose');
  `);
  await db.exec(await readFile(new URL('../supabase/migrations/20261221090000_device_protection.sql', import.meta.url), 'utf8'));
  await db.exec(`insert into public.device_installations (id, user_id, person_id, token_hash, setup_code_hash) values ('55555555-5555-4555-8555-555555555555', '${owner}', '${PERSON}', 'secret-hash', 'setup-hash')`);
  const as = async user => { await db.exec('reset role; set role authenticated'); await db.query("select set_config('request.jwt.claim.sub',$1,false)", [user]); };
  await as(owner);
  assert.equal((await db.query('select id, label from public.device_installations')).rows.length, 1);
  await assert.rejects(db.query('select token_hash from public.device_installations'), /permission denied/);
  await assert.rejects(db.query('select setup_code_hash from public.device_installations'), /permission denied/);
  await assert.rejects(db.query(`insert into public.device_installations (user_id, person_id) values ('${owner}', '${PERSON}')`), /permission denied/);
  await assert.rejects(db.query("update public.device_installations set revoked_at = now()"), /permission denied/);
  await as(other);
  assert.equal((await db.query('select id from public.device_installations')).rows.length, 0);
  await db.exec('reset role');
  const event = `insert into public.activity (user_id, person_id, text, device_installation_id, device_event_key) values ('${owner}', '${PERSON}', 'Blocked', '55555555-5555-4555-8555-555555555555', 'a.example 2026-12-21T10')`;
  await db.exec(event);
  await assert.rejects(db.exec(event), /duplicate key/);
  await db.exec(`delete from public.protected_people where id = '${PERSON}'`);
  assert.equal((await db.query('select count(*)::int as n from public.device_installations')).rows[0].n, 0, 'removing a loved one removes their devices');
});

test('the scam list is read from every part named in its manifest, and a missing part fails the download', async () => {
  const { downloadScamList, SCAM_LIST_BASE } = await import('../resolver/scam-list.js');
  const files = { 'phishing-domains-ACTIVE.manifest.txt': 'phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n../secret.txt\n', 'phishing-domains-ACTIVE1.txt': 'one.example', 'phishing-domains-ACTIVE2.txt': 'two.example' };
  const requested = [];
  const fake = async url => { const name = String(url).slice(SCAM_LIST_BASE.length); requested.push(name); return name in files ? new Response(files[name]) : new Response('', { status: 404 }); };
  assert.equal(await downloadScamList(fake), 'one.example\ntwo.example');
  assert.deepEqual(requested.sort(), ['phishing-domains-ACTIVE.manifest.txt', 'phishing-domains-ACTIVE1.txt', 'phishing-domains-ACTIVE2.txt']);
  delete files['phishing-domains-ACTIVE2.txt'];
  await assert.rejects(downloadScamList(fake), /HTTP 404/);
});

test('once a phone is using its profile, the setup link can no longer replace its credential', async t => {
  enableDevices(t);
  const db = { found: '33333333-3333-4333-8333-333333333333', activated: '2026-12-22T08:29:32Z' };
  mockSupabase(t, db);
  const req = { method: 'GET', url: '/api/device-profile?code=' + 'c'.repeat(43), headers: { host: 'getproteva.com' } };
  let res = apiResponse();
  await profile(req, res);
  assert.equal(res.code, 409);
  assert.match(res.body, /already protected/);
  assert.equal(db.updated, undefined, 'the active credential is left alone');
  db.activated = null; db.raced = true; // the phone activates between the check and the update
  res = apiResponse();
  await profile(req, res);
  assert.equal(res.code, 409);
  assert.match(db.updated.query, /activated_at=is\.null/);
});

// ---- Reliability: the filter fails open so families never lose the internet ----
function failingResolver({ find, record = async () => {}, upstream = () => true } = {}) {
  const calls = { upstreams: [], recorded: 0 };
  let time = Date.parse('2026-12-22T10:00:00Z');
  const handle = createResolver({
    getPolicy: () => createPolicy(parseList('paypa1-secure.com')),
    findInstallation: find,
    recordBlock: async (...args) => { calls.recorded++; return record(...args); },
    databaseTimeoutMs: 50,
    fetchImpl: async (url, init) => {
      calls.upstreams.push(url);
      if (!upstream(url)) throw new Error('down');
      const reply = new Uint8Array(init.body); reply[2] |= 0x80;
      return new Response(reply);
    },
    now: () => time
  });
  return { handle, calls, advance: ms => { time += ms; } };
}
const lookup = async (handle, name) => new Uint8Array(await (await handle(dnsRequest(TOKEN, query(name)), TOKEN)).arrayBuffer());
const ACTIVE = { id: 'i', user_id: 'u', person_id: 'p', revoked_at: null, activated_at: '2026-12-22T08:00:00Z' };

test('when the database is down, phones keep working and scam sites are still blocked', async () => {
  const { handle, calls } = failingResolver({ find: async () => { throw new Error('database down'); } });
  const scam = await lookup(handle, 'paypa1-secure.com');
  assert.equal(rcode(scam), 0); assert.deepEqual([...scam.slice(-4)], [0, 0, 0, 0]);
  assert.equal(calls.recorded, 0, 'nothing can be recorded without knowing the device');
  assert.equal(rcode(await lookup(handle, 'example.com')), 0);
  assert.equal(calls.upstreams.length, 1);
});

test('a slow database is given up on quickly, and a known device keeps its last-known settings', async () => {
  let mode = 'ok';
  const { handle, calls, advance } = failingResolver({ find: async () => mode === 'ok' ? ACTIVE : new Promise(() => {}) });
  await lookup(handle, 'example.com');
  advance(600000); mode = 'hang'; // cache expired, database now hangs
  const started = Date.now();
  const scam = await lookup(handle, 'paypa1-secure.com');
  assert.ok(Date.now() - started < 1000, 'answered without waiting for the database');
  assert.deepEqual([...scam.slice(-4)], [0, 0, 0, 0]);
  assert.equal(calls.recorded, 1, 'the cached device is still credited with the block');
});

test('if Quad9 fails, lookups use the backup resolver and keep using it for a while', async () => {
  const { handle, calls } = failingResolver({ find: async () => ACTIVE, upstream: url => !url.includes('quad9') });
  assert.equal(rcode(await lookup(handle, 'example.com')), 0);
  assert.deepEqual(calls.upstreams, ['https://dns.quad9.net/dns-query', 'https://cloudflare-dns.com/dns-query']);
  await lookup(handle, 'example.org');
  assert.equal(calls.upstreams.at(-1), 'https://cloudflare-dns.com/dns-query');
  assert.equal(calls.upstreams.length, 3, 'the failed resolver is skipped instead of retried every time');
  assert.equal(await handle.checkUpstream(), true);
});

test('a stuck or failing activity write never breaks the answer, and is retried later', async () => {
  let fail = true;
  const { handle, calls } = failingResolver({ find: async () => ACTIVE, record: async () => { if (fail) return new Promise(() => {}); } });
  const scam = await lookup(handle, 'paypa1-secure.com');
  assert.deepEqual([...scam.slice(-4)], [0, 0, 0, 0]);
  fail = false;
  await lookup(handle, 'paypa1-secure.com');
  assert.equal(calls.recorded, 2, 'the block is recorded on the next lookup');
});
