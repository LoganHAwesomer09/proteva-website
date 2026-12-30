import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import allow from '../api/site-allow.js';
import { allowableHost, covers, createPolicy, parseList, TEST_HOST } from '../resolver/policy.js';
import { createResolver } from '../resolver/handler.js';

const USER = '11111111-1111-4111-8111-111111111111', OTHER = '44444444-4444-4444-8444-444444444444';
const PERSON = '22222222-2222-4222-8222-222222222222', BLOCK = '33333333-3333-4333-8333-333333333333', SITE = '55555555-5555-4555-8555-555555555555';
const TOKEN = 'a'.repeat(43);
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });

test('allowing covers the site and its subdomains, and never Proteva\u2019s test address', () => {
  assert.equal(allowableHost('www.shop.example'), 'shop.example');
  assert.equal(allowableHost('www.com'), 'www.com', 'never widened to a whole ending');
  for (const bad of [TEST_HOST, '', 'localhost', 'a b.example']) assert.equal(allowableHost(bad), null, bad);
  const hosts = new Set(['shop.example']);
  for (const yes of ['shop.example', 'cdn.shop.example']) assert.ok(covers(hosts, yes), yes);
  for (const no of ['example', 'myshop.example', 'shop.example.evil.test']) assert.ok(!covers(hosts, no), no);
});

function filter(allowedHosts) {
  const calls = { recorded: [], upstream: 0, allowed: 0 };
  let time = Date.parse('2026-12-30T10:15:00Z');
  const handle = createResolver({
    getPolicy: () => createPolicy(parseList('shop.example\nscam.example')),
    findInstallation: async () => ({ id: 'd', user_id: 'u', person_id: 'p', revoked_at: null }),
    allowedHosts: async installation => { calls.allowed++; assert.equal(installation.person_id, 'p'); return allowedHosts(); },
    recordBlock: async (_, decision) => { calls.recorded.push(decision.host); },
    fetchImpl: async (_, init) => { calls.upstream++; const reply = new Uint8Array(init.body); reply[2] |= 0x80; return new Response(reply); },
    now: () => time
  });
  const ask = name => {
    const labels = name.split('.').flatMap(label => [label.length, ...Buffer.from(label)]);
    const body = new Uint8Array([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...labels, 0, 0, 1, 0, 1]);
    return handle(new Request('https://getproteva.com/x', { method: 'POST', headers: { 'content-type': 'application/dns-message' }, body }), TOKEN);
  };
  return { ask, calls, advance: ms => { time += ms; } };
}

test('the filter lets an allowed site through, keeps blocking the rest, and picks up changes within a minute', async () => {
  let hosts = [];
  const { ask, calls, advance } = filter(() => hosts);
  await ask('normal.example');
  assert.equal(calls.allowed, 0, 'ordinary lookups never wait for the allowed list');
  await ask('www.shop.example');
  assert.deepEqual(calls.recorded, ['www.shop.example']);
  hosts = ['shop.example', 'getproteva.com'];
  advance(61000);
  await ask('www.shop.example'); await ask('shop.example');
  assert.equal(calls.upstream, 3); assert.equal(calls.recorded.length, 1);
  await ask('scam.example'); await ask(TEST_HOST);
  assert.deepEqual(calls.recorded.slice(1), ['scam.example', TEST_HOST], 'other scam sites and the test address stay blocked');
  hosts = [];
  advance(61000);
  await ask('shop.example');
  assert.equal(calls.recorded.at(-1), 'shop.example', 'undoing blocks it again');
});

test('if the allowed list can\u2019t be read, the last one is kept, and without one scam sites stay blocked', async () => {
  let fail = true;
  const { ask, calls, advance } = filter(() => { if (fail) throw new Error('down'); return ['shop.example']; });
  await ask('shop.example');
  assert.equal(calls.recorded.length, 1);
  fail = false; advance(61000); await ask('shop.example');
  fail = true; advance(61000); await ask('shop.example');
  assert.equal(calls.recorded.length, 1); assert.equal(calls.upstream, 2);
});

test('a caregiver can allow only a site that was really blocked for their own loved one, and undo it', async t => {
  const previous = { a: process.env.DEVICE_PROTECTION_ENABLED, b: process.env.SUPABASE_SECRET_KEY };
  process.env.DEVICE_PROTECTION_ENABLED = 'true'; process.env.SUPABASE_SECRET_KEY = 'test-secret-key';
  t.after(() => { for (const [key, value] of [['DEVICE_PROTECTION_ENABLED', previous.a], ['SUPABASE_SECRET_KEY', previous.b]]) if (value === undefined) delete process.env[key]; else process.env[key] = value; });
  const db = { block: { person_id: PERSON, device_event_key: 'www.shop.example 2026-12-30T10' }, sites: [], writes: [] };
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const u = new URL(String(url)), method = init.method || 'GET', body = init.body ? JSON.parse(init.body) : null;
    if (u.pathname === '/auth/v1/user') return json({ id: USER, email: 'caregiver@example.test' });
    assert.ok(method === 'POST' || u.searchParams.get('user_id') === 'eq.' + USER, 'every query is limited to the caller');
    if (method !== 'GET') db.writes.push({ table: u.pathname.split('/').pop(), method, body, ids: u.searchParams.get('id') });
    if (u.pathname.endsWith('/allowed_sites')) return method === 'DELETE' ? json(db.sites.length ? [{ id: SITE }] : []) : method === 'POST' ? new Response(null, { status: 201 }) : json(db.sites);
    if (method === 'PATCH') return new Response(null, { status: 204 });
    if (u.searchParams.has('id')) return json(db.block);
    return json([{ id: 'one', device_event_key: 'www.shop.example 2026-12-30T10' }, { id: 'two', device_event_key: 'cdn.shop.example 2026-12-30T09' }, { id: 'three', device_event_key: 'scam.example 2026-12-30T09' }]);
  });
  const run = async (body, authorization = 'Bearer session') => {
    const res = { code: 200, setHeader() {}, status(n) { this.code = n; return this; }, json(v) { this.body = v; return this; } };
    await allow({ method: 'POST', headers: { 'content-type': 'application/json', authorization }, body }, res);
    return res;
  };
  assert.equal((await run({ action: 'allow', activityId: BLOCK }, '')).code, 401);
  assert.equal((await run({ action: 'allow', activityId: 'x' })).code, 400);
  assert.equal((await run({ action: 'undo', siteId: 'x' })).code, 400);
  assert.deepEqual(db.writes, []);

  const ok = await run({ action: 'allow', activityId: BLOCK, host: 'evil.example' });
  assert.deepEqual([ok.code, ok.body], [200, { host: 'shop.example' }], 'a host in the request is ignored');
  assert.deepEqual(db.writes[0], { table: 'allowed_sites', method: 'POST', body: { user_id: USER, person_id: PERSON, host: 'shop.example' }, ids: null });
  assert.deepEqual(db.writes[1].body, { resolved: true }); assert.equal(db.writes[1].ids, 'in.(one,two)', 'only blocks of that site are archived');

  db.sites = [{ host: 'shop.example' }]; db.writes = [];
  assert.equal((await run({ action: 'allow', activityId: BLOCK })).code, 200);
  assert.ok(!db.writes.some(write => write.table === 'allowed_sites'), 'allowing twice adds nothing');
  assert.equal((await run({ action: 'undo', siteId: SITE })).code, 200);
  db.sites = [];
  assert.equal((await run({ action: 'undo', siteId: SITE })).code, 404);
  db.writes = [];
  for (const block of [null, { person_id: PERSON, device_event_key: null }, { person_id: PERSON, device_event_key: TEST_HOST + ' x' }]) {
    db.block = block;
    assert.equal((await run({ action: 'allow', activityId: BLOCK })).code, 404);
  }
  assert.deepEqual(db.writes, []);
});

test('caregivers can read only their own allowed sites and never write them directly', async t => {
  const db = await PGlite.create();
  t.after(() => db.close());
  await db.exec(`
    create role authenticated; create role anon; create role service_role bypassrls;
    create schema auth;
    create table auth.users (id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to authenticated, anon, service_role;
    alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
    insert into auth.users values ('${USER}'), ('${OTHER}');
    create table public.protected_people (id uuid primary key, user_id uuid not null references auth.users(id) on delete cascade);
    insert into public.protected_people values ('${PERSON}', '${USER}'), ('${SITE}', '${OTHER}');`);
  await db.exec(await readFile(new URL('../supabase/migrations/20261230060000_allowed_sites.sql', import.meta.url), 'utf8'));
  await db.exec(`set role service_role; insert into public.allowed_sites (user_id, person_id, host) values ('${USER}', '${PERSON}', 'shop.example'), ('${OTHER}', '${SITE}', 'shop.example')`);
  await assert.rejects(db.exec(`insert into public.allowed_sites (user_id, person_id, host) values ('${USER}', '${PERSON}', 'shop.example')`), /unique/);
  await db.exec(`reset role; set role anon`);
  await assert.rejects(db.query('select * from public.allowed_sites'), /permission denied/);
  await db.exec(`reset role; set role authenticated; set request.jwt.claim.sub = '${USER}'`);
  assert.deepEqual((await db.query('select user_id from public.allowed_sites')).rows, [{ user_id: USER }]);
  for (const sql of [`insert into public.allowed_sites (user_id, person_id, host) values ('${USER}', '${PERSON}', 'b.example')`, 'delete from public.allowed_sites', `update public.allowed_sites set host = 'c.example'`])
    await assert.rejects(db.exec(sql), /permission denied/);
  await db.exec(`reset role; delete from auth.users where id = '${USER}'`);
  assert.equal((await db.query('select 1 from public.allowed_sites')).rows.length, 1, 'deleted with the account');
});
