import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import remove from '../api/account-delete.js';
import { GET } from '../api/dns-query.js';

const USER = '11111111-1111-4111-8111-111111111111', OTHER = '44444444-4444-4444-8444-444444444444';
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
function env(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(key => [key, process.env[key]]));
  const apply = set => { for (const [key, value] of Object.entries(set)) if (value === undefined) delete process.env[key]; else process.env[key] = value; };
  apply(values); t.after(() => apply(previous));
}
function response() {
  return { code: 200, headers: {}, body: null, setHeader(k, v) { this.headers[k] = v; }, status(n) { this.code = n; return this; }, json(v) { this.body = v; return this; } };
}
const request = (body, headers = {}) => ({ method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer session', ...headers }, body });
function mockAuth(t, options = {}) {
  const deleted = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const u = new URL(String(url));
    if (u.pathname === '/auth/v1/user') return json({ id: USER, email: 'caregiver@example.test' });
    if (u.pathname === '/auth/v1/token') {
      const { email, password } = JSON.parse(init.body);
      assert.equal(email, 'caregiver@example.test');
      if (options.tokenStatus) return json({ message: 'no' }, options.tokenStatus);
      if (password !== 'right') return json({ error_code: 'invalid_credentials', msg: 'Invalid login credentials' }, 400);
      return json({ access_token: 'a', refresh_token: 'r', expires_in: 3600, token_type: 'bearer', user: { id: options.tokenUser || USER } });
    }
    if (u.pathname.startsWith('/auth/v1/admin/users/') && init.method === 'DELETE') {
      assert.equal(new Headers(init.headers).get('apikey'), 'test-secret-key');
      if (options.deleteFails) return json({ msg: 'Database error' }, 500);
      deleted.push(u.pathname.split('/').pop());
      return json({});
    }
    throw new Error('unexpected ' + u.pathname);
  });
  return deleted;
}

test('an account is deleted only with a session and the right password, and only the caller\u2019s', async t => {
  env(t, { SUPABASE_SECRET_KEY: 'test-secret-key', DEVICE_PROTECTION_ENABLED: undefined });
  const deleted = mockAuth(t);
  const run = async (body, headers) => { const res = response(); await remove(request(body, headers), res); return res; };
  assert.equal((await run({ password: 'right' }, { authorization: '' })).code, 401);
  assert.equal((await run({})).code, 400);
  assert.equal((await run({ password: 'wrong' })).code, 403);
  assert.deepEqual(deleted, []);
  const ok = await run({ password: 'right', userId: OTHER });
  assert.equal(ok.code, 200); assert.deepEqual(ok.body, { deleted: true });
  assert.deepEqual(deleted, [USER], 'a user id in the request is ignored');
});

test('account deletion never claims success when a step fails', async t => {
  env(t, { SUPABASE_SECRET_KEY: 'test-secret-key' });
  for (const [options, code] of [[{ deleteFails: true }, 503], [{ tokenStatus: 429 }, 429], [{ tokenUser: OTHER }, 503]]) {
    const deleted = mockAuth(t, options), res = response();
    await remove(request({ password: 'right' }), res);
    assert.equal(res.code, code); assert.ok(res.body.error); assert.deepEqual(deleted, []);
    t.mock.restoreAll();
  }
});

test('the migration deletes one account completely and keeps only its phones\u2019 credential hashes', async t => {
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
    create table public.protected_people (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), name text, unique (id, user_id));
    create table public.activity (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), person_id uuid references public.protected_people(id) on delete cascade, text text not null, resolved boolean default false);
    create table public.scam_checks (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), person_id uuid,
      constraint scam_checks_person_owner_fkey foreign key (person_id, user_id) references public.protected_people (id, user_id) on delete set null (person_id));
  `);
  const migrate = async name => db.exec(await readFile(new URL('../supabase/migrations/' + name, import.meta.url), 'utf8'));
  await migrate('20261221090000_device_protection.sql');
  await migrate('20261229120000_account_deletion.sql');
  for (const [user, tag] of [[USER, 'mine'], [OTHER, 'other']]) {
    await db.exec(`
      insert into public.protected_people (user_id, name) values ('${user}', '${tag}');
      insert into public.device_installations (user_id, person_id, token_hash) select user_id, id, '${tag}-hash' from public.protected_people where user_id = '${user}';
      insert into public.device_installations (user_id, person_id, setup_code_hash) select user_id, id, '${tag}-setup' from public.protected_people where user_id = '${user}';
      insert into public.activity (user_id, person_id, text, device_installation_id) select user_id, person_id, 'Blocked', id from public.device_installations where token_hash = '${tag}-hash';
      insert into public.activity (user_id, text) values ('${user}', 'No person');
      insert into public.scam_checks (user_id, person_id) select user_id, id from public.protected_people where user_id = '${user}';
      insert into public.scam_checks (user_id) values ('${user}');`);
  }
  await db.exec(`delete from auth.users where id = '${USER}'`);
  for (const [table, left] of [['protected_people', 1], ['device_installations', 2], ['activity', 2], ['scam_checks', 2]]) {
    const { rows } = await db.query(`select user_id from public.${table}`);
    assert.equal(rows.length, left, table);
    assert.ok(rows.every(row => row.user_id === OTHER), table + ' keeps only the other account');
  }
  assert.deepEqual((await db.query('select token_hash from public.device_retired_tokens')).rows, [{ token_hash: 'mine-hash' }]);

  // A caregiver removing a loved one retires the phone too, but can't read the table.
  await db.exec(`grant delete, select on public.protected_people to authenticated; set role authenticated`);
  await db.exec(`delete from public.protected_people where user_id = '${OTHER}'`);
  await assert.rejects(db.query('select * from public.device_retired_tokens'), /permission denied/);
  await db.exec('reset role; set role service_role');
  assert.equal((await db.query('select 1 from public.device_retired_tokens')).rows.length, 2);
  await db.exec('reset role');
});

test('a phone whose records were deleted keeps its internet; a made-up credential is still refused', async t => {
  env(t, { SUPABASE_SECRET_KEY: 'test-secret-key', DEVICE_PROTECTION_ENABLED: 'true' });
  const retired = 'r'.repeat(43), hash = createHash('sha256').update(retired).digest('hex');
  let upstream = 0, writes = 0;
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const u = new URL(String(url));
    if (u.pathname === '/dns-query') { upstream++; const reply = new Uint8Array(init.body); reply[2] |= 0x80; return new Response(reply); }
    if (u.pathname.startsWith('/rest/v1/') && init.method && init.method !== 'GET') writes++;
    if (u.pathname.endsWith('/device_installations')) return json([]);
    if (u.pathname.endsWith('/device_retired_tokens')) return json(u.searchParams.get('token_hash') === 'eq.' + hash ? [{ retired_at: '2026-12-29T00:00:00Z' }] : []);
    return new Response('', { status: 404 });
  });
  const ask = async token => {
    const labels = ['scam-test', 'getproteva', 'com'].flatMap(label => [label.length, ...Buffer.from(label)]);
    const dns = Buffer.from([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...labels, 0, 0, 1, 0, 1]).toString('base64url');
    return new Uint8Array(await (await GET(new Request('https://getproteva.com/api/dns-query?token=' + token + '&dns=' + dns))).arrayBuffer())[3] & 15;
  };
  assert.equal(await ask(retired), 0);
  assert.equal(upstream, 1, 'answered normally, without filtering');
  assert.equal(await ask('x'.repeat(43)), 5);
  assert.equal(upstream, 1); assert.equal(writes, 0, 'nothing is recorded');
});
