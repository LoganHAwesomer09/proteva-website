import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import { instantEmail, dailyEmail, defang, sendInstantAlert, sendDailySummaries } from '../lib/alerts.js';
import cron from '../api/alerts-daily.js';

const USER = '11111111-1111-4111-8111-111111111111', PERSON = '22222222-2222-4222-8222-222222222222';

// A tiny stand-in for the Supabase client: records each query and answers from `reply`.
function fakeStore(reply) {
  const queries = [];
  const builder = table => {
    const q = { table, op: 'select', filters: [], body: null };
    queries.push(q);
    const chain = new Proxy({}, {
      get(_, name) {
        if (name === 'then') return (ok, fail) => Promise.resolve(reply(q)).then(ok, fail);
        return (...args) => {
          if (name === 'update' || name === 'insert') { q.op = name; q.body = args[0]; }
          else if (name !== 'select' && name !== 'maybeSingle' && name !== 'single' && name !== 'order' && name !== 'limit') q.filters.push([name, ...args]);
          return chain;
        };
      }
    });
    return chain;
  };
  return { queries, from: builder, auth: { admin: { getUserById: async id => ({ data: { user: { id, email: 'carer@example.test' } } }) } } };
}
function withKey(t) {
  process.env.RESEND_API_KEY = 're_test';
  t.after(() => { delete process.env.RESEND_API_KEY; });
}
function fakeMail() {
  const sent = [];
  const fetchImpl = async (url, options) => { sent.push({ url, ...JSON.parse(options.body), auth: options.headers.Authorization }); return new Response('{}', { status: 200 }); };
  return { sent, fetchImpl };
}
const activity = { id: 'a1', user_id: USER, person_id: PERSON, device_installation_id: 'd1' };

test('alert emails never contain a clickable scam address and escape names', () => {
  assert.equal(defang('paypa1-secure.com'), 'paypa1-secure[.]com');
  const mail = instantEmail({ personName: 'Rose <b>', deviceLabel: 'iPhone', host: 'paypa1-secure.com' });
  assert.match(mail.subject, /^Proteva stopped a scam website on Rose <b>’s iPhone$/);
  assert.ok(mail.html.includes('Rose &lt;b&gt;'));
  assert.ok(!mail.html.includes('paypa1-secure.com') && !mail.text.includes('paypa1-secure.com'));
  assert.ok(mail.html.includes('paypa1-secure[.]com'));
  assert.match(instantEmail({ personName: 'James', deviceLabel: 'iPhone', test: true }).subject, /protecting James’ iPhone/);
  const daily = dailyEmail([{ personName: 'Rose', host: 'a.example' }, { personName: 'Rose', host: 'a.example' }, { personName: 'Jon', host: 'b.example' }, { personName: 'Rose', host: 'x', test: true }]);
  assert.equal(daily.subject, 'Proteva stopped 3 scam websites in the last day');
  assert.equal((daily.html.match(/a\[\.\]example/g) || []).length, 1, 'the same site is listed once');
});

test('an instant alert goes to the caregiver, at most once per loved one an hour, and respects their setting', async t => {
  withKey(t);
  let mode = null, recent = [];
  const store = fakeStore(q => {
    if (q.table === 'alert_settings') return { data: mode ? { block_alerts: mode } : null };
    if (q.table === 'activity' && q.op === 'select') return { data: recent };
    if (q.table === 'protected_people') return { data: { name: 'Rose' } };
    if (q.table === 'device_installations') return { data: { label: 'iPhone' } };
    return { data: null };
  });
  const mail = fakeMail();
  assert.equal(await sendInstantAlert(store, activity, { host: 'scam.example', fetchImpl: mail.fetchImpl }), true);
  assert.equal(mail.sent[0].url, 'https://api.resend.com/emails');
  assert.deepEqual(mail.sent[0].to, ['carer@example.test']);
  assert.equal(mail.sent[0].auth, 'Bearer re_test');
  assert.match(mail.sent[0].subject, /Rose’s iPhone/);
  const marked = store.queries.find(q => q.table === 'activity' && q.op === 'update');
  assert.ok(marked.body.alert_emailed_at); assert.deepEqual(marked.filters[0], ['eq', 'id', 'a1']);

  recent = [{ id: 'earlier' }];
  assert.equal(await sendInstantAlert(store, activity, { host: 'scam.example', fetchImpl: mail.fetchImpl }), false, 'already emailed this hour');
  assert.equal(await sendInstantAlert(store, activity, { host: 'scam-test.getproteva.com', test: true, fetchImpl: mail.fetchImpl }), true, 'a setup test always confirms');
  recent = [];
  for (const choice of ['daily', 'off']) {
    mode = choice;
    assert.equal(await sendInstantAlert(store, activity, { host: 'scam.example', fetchImpl: mail.fetchImpl }), false);
  }
  assert.equal(mail.sent.length, 2);
});

test('alerts are off without an email key, and a failing email service never throws', async t => {
  const store = fakeStore(() => ({ data: null }));
  assert.equal(await sendInstantAlert(store, activity, { host: 'x.example', fetchImpl: async () => { throw new Error('should not send'); } }), false);
  withKey(t);
  assert.equal(await sendInstantAlert(store, activity, { host: 'x.example', fetchImpl: async () => { throw new Error('network down'); } }), false);
  assert.equal(await sendInstantAlert(store, activity, { host: 'x.example', fetchImpl: async () => new Response('', { status: 500 }) }), false);
  assert.ok(!store.queries.some(q => q.op === 'update'), 'nothing is marked as emailed when sending fails');
});

test('daily summaries cover only unsent blocks from the last day, for caregivers who chose them', async t => {
  withKey(t);
  const rows = [{ id: 'r1', person_id: PERSON, text: 'Blocked a scam website: a.example', device_event_key: 'a.example 2026-12-22T10' }, { id: 'r2', person_id: PERSON, text: 'Blocked a scam website: b.example', device_event_key: 'b.example 2026-12-22T11' }];
  const store = fakeStore(q => {
    if (q.table === 'alert_settings') return { data: [{ user_id: USER }] };
    if (q.table === 'activity' && q.op === 'select') return { data: rows };
    if (q.table === 'protected_people') return { data: [{ id: PERSON, name: 'Rose' }] };
    return { data: null };
  });
  const mail = fakeMail();
  assert.equal(await sendDailySummaries(store, { fetchImpl: mail.fetchImpl, now: Date.parse('2026-12-22T14:00:00Z') }), 1);
  assert.equal(mail.sent[0].subject, 'Proteva stopped 2 scam websites in the last day');
  const lookup = store.queries.find(q => q.table === 'activity' && q.op === 'select');
  assert.deepEqual(lookup.filters.find(f => f[0] === 'is'), ['is', 'alert_emailed_at', null]);
  assert.deepEqual(lookup.filters.find(f => f[0] === 'gte'), ['gte', 'created_at', '2026-12-20T14:00:00.000Z'], 'looks back two days so a late run misses nothing');
  assert.deepEqual(store.queries.find(q => q.op === 'update').filters[0], ['in', 'id', ['r1', 'r2']]);
});

test('the daily job only runs for Vercel Cron with the shared secret', async t => {
  const res = () => ({ statusCode: 200, headers: {}, body: null, setHeader(k, v) { this.headers[k] = v; }, status(n) { this.statusCode = n; return this; }, json(v) { this.body = v; return this; } });
  let r = res();
  await cron({ method: 'GET', headers: { authorization: 'Bearer anything' } }, r);
  assert.equal(r.statusCode, 401, 'no secret configured means nobody may run it');
  process.env.CRON_SECRET = 'cron-secret';
  t.after(() => { delete process.env.CRON_SECRET; });
  r = res();
  await cron({ method: 'GET', headers: { authorization: 'Bearer wrong-secret' } }, r);
  assert.equal(r.statusCode, 401);
  r = res();
  await cron({ method: 'GET', headers: { authorization: 'Bearer cron-secret' } }, r);
  assert.equal(r.statusCode, 503, 'gets past the check; device settings are off in tests');
});

test('caregivers can read and change only their own alert setting', async t => {
  const db = await PGlite.create();
  t.after(() => db.close());
  const other = '44444444-4444-4444-8444-444444444444';
  await db.exec(`
    create role authenticated; create role anon; create role service_role;
    create schema auth;
    create table auth.users (id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to authenticated, anon, service_role;
    grant execute on function auth.uid() to authenticated;
    insert into auth.users values ('${USER}'), ('${other}');
    create table public.activity (id uuid primary key default gen_random_uuid(), user_id uuid not null, created_at timestamptz default now(), device_installation_id uuid);
  `);
  await db.exec(await readFile(new URL('../supabase/migrations/20261222150000_scam_alerts.sql', import.meta.url), 'utf8'));
  const as = async user => { await db.exec('reset role; set role authenticated'); await db.query("select set_config('request.jwt.claim.sub',$1,false)", [user]); };
  await as(USER);
  await db.exec("insert into public.alert_settings (block_alerts) values ('daily')");
  assert.equal((await db.query('select block_alerts from public.alert_settings')).rows[0].block_alerts, 'daily');
  // The same upsert the app sends: all three columns, updating on conflict.
  await db.exec("insert into public.alert_settings (user_id, block_alerts, updated_at) values (auth.uid(), 'off', now()) on conflict (user_id) do update set block_alerts = excluded.block_alerts, updated_at = excluded.updated_at");
  assert.equal((await db.query('select block_alerts from public.alert_settings')).rows[0].block_alerts, 'off');
  await assert.rejects(db.exec("update public.alert_settings set block_alerts = 'sometimes'"), /check constraint/);
  await assert.rejects(db.exec(`insert into public.alert_settings (user_id, block_alerts) values ('${other}', 'off')`), /row-level security/);
  await as(other);
  assert.equal((await db.query('select * from public.alert_settings')).rows.length, 0);
  await db.exec("update public.alert_settings set block_alerts = 'instant'");
  await as(USER);
  assert.equal((await db.query('select block_alerts from public.alert_settings')).rows[0].block_alerts, 'off', 'another account cannot change it');
  await assert.rejects(db.exec('select 1 from public.alert_settings; set role anon; select * from public.alert_settings'), /permission denied/);
});

// ---- One-click unsubscribe and the welcome email ----
import unsubscribe from '../api/alerts-unsubscribe.js';
import { unsubscribeToken, verifyUnsubscribe, unsubscribeUrl, sendWelcome, welcomeEmail, turnOffAlerts } from '../lib/alerts.js';

function withSigning(t) {
  process.env.UNSUBSCRIBE_SECRET = 'signing-test-key';
  t.after(() => { delete process.env.UNSUBSCRIBE_SECRET; });
}

test('unsubscribe links are signed per caregiver and appear in the email and its headers', async t => {
  withKey(t); withSigning(t);
  const token = unsubscribeToken(USER);
  assert.ok(verifyUnsubscribe(USER, token));
  assert.ok(!verifyUnsubscribe('44444444-4444-4444-8444-444444444444', token), 'one caregiver\u2019s link cannot turn off another\u2019s alerts');
  assert.ok(!verifyUnsubscribe(USER, token.slice(1)) && !verifyUnsubscribe(USER, ''));
  const store = fakeStore(q => q.table === 'protected_people' ? { data: { name: 'Rose' } } : q.table === 'device_installations' ? { data: { label: 'iPhone' } } : { data: null });
  const mail = fakeMail();
  await sendInstantAlert(store, activity, { host: 'scam.example', fetchImpl: mail.fetchImpl });
  const link = unsubscribeUrl(USER);
  assert.equal(mail.sent[0].headers['List-Unsubscribe'], '<' + link + '>');
  assert.equal(mail.sent[0].headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');
  assert.ok(mail.sent[0].html.includes('turn them off') && mail.sent[0].html.includes(link.replace(/&/g, '&amp;')));
  assert.ok(mail.sent[0].text.includes('Turn off these emails: ' + link));
});

test('the unsubscribe page asks before turning alerts off, and refuses forged links', async t => {
  withSigning(t);
  const res = () => ({ statusCode: 200, headers: {}, body: '', setHeader(k, v) { this.headers[k] = v; }, end(v) { this.body = v; } });
  const good = '/api/alerts-unsubscribe?u=' + USER + '&t=' + unsubscribeToken(USER);
  let r = res();
  await unsubscribe({ method: 'GET', url: good, headers: {} }, r);
  assert.equal(r.statusCode, 200);
  assert.match(r.body, /<form method="post"/);
  assert.match(r.body, /Stop alert emails/);
  r = res();
  await unsubscribe({ method: 'POST', url: '/api/alerts-unsubscribe?u=' + USER + '&t=forged', headers: {} }, r);
  assert.equal(r.statusCode, 400);
  r = res();
  await unsubscribe({ method: 'POST', url: good, headers: {} }, r);
  assert.equal(r.statusCode, 503, 'a valid link gets through; device settings are off in tests');
  const store = fakeStore(() => ({ error: null }));
  await turnOffAlerts(store, USER);
  assert.equal(store.queries[0].table, 'alert_settings');
});

test('the welcome email goes out for a caregiver\u2019s first protected device only', async t => {
  withKey(t); withSigning(t);
  let mode = null, others = [];
  const store = fakeStore(q => {
    if (q.table === 'alert_settings') return { data: mode ? { block_alerts: mode } : null };
    if (q.table === 'device_installations' && q.filters.some(f => f[0] === 'neq')) return { data: others };
    if (q.table === 'device_installations') return { data: { label: 'iPhone' } };
    if (q.table === 'protected_people') return { data: { name: 'Jon Hagen' } };
    return { data: null };
  });
  const mail = fakeMail();
  const device = { id: 'd1', user_id: USER, person_id: PERSON };
  assert.equal(await sendWelcome(store, device, { fetchImpl: mail.fetchImpl }), true);
  assert.equal(mail.sent[0].subject, 'Proteva is now protecting Jon Hagen\u2019s iPhone');
  assert.match(mail.sent[0].text, /add alerts@getproteva\.com to your contacts/);
  assert.ok(mail.sent[0].headers['List-Unsubscribe']);
  others = [{ id: 'd0' }];
  assert.equal(await sendWelcome(store, device, { fetchImpl: mail.fetchImpl }), false, 'not for a second device');
  others = []; mode = 'off';
  assert.equal(await sendWelcome(store, device, { fetchImpl: mail.fetchImpl }), false, 'not when alerts are off');
  assert.ok(!welcomeEmail({ personName: '<b>', deviceLabel: 'iPad' }).html.includes('<b>'));
});

// ---- Devices that have gone quiet, and the job log ----
import { runDailyJob } from '../api/alerts-daily.js';
import { sendQuietNotices, quietEmail } from '../lib/alerts.js';

test('a protected device that goes quiet is reported once, unless alerts are off or the email fails', async t => {
  withKey(t); withSigning(t);
  let mode = null;
  const store = fakeStore(q => {
    if (q.table === 'alert_settings') return { data: mode ? { block_alerts: mode } : null };
    if (q.table === 'protected_people') return { data: { name: 'Rose' } };
    if (q.table === 'device_installations' && q.op === 'select') return { data: [{ id: 'd1', user_id: USER, person_id: PERSON, label: 'iPhone' }] };
    return { data: null };
  });
  const marks = () => store.queries.filter(q => q.table === 'device_installations' && q.op === 'update');
  const mail = fakeMail(), now = Date.parse('2026-12-30T14:00:00Z');
  assert.equal(await sendQuietNotices(store, { fetchImpl: async () => new Response('', { status: 500 }), now }), 0);
  assert.equal(marks().length, 0, 'a failed email is tried again the next day');
  assert.equal(await sendQuietNotices(store, { fetchImpl: mail.fetchImpl, now }), 1);
  assert.equal(mail.sent[0].subject, 'Proteva hasn\u2019t heard from Rose\u2019s iPhone');
  assert.ok(mail.sent[0].headers['List-Unsubscribe']);
  assert.equal(marks().length, 1); assert.ok(marks()[0].body.quiet_notified_at);
  const { filters } = store.queries.find(q => q.table === 'device_installations' && q.op === 'select');
  assert.deepEqual(filters, [['is', 'revoked_at', null], ['is', 'quiet_notified_at', null], ['lt', 'last_seen_at', '2026-12-27T14:00:00.000Z']]);
  mode = 'off';
  assert.equal(await sendQuietNotices(store, { fetchImpl: mail.fetchImpl, now }), 0);
  assert.equal(mail.sent.length, 1);
  assert.ok(!quietEmail({ personName: '<b>', deviceLabel: 'iPad' }).html.includes('<b>'));
});

test('the daily job is logged only when every part worked', async t => {
  withKey(t);
  let broken = false;
  const store = fakeStore(q => broken && q.table === 'device_installations' ? { error: new Error('down') } : { data: [] });
  assert.deepEqual(await runDailyJob(store), { sent: 0, quiet: 0, weekly: 0 });
  assert.equal(store.queries.filter(q => q.table === 'job_runs').length, 1);
  broken = true;
  await assert.rejects(runDailyJob(store), /Daily job failed/);
  assert.equal(store.queries.filter(q => q.table === 'job_runs').length, 1);
});

test('visitors lose table-wide rights, the app keeps working, and job logs stay private', async t => {
  const db = await PGlite.create();
  t.after(() => db.close());
  await db.exec(`
    create role authenticated; create role anon; create role service_role bypassrls;
    create schema auth; create table auth.users (id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to authenticated, anon, service_role;
    alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
    insert into auth.users values ('${USER}');
    create table public.protected_people (id uuid primary key default gen_random_uuid(), user_id uuid not null, name text);
    create table public.activity (id uuid primary key default gen_random_uuid(), user_id uuid not null, person_id uuid, text text);
    create table public.scam_checks (id uuid primary key default gen_random_uuid(), user_id uuid not null);
    create table public.waitlist (email text primary key);
    create table public.device_installations (id uuid primary key, person_id uuid);
    alter table public.waitlist enable row level security;
    create policy "Anyone can join the waitlist" on public.waitlist for insert to anon with check (true);
  `);
  for (const table of ['protected_people', 'activity', 'scam_checks']) await db.exec(`alter table public.${table} enable row level security; create policy own on public.${table} to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id)`);
  await db.exec(await readFile(new URL('../supabase/migrations/20261230030000_quiet_devices_and_hardening.sql', import.meta.url), 'utf8'));
  const as = role => db.exec('reset role; set role ' + role);
  await as('anon');
  for (const table of ['protected_people', 'activity', 'scam_checks', 'waitlist', 'job_runs']) await assert.rejects(db.exec('select * from public.' + table), /permission denied/, table);
  await db.exec("insert into public.waitlist values ('a@example.test')");
  await as('authenticated');
  await db.query("select set_config('request.jwt.claim.sub',$1,false)", [USER]);
  for (const table of ['protected_people', 'activity', 'scam_checks', 'waitlist']) await assert.rejects(db.exec('truncate public.' + table), /permission denied/, table);
  await db.exec("insert into public.waitlist values ('b@example.test')");
  await db.exec(`insert into public.protected_people (user_id, name) values ('${USER}', 'Rose'); update public.protected_people set name = 'Rosie'; delete from public.protected_people`);
  await assert.rejects(db.exec('select * from public.job_runs'), /permission denied/);
  await as('service_role');
  await db.exec("insert into public.job_runs (job) values ('alerts-daily') on conflict (job) do update set last_ok_at = now()");
});