import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import { sendWeeklyReports, weeklyEmail, weekStart, TIPS } from '../lib/weekly.js';
import { unsubscribeToken, unsubscribeUrl, verifyUnsubscribe, turnOffAlerts } from '../lib/alerts.js';
import unsubscribe from '../api/alerts-unsubscribe.js';

const USER = '11111111-1111-4111-8111-111111111111', ROSE = '22222222-2222-4222-8222-222222222222', JON = '33333333-3333-4333-8333-333333333333';
const MONDAY = Date.parse('2027-01-04T14:00:00Z');
function keys(t) {
  process.env.RESEND_API_KEY = 're_test'; process.env.UNSUBSCRIBE_SECRET = 'signing-test-key';
  t.after(() => { delete process.env.RESEND_API_KEY; delete process.env.UNSUBSCRIBE_SECRET; });
}
// Answers each table from `tables` and remembers what was written.
function fakeStore(tables) {
  const saved = [];
  return {
    saved,
    from(table) {
      const chain = new Proxy({}, { get: (_, name) => name === 'then'
        ? (ok, fail) => Promise.resolve(tables[table] instanceof Error ? { error: tables[table] } : { data: tables[table] ?? null }).then(ok, fail)
        : (...args) => { if (name === 'upsert') saved.push(args[0]); return chain; } });
      return chain;
    },
    auth: { admin: { getUserById: async () => ({ data: { user: { email: 'carer@example.test' } } }) } }
  };
}
const world = () => ({
  device_installations: [
    { user_id: USER, person_id: ROSE, label: 'Kitchen iPad', activated_at: '2026-12-01T00:00:00Z', last_seen_at: '2027-01-04T13:00:00Z' },
    { user_id: USER, person_id: ROSE, label: 'iPhone', activated_at: '2026-12-01T00:00:00Z', last_seen_at: '2026-12-30T13:00:00Z' }],
  alert_settings: null,
  protected_people: [{ id: ROSE, name: 'Rose' }, { id: JON, name: 'Jon' }],
  activity: ['paypa1.example x', 'paypa1.example y', 'cdn.shop.example x', 'scam-test.getproteva.com x'].map(device_event_key => ({ person_id: ROSE, device_event_key })),
  allowed_sites: [{ person_id: ROSE, host: 'shop.example' }]
});
function mail(ok = true) {
  const sent = [];
  return { sent, fetchImpl: async (_, options) => { sent.push(JSON.parse(options.body)); return new Response('{}', { status: ok ? 200 : 500 }); } };
}

test('the report counts each real scam site once and shows which devices are protected', async t => {
  keys(t);
  const store = fakeStore(world()), box = mail();
  assert.equal(await sendWeeklyReports(store, { fetchImpl: box.fetchImpl, now: MONDAY }), 1);
  const [email] = box.sent;
  assert.equal(email.subject, 'Your week with Proteva: 1 scam website stopped');
  assert.match(email.text, /Kitchen iPad: protected\n/); assert.match(email.text, /iPhone: not heard from for 3 days/);
  assert.ok(email.html.includes('paypa1[.]example') && !email.html.includes('paypa1.example'), 'never a clickable scam address');
  for (const hidden of ['shop', 'scam-test', 'Jon']) assert.ok(!email.text.includes(hidden), hidden + ' is left out');
  assert.equal(email.headers['List-Unsubscribe'], '<' + unsubscribeUrl(USER, 'weekly') + '>');
  assert.deepEqual(store.saved, [{ user_id: USER, weekly_sent_at: '2027-01-04T14:00:00.000Z' }]);
});

test('it goes out once a week, on Monday or else Tuesday, and never when switched off', async t => {
  keys(t);
  const day = 86400000;
  const run = async (now, changes = {}, box = mail()) => { const store = fakeStore({ ...world(), ...changes }); const count = await sendWeeklyReports(store, { fetchImpl: box.fetchImpl, now }); return { count, saved: store.saved.length }; };
  assert.equal(new Date(weekStart(MONDAY)).toISOString(), '2027-01-04T00:00:00.000Z');
  assert.equal(weekStart(MONDAY + 6 * day), weekStart(MONDAY));
  for (const later of [2, 3, 4, 5, 6]) assert.equal((await run(MONDAY + later * day)).count, 0);
  const lastWeek = { weekly_report: true, weekly_sent_at: new Date(MONDAY - 6 * day).toISOString() }, today = { weekly_report: true, weekly_sent_at: new Date(MONDAY).toISOString() };
  assert.equal((await run(MONDAY, { alert_settings: lastWeek })).count, 1);
  assert.equal((await run(MONDAY + day, { alert_settings: today })).count, 0, 'not twice');
  assert.equal((await run(MONDAY + day, { alert_settings: lastWeek })).count, 1, 'Tuesday catches up');
  assert.equal((await run(MONDAY, { alert_settings: { weekly_report: false } })).count, 0);
  assert.deepEqual(await run(MONDAY, {}, mail(false)), { count: 0, saved: 0 }, 'a failed email is not marked as sent');
  for (const table of ['activity', 'alert_settings', 'allowed_sites']) assert.equal((await run(MONDAY, { [table]: new Error('down') })).count, 0, 'never a false "all quiet"');
  assert.equal((await run(MONDAY, { device_installations: [] })).count, 0);
  await assert.rejects(run(MONDAY, { device_installations: new Error('down') }));
});

test('a quiet week reads well, and names are escaped', () => {
  const email = weeklyEmail({ people: [{ name: '<b>Rose', devices: [{ label: '<i>iPad', quiet: false }], hosts: [] }], tip: TIPS[0] });
  assert.equal(email.subject, 'Your week with Proteva: all quiet');
  assert.ok(!email.html.includes('<b>Rose') && !email.html.includes('<i>iPad') && !email.html.includes('Blocked by mistake'));
  const silent = weeklyEmail({ people: [{ name: 'Rose', devices: [{ label: 'iPad', quiet: true }], hosts: [] }], tip: TIPS[0] });
  assert.equal(silent.subject, 'Your week with Proteva: a device to check');
  assert.ok(!/all quiet|good news|Nothing is needed/i.test(silent.html), 'never reassuring when protection may be off');
  const many = weeklyEmail({ people: [{ name: 'Rose', devices: [], hosts: [1, 2, 3, 4, 5, 6, 7].map(n => n + '.example') }], tip: TIPS[0] });
  assert.match(many.text, /5\[\.\]example and 2 more/);
});

test('the weekly unsubscribe link stops only the weekly report; the alert link stops both', async t => {
  keys(t);
  const weekly = unsubscribeToken(USER, 'weekly');
  assert.ok(verifyUnsubscribe(USER, weekly, 'weekly'));
  assert.ok(!verifyUnsubscribe(USER, weekly) && !verifyUnsubscribe(USER, unsubscribeToken(USER), 'weekly'), 'links are not interchangeable');
  const store = fakeStore({});
  await turnOffAlerts(store, USER, 'weekly'); await turnOffAlerts(store, USER);
  assert.deepEqual(store.saved.map(({ block_alerts, weekly_report }) => [block_alerts, weekly_report]), [[undefined, false], ['off', false]]);
  const res = { headers: {}, setHeader() {}, end(body) { this.body = body; } };
  await unsubscribe({ method: 'GET', url: new URL(unsubscribeUrl(USER, 'weekly')).pathname + new URL(unsubscribeUrl(USER, 'weekly')).search, headers: {} }, res);
  assert.equal(res.statusCode, 200); assert.match(res.body, /Stop the weekly report\?/); assert.match(res.body, /k=weekly/);
});

test('the weekly switch: on by default, off for anyone who had turned emails off, and only the server marks it sent', async t => {
  const db = await PGlite.create();
  t.after(() => db.close());
  await db.exec(`
    create role authenticated; create role anon; create role service_role bypassrls;
    create schema auth; create table auth.users (id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to authenticated, anon, service_role;
    insert into auth.users values ('${USER}'), ('${JON}');
    create table public.activity (id uuid primary key, user_id uuid, created_at timestamptz, device_installation_id uuid);`);
  const migrate = async name => db.exec(await readFile(new URL('../supabase/migrations/' + name, import.meta.url), 'utf8'));
  await migrate('20261222150000_scam_alerts.sql');
  await db.exec(`insert into public.alert_settings (user_id, block_alerts) values ('${JON}', 'off')`);
  await migrate('20261230070000_weekly_report.sql');
  assert.equal((await db.query('select weekly_report from public.alert_settings')).rows[0].weekly_report, false);
  await db.exec(`set role service_role; insert into public.alert_settings (user_id, weekly_sent_at) values ('${USER}', now()) on conflict (user_id) do update set weekly_sent_at = excluded.weekly_sent_at`);
  await db.exec(`reset role; set role authenticated; set request.jwt.claim.sub = '${USER}'`);
  assert.deepEqual((await db.query('select block_alerts, weekly_report from public.alert_settings')).rows, [{ block_alerts: 'instant', weekly_report: true }]);
  await db.exec(`insert into public.alert_settings (user_id, weekly_report, updated_at) values ('${USER}', false, now()) on conflict (user_id) do update set weekly_report = excluded.weekly_report, updated_at = excluded.updated_at`);
  assert.equal((await db.query('select weekly_report from public.alert_settings')).rows[0].weekly_report, false);
  await assert.rejects(db.exec('update public.alert_settings set weekly_sent_at = null'), /permission denied/);
});
