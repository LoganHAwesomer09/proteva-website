// Caregiver scam alerts by email. Server-only: uses the Supabase secret key.
//
// Sending goes through one small function (sendEmail) so the email service can be
// swapped without touching anything else. Today it is Resend (RESEND_API_KEY).
// With no key set, alerts are simply not sent; blocks still show in the dashboard.

import { covers } from '../resolver/policy.js';
import { createHmac, timingSafeEqual } from 'node:crypto';

export const SITE = 'https://getproteva.com';
const INSTANT_GAP_MS = 3600000; // at most one instant email per loved one per hour

export const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
// "paypa1-secure[.]com": email apps turn plain addresses into links, and nobody should
// be one tap away from a scam site in their inbox.
export const defang = host => String(host).replace(/\./g, '[.]');
const possessive = name => name + (/s$/i.test(name) ? '\u2019' : '\u2019s');

// One-click unsubscribe links are signed per caregiver, so nobody can turn off someone
// else's alerts by guessing an address. The signing key never leaves the server.
function signingKey() {
  return process.env.UNSUBSCRIBE_SECRET || process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '';
}
// kind: 'alerts' (the scam alerts) or 'weekly' (only the weekly report).
export function unsubscribeToken(userId, kind = 'alerts') {
  const key = signingKey();
  return key ? createHmac('sha256', key).update((kind === 'weekly' ? 'proteva-unsubscribe-weekly:' : 'proteva-unsubscribe:') + userId).digest('base64url').slice(0, 32) : '';
}
export function verifyUnsubscribe(userId, token, kind) {
  const expected = Buffer.from(unsubscribeToken(userId, kind)), given = Buffer.from(String(token || ''));
  return expected.length > 0 && expected.length === given.length && timingSafeEqual(expected, given);
}
export function unsubscribeUrl(userId, kind) {
  const token = unsubscribeToken(userId, kind);
  return token ? SITE + '/api/alerts-unsubscribe?u=' + encodeURIComponent(userId) + '&t=' + token + (kind === 'weekly' ? '&k=weekly' : '') : null;
}

// unsubscribe: the caregiver's signed link. Mail apps show their own "Unsubscribe"
// button from these headers (RFC 8058), which keeps alerts out of spam reports.
export async function sendEmail({ to, subject, html, text, unsubscribe }, fetchImpl = fetch) {
  const key = process.env.RESEND_API_KEY;
  if (!key || !to) return false;
  const headers = unsubscribe ? { 'List-Unsubscribe': '<' + unsubscribe + '>', 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' } : undefined;
  const response = await fetchImpl('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.ALERT_FROM || 'Proteva <alerts@getproteva.com>', to: [to], subject, html, text, headers }),
    signal: AbortSignal.timeout(8000)
  });
  return response.ok;
}

export function layout(heading, bodyHtml, unsubscribe) {
  return '<!doctype html><html><body style="margin:0;padding:24px;background:#f4f6f8;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1d2530">'
    + '<div style="max-width:520px;margin:0 auto;background:#ffffff;border-radius:12px;padding:28px">'
    + '<p style="margin:0 0 16px;font-weight:700;color:#0f7659">Proteva</p>'
    + '<h1 style="margin:0 0 16px;font-size:22px;line-height:1.3">' + heading + '</h1>'
    + bodyHtml
    + '<p style="margin:24px 0 0"><a href="' + SITE + '/app.html" style="display:inline-block;background:#0f7659;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-weight:600">Open Proteva</a></p>'
    + '<p style="margin:24px 0 0;font-size:13px;color:#5b6675">Only blocked websites are recorded; nothing else they browse is seen or saved. You can change these emails in Proteva under Settings &rsaquo; Scam alerts' + (unsubscribe ? ', or <a href="' + esc(unsubscribe) + '" style="color:#5b6675">turn them off</a>' : '') + '.</p>'
    + '</div></body></html>';
}

export const offLine = unsubscribe => unsubscribe ? '\n\nTurn off these emails: ' + unsubscribe : '';

export function instantEmail({ personName, deviceLabel, host, test, unsubscribe }) {
  const who = personName || 'your loved one', device = deviceLabel || 'device';
  if (test) {
    return {
      subject: 'Proteva is protecting ' + possessive(who) + ' ' + device,
      html: layout('Protection is working on ' + esc(possessive(who)) + ' ' + esc(device), '<p style="margin:0;font-size:16px;line-height:1.5">Proteva just blocked its safe test address, which confirms scam-site protection is on. No action is needed.</p>', unsubscribe),
      text: 'Protection is working on ' + possessive(who) + ' ' + device + '.\n\nProteva just blocked its safe test address, which confirms scam-site protection is on. No action is needed.\n\nOpen Proteva: ' + SITE + '/app.html' + offLine(unsubscribe)
    };
  }
  const site = defang(host);
  return {
    subject: 'Proteva stopped a scam website on ' + possessive(who) + ' ' + device,
    html: layout('Proteva stopped a scam website on ' + esc(possessive(who)) + ' ' + esc(device),
      '<p style="margin:0 0 12px;font-size:16px;line-height:1.5">The website was blocked before it could load. They are safe.</p>'
      + '<p style="margin:0 0 12px;padding:12px 14px;background:#f4f6f8;border-radius:8px;font-size:15px"><strong>Website:</strong> ' + esc(site) + '<br><span style="color:#5b6675">On a list of known scam and phishing sites</span></p>'
      + '<p style="margin:0;font-size:15px;line-height:1.5"><strong>What to do:</strong> nothing is needed. If it fits, you could gently ask where the link came from. Real companies don&rsquo;t ask for passwords or payment through unexpected links.</p>'
      + '<p style="margin:12px 0 0;font-size:15px;line-height:1.5"><strong>Blocked by mistake?</strong> If you know this website is genuine, open Proteva and choose <strong>Allow this site</strong>.</p>', unsubscribe),
    text: 'Proteva stopped a scam website on ' + possessive(who) + ' ' + device + '.\n\nThe website was blocked before it could load. They are safe.\n\nWebsite: ' + site + ' (on a list of known scam and phishing sites)\n\nWhat to do: nothing is needed. If it fits, you could gently ask where the link came from. Real companies don\u2019t ask for passwords or payment through unexpected links.\n\nBlocked by mistake? If you know this website is genuine, open Proteva and choose Allow this site.\n\nOpen Proteva: ' + SITE + '/app.html\n\nOnly blocked websites are recorded. Change these emails in Proteva under Settings > Scam alerts.' + offLine(unsubscribe)
  };
}

// entries: [{ personName, host, test }] since the last summary, oldest first.
export function dailyEmail(entries, unsubscribe) {
  const real = entries.filter(entry => !entry.test);
  const byPerson = new Map();
  for (const entry of real) {
    const list = byPerson.get(entry.personName) || [];
    if (!list.includes(entry.host)) list.push(entry.host);
    byPerson.set(entry.personName, list);
  }
  const count = real.length;
  const heading = count ? 'Proteva stopped ' + (count === 1 ? '1 scam website' : count + ' scam websites') + ' in the last day' : 'Proteva protection check-in';
  const rows = [...byPerson].map(([name, hosts]) => '<p style="margin:0 0 12px;padding:12px 14px;background:#f4f6f8;border-radius:8px;font-size:15px"><strong>' + esc(name || 'Your loved one') + '</strong><br>' + hosts.slice(0, 10).map(host => esc(defang(host))).join('<br>') + (hosts.length > 10 ? '<br><span style="color:#5b6675">and ' + (hosts.length - 10) + ' more</span>' : '') + '</p>').join('');
  const body = count
    ? '<p style="margin:0 0 12px;font-size:16px;line-height:1.5">Every one was blocked before it could load. No action is needed.</p>' + rows
    : '<p style="margin:0;font-size:16px;line-height:1.5">Proteva&rsquo;s test address was blocked, which confirms protection is on. No scam websites were stopped.</p>';
  const text = heading + '.\n\n' + (count ? 'Every one was blocked before it could load. No action is needed.\n\n' + [...byPerson].map(([name, hosts]) => (name || 'Your loved one') + ':\n' + hosts.slice(0, 10).map(host => '  ' + defang(host)).join('\n')).join('\n\n') : 'Proteva\u2019s test address was blocked, which confirms protection is on.') + '\n\nOpen Proteva: ' + SITE + '/app.html' + offLine(unsubscribe);
  return { subject: heading, html: layout(esc(heading), body, unsubscribe), text };
}

async function alertMode(store, userId) {
  const { data } = await store.from('alert_settings').select('block_alerts').eq('user_id', userId).maybeSingle();
  return data?.block_alerts || 'instant';
}
export async function caregiverEmail(store, userId) {
  const { data } = await store.auth.admin.getUserById(userId);
  return data?.user?.email || null;
}

// Called right after a new block is recorded. Never throws.
export async function sendInstantAlert(store, activity, { test = false, host, fetchImpl = fetch, now = Date.now() } = {}) {
  try {
    if (!process.env.RESEND_API_KEY) return false;
    if (await alertMode(store, activity.user_id) !== 'instant') return false;
    if (!test) {
      const since = new Date(now - INSTANT_GAP_MS).toISOString();
      const { data: recent } = await store.from('activity').select('id').eq('person_id', activity.person_id).gte('alert_emailed_at', since).limit(1);
      if (recent?.length) return false; // already emailed about this loved one this hour
    }
    const [to, person, device] = await Promise.all([
      caregiverEmail(store, activity.user_id),
      store.from('protected_people').select('name').eq('id', activity.person_id).maybeSingle(),
      store.from('device_installations').select('label').eq('id', activity.device_installation_id).maybeSingle()
    ]);
    const unsubscribe = unsubscribeUrl(activity.user_id);
    const sent = await sendEmail({ to, unsubscribe, ...instantEmail({ personName: person.data?.name, deviceLabel: device.data?.label, host, test, unsubscribe }) }, fetchImpl);
    if (sent) await store.from('activity').update({ alert_emailed_at: new Date(now).toISOString() }).eq('id', activity.id);
    return sent;
  } catch {
    return false;
  }
}

// Once a day: one summary per caregiver who chose a daily email, covering device blocks
// not already emailed. It looks back two days, not one, so nothing is missed when a run
// starts later than the day before or a day is skipped. Returns how many were sent.
export async function sendDailySummaries(store, { fetchImpl = fetch, now = Date.now() } = {}) {
  if (!process.env.RESEND_API_KEY) return 0;
  const { data: settings, error } = await store.from('alert_settings').select('user_id').eq('block_alerts', 'daily');
  if (error) throw error;
  const since = new Date(now - 2 * 86400000).toISOString();
  let sent = 0;
  for (const { user_id: userId } of settings || []) {
    try {
      const { data: found } = await store.from('activity').select('id,person_id,text,device_event_key,created_at')
        .eq('user_id', userId).not('device_installation_id', 'is', null).is('alert_emailed_at', null)
        .gte('created_at', since).order('created_at').limit(500);
      // Sites the caregiver has since allowed were blocked by mistake, so they aren't reported.
      const allowed = (await store.from('allowed_sites').select('person_id,host').eq('user_id', userId))?.data || [];
      const rows = (found || []).filter(row => !covers(new Set(allowed.filter(site => site.person_id === row.person_id).map(site => site.host)), String(row.device_event_key || '').split(' ')[0]));
      if (!rows.length) continue;
      const { data: people } = await store.from('protected_people').select('id,name').eq('user_id', userId);
      const names = new Map((people || []).map(person => [person.id, person.name]));
      const entries = rows.map(row => ({ personName: names.get(row.person_id), host: String(row.device_event_key || '').split(' ')[0], test: /test site/i.test(row.text) }));
      const unsubscribe = unsubscribeUrl(userId);
      if (await sendEmail({ to: await caregiverEmail(store, userId), unsubscribe, ...dailyEmail(entries, unsubscribe) }, fetchImpl)) {
        sent++;
        await store.from('activity').update({ alert_emailed_at: new Date(now).toISOString() }).in('id', rows.map(row => row.id));
      }
    } catch { /* one caregiver's failure doesn't stop the rest */ }
  }
  return sent;
}

// Sent once, when a caregiver's first device starts using Proteva. It sets
// expectations and asks them to save the sender, so later alerts reach the inbox.
export function welcomeEmail({ personName, deviceLabel, unsubscribe }) {
  const who = personName || 'your loved one', device = deviceLabel || 'device';
  const subject = 'Proteva is now protecting ' + possessive(who) + ' ' + device;
  const html = layout(esc(subject),
    '<p style="margin:0 0 12px;font-size:16px;line-height:1.5">Scam-site protection is on. When Proteva stops a scam website on their ' + esc(device) + ', we&rsquo;ll email you here.</p>'
    + '<p style="margin:0 0 12px;padding:12px 14px;background:#f4f6f8;border-radius:8px;font-size:15px;line-height:1.5"><strong>One quick step:</strong> add <strong>alerts@getproteva.com</strong> to your contacts. New senders often land in junk mail, and this keeps alerts in your inbox.</p>'
    + '<p style="margin:0;font-size:15px;line-height:1.5"><strong>Want to see it work?</strong> On their ' + esc(device) + ', open scam-test.getproteva.com in Safari. It won&rsquo;t load, and you&rsquo;ll get a confirmation email.</p>', unsubscribe);
  const text = subject + '.\n\nScam-site protection is on. When Proteva stops a scam website on their ' + device + ', we\u2019ll email you here.\n\nOne quick step: add alerts@getproteva.com to your contacts. New senders often land in junk mail, and this keeps alerts in your inbox.\n\nWant to see it work? On their ' + device + ', open scam-test.getproteva.com in Safari. It won\u2019t load, and you\u2019ll get a confirmation email.\n\nOpen Proteva: ' + SITE + '/app.html' + offLine(unsubscribe);
  return { subject, html, text };
}

// installation: the device that just made its first lookup. Never throws.
export async function sendWelcome(store, installation, { fetchImpl = fetch } = {}) {
  try {
    if (!process.env.RESEND_API_KEY) return false;
    if (await alertMode(store, installation.user_id) === 'off') return false;
    // Only for the caregiver's first protected device.
    const { data: others } = await store.from('device_installations').select('id').eq('user_id', installation.user_id).neq('id', installation.id).not('activated_at', 'is', null).limit(1);
    if (others?.length) return false;
    const [to, person, device] = await Promise.all([
      caregiverEmail(store, installation.user_id),
      store.from('protected_people').select('name').eq('id', installation.person_id).maybeSingle(),
      store.from('device_installations').select('label').eq('id', installation.id).maybeSingle()
    ]);
    const unsubscribe = unsubscribeUrl(installation.user_id);
    return await sendEmail({ to, unsubscribe, ...welcomeEmail({ personName: person.data?.name, deviceLabel: device.data?.label, unsubscribe }) }, fetchImpl);
  } catch {
    return false;
  }
}

// A protected phone looks up websites all day, so several days of silence usually means the
// profile was removed, a VPN is in the way, or the phone is off. Tell the caregiver once.
export const QUIET_DAYS = 3;
export function quietEmail({ personName, deviceLabel, unsubscribe }) {
  const who = personName || 'your loved one', device = deviceLabel || 'device';
  const subject = 'Proteva hasn\u2019t heard from ' + possessive(who) + ' ' + device;
  const lead = 'It hasn\u2019t used Proteva\u2019s protection for ' + QUIET_DAYS + ' days, so scam websites may not be blocked on it right now.';
  const reasons = ['The ' + device + ' has been switched off or offline.', 'A VPN app or iCloud Private Relay is turned on.', 'The Proteva profile was removed. That is always their choice.'];
  const next = 'Next time you talk, ask how the ' + device + ' is doing. To check protection together, open scam-test.getproteva.com on it in Safari. If a page opens, follow its steps.';
  return {
    subject,
    html: layout(esc(subject), '<p style="margin:0 0 12px;font-size:16px;line-height:1.5">' + esc(lead) + '</p><p style="margin:0 0 6px;font-size:15px"><strong>Common reasons</strong></p><ul style="margin:0 0 12px;padding-left:20px;font-size:15px;line-height:1.5">' + reasons.map(reason => '<li>' + esc(reason) + '</li>').join('') + '</ul><p style="margin:0;font-size:15px;line-height:1.5"><strong>What to do:</strong> ' + esc(next) + '</p>', unsubscribe),
    text: subject + '.\n\n' + lead + '\n\nCommon reasons:\n' + reasons.map(reason => '- ' + reason).join('\n') + '\n\nWhat to do: ' + next + '\n\nOpen Proteva: ' + SITE + '/app.html' + offLine(unsubscribe)
  };
}
// Runs with the daily job. The filter clears quiet_notified_at when the device is seen again.
export async function sendQuietNotices(store, { fetchImpl = fetch, now = Date.now() } = {}) {
  if (!process.env.RESEND_API_KEY) return 0;
  const cutoff = new Date(now - QUIET_DAYS * 86400000).toISOString();
  const { data: devices, error } = await store.from('device_installations').select('id,user_id,person_id,label')
    .is('revoked_at', null).is('quiet_notified_at', null).lt('last_seen_at', cutoff).order('last_seen_at').limit(200);
  if (error) throw error;
  let sent = 0;
  for (const device of devices || []) {
    try {
      if (await alertMode(store, device.user_id) !== 'off') {
        const { data: person } = await store.from('protected_people').select('name').eq('id', device.person_id).maybeSingle();
        const unsubscribe = unsubscribeUrl(device.user_id);
        if (!await sendEmail({ to: await caregiverEmail(store, device.user_id), unsubscribe, ...quietEmail({ personName: person?.name, deviceLabel: device.label, unsubscribe }) }, fetchImpl)) continue;
        sent++;
      }
      await store.from('device_installations').update({ quiet_notified_at: new Date(now).toISOString() }).eq('id', device.id);
    } catch { /* one caregiver's failure doesn't stop the rest; tried again tomorrow */ }
  }
  return sent;
}

// Handles the signed unsubscribe link. The weekly link stops only the weekly report. The
// alert link stops both, because someone who unsubscribes doesn't expect more email.
export async function turnOffAlerts(store, userId, kind = 'alerts') {
  const { error } = await store.from('alert_settings').upsert({ user_id: userId, ...(kind === 'weekly' ? {} : { block_alerts: 'off' }), weekly_report: false, updated_at: new Date().toISOString() }, { onConflict: 'user_id' });
  if (error) throw error;
}