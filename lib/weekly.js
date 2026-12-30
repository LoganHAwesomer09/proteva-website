// The weekly report: what was stopped, which devices are protected, and one scam tip.
// Runs inside the daily job (api/alerts-daily.js) on Mondays; Tuesday catches anyone missed.
import { covers, TEST_HOST } from '../resolver/policy.js';
import { sendEmail, layout, offLine, esc, defang, caregiverEmail, unsubscribeUrl, QUIET_DAYS, SITE } from './alerts.js';

const DAY = 86400000;
const PAGE = 1000;
const TIME_LIMIT_MS = 15000; // leaves room inside the function's 30 seconds

// Short enough to read out loud on a phone call. A different one each week.
export const TIPS = [
  ['Agree on a family question', 'Pick a question only your family can answer. If someone calls sounding like a relative in trouble, ask it. Voices can be faked.'],
  ['Gift cards are never a real payment', 'No government office, bank or tech company takes payment in gift cards. Anyone who asks for the numbers on the back is a scammer.'],
  ['Hang up and call back', 'If a caller says they\u2019re from your bank, hang up and call the number on the back of your card. A real bank won\u2019t mind.'],
  ['Codes are for you only', 'Never read a sign-in code to someone who calls or texts, even if they say they work for the company that sent it.'],
  ['Pop-ups don\u2019t know if you have a virus', 'A web page that says to call a number about a virus is a trick. Close the page. Don\u2019t call.'],
  ['Urgent is a warning sign', 'Scammers rush people so they can\u2019t think. It\u2019s always fine to say \u201cI\u2019ll call you back\u201d and talk to someone first.'],
  ['Unexpected delivery texts', 'If a text says a package is stuck, don\u2019t tap the link. Open the shop\u2019s or carrier\u2019s own app or website instead.'],
  ['Nobody should need to see your screen', 'Don\u2019t install an app or share your screen because a caller asked. That can let them into bank accounts.'],
  ['New friends who need money', 'Someone met online who can never video chat, and then needs money, is very likely a scammer. It happens to careful people too.'],
  ['Moving money to \u201ckeep it safe\u201d', 'A bank or the police will never ask you to move, withdraw or hand over money to protect it.'],
  ['Prizes don\u2019t cost anything', 'If you have to pay a fee or tax up front to collect a prize, there is no prize.'],
  ['Make it easy to ask', 'Tell them they can call you about anything odd, any time, and that you won\u2019t be annoyed. Embarrassment is what scammers count on.']
];
const weekNumber = now => Math.floor((now / DAY + 3) / 7); // weeks start on Monday, UTC
export const weekStart = now => (weekNumber(now) * 7 - 3) * DAY;

// people: [{ name, devices: [{ label, quiet }], hosts: [...] }]
export function weeklyEmail({ people, tip, unsubscribe }) {
  const total = new Set(people.flatMap(person => person.hosts)).size;
  const check = people.some(person => person.devices.some(device => device.quiet));
  const sites = n => n === 1 ? '1 scam website' : n + ' scam websites';
  const subject = total ? 'Your week with Proteva: ' + sites(total) + ' stopped' : check ? 'Your week with Proteva: a device to check' : 'Your week with Proteva: all quiet';
  const lead = total ? 'Proteva stopped ' + sites(total) + ' before they could load. ' + (check ? 'One thing to check is marked below.' : 'Nothing is needed from you.')
    : 'No scam websites were stopped this week. ' + (check ? 'A device may not be protected right now, so please check the one marked below.' : 'That\u2019s good news, and Proteva is still watching.');
  const stopped = person => person.hosts.length ? 'Stopped: ' + person.hosts.slice(0, 5).map(defang).join(', ') + (person.hosts.length > 5 ? ' and ' + (person.hosts.length - 5) + ' more' : '') : 'No scam websites this week';
  const status = device => device.label + ': ' + (device.quiet ? 'not heard from for ' + QUIET_DAYS + ' days or more. Check that protection is still on.' : 'protected');
  const cards = people.map(person => '<div style="margin:0 0 12px;padding:14px;background:#f4f6f8;border-radius:8px;font-size:15px;line-height:1.5"><strong>' + esc(person.name) + '</strong>'
    + person.devices.map(device => '<br><span style="color:' + (device.quiet ? '#9a3412' : '#0f7659') + '">' + esc(status(device)) + '</span>').join('')
    + '<br>' + esc(stopped(person)) + '</div>').join('');
  const wrong = total ? '<p style="margin:0 0 12px;font-size:14px;line-height:1.5;color:#5b6675">Blocked by mistake? Open Proteva and choose <strong>Allow this site</strong>.</p>' : '';
  return {
    subject,
    html: layout(total ? esc(sites(total)) + ' stopped this week' : check ? 'A device to check this week' : 'All quiet this week',
      '<p style="margin:0 0 16px;font-size:16px;line-height:1.5">' + esc(lead) + '</p>' + cards + wrong
      + '<div style="margin:20px 0 0;padding:14px;border-left:4px solid #0f7659;background:#eef7f3;font-size:15px;line-height:1.5"><strong>Worth sharing this week: ' + esc(tip[0]) + '</strong><br>' + esc(tip[1]) + '</div>', unsubscribe),
    text: subject + '.\n\n' + lead + '\n\n' + people.map(person => person.name + '\n' + person.devices.map(device => '  ' + status(device)).join('\n') + '\n  ' + stopped(person)).join('\n\n')
      + (total ? '\n\nBlocked by mistake? Open Proteva and choose Allow this site.' : '') + '\n\nWorth sharing this week: ' + tip[0] + '\n' + tip[1] + '\n\nOpen Proteva: ' + SITE + '/app.html' + offLine(unsubscribe)
  };
}

// Returns how many reports were sent.
export async function sendWeeklyReports(store, { fetchImpl = fetch, now = Date.now() } = {}) {
  const day = new Date(now).getUTCDay();
  if (!process.env.RESEND_API_KEY || (day !== 1 && day !== 2)) return 0;
  const started = Date.now();

  // Everyone with a protected device, grouped by caregiver.
  const caregivers = new Map();
  for (let from = 0; ; from += PAGE) {
    const { data, error } = await store.from('device_installations').select('user_id,person_id,label,last_seen_at,activated_at')
      .is('revoked_at', null).not('activated_at', 'is', null).order('created_at').order('id').range(from, from + PAGE - 1);
    if (error) throw error;
    for (const device of data || []) caregivers.set(device.user_id, [...(caregivers.get(device.user_id) || []), device]);
    if (!data || data.length < PAGE) break;
  }

  const since = new Date(now - 7 * DAY).toISOString(), tip = TIPS[weekNumber(now) % TIPS.length];
  let sent = 0;
  for (const [userId, devices] of caregivers) {
    if (Date.now() - started > TIME_LIMIT_MS) break; // the rest are sent on Tuesday
    try {
      const { data: settings, error: settingsError } = await store.from('alert_settings').select('weekly_report,weekly_sent_at').eq('user_id', userId).maybeSingle();
      if (settingsError || settings?.weekly_report === false || Date.parse(settings?.weekly_sent_at) >= weekStart(now)) continue;
      const [people, blocks, allowed] = await Promise.all([
        store.from('protected_people').select('id,name').eq('user_id', userId).order('created_at'),
        store.from('activity').select('person_id,device_event_key').eq('user_id', userId).not('device_event_key', 'is', null).gte('created_at', since).order('created_at', { ascending: false }).limit(PAGE),
        store.from('allowed_sites').select('person_id,host').eq('user_id', userId)
      ]);
      // A report with missing data could wrongly say "all quiet", so wait for the next run.
      if (people.error || blocks.error || allowed.error) continue;
      const report = (people.data || []).map(person => {
        const allowedHosts = new Set((allowed.data || []).filter(site => site.person_id === person.id).map(site => site.host));
        const hosts = (blocks.data || []).filter(row => row.person_id === person.id).map(row => row.device_event_key.split(' ')[0]).filter(host => host !== TEST_HOST && !covers(allowedHosts, host));
        return {
          name: person.name, hosts: [...new Set(hosts)],
          devices: devices.filter(device => device.person_id === person.id).map(device => ({ label: device.label, quiet: now - Date.parse(device.last_seen_at || device.activated_at) > QUIET_DAYS * DAY }))
        };
      }).filter(person => person.devices.length);
      if (!report.length) continue;
      const unsubscribe = unsubscribeUrl(userId, 'weekly');
      if (!await sendEmail({ to: await caregiverEmail(store, userId), unsubscribe, ...weeklyEmail({ people: report, tip, unsubscribe }) }, fetchImpl)) continue;
      sent++;
      await store.from('alert_settings').upsert({ user_id: userId, weekly_sent_at: new Date(now).toISOString() }, { onConflict: 'user_id' });
    } catch { /* one caregiver's failure doesn't stop the rest */ }
  }
  return sent;
}
