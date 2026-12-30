// The "turn them off" link in alert emails, and the one-click unsubscribe that mail
// apps send (RFC 8058: a POST with "List-Unsubscribe=One-Click").
//
// Opening the link (GET) only shows a confirmation button, because email security
// scanners open links automatically and must not turn anyone's alerts off.
import { deviceStore } from '../lib/device.js';
import { verifyUnsubscribe, turnOffAlerts } from '../lib/alerts.js';

const USER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const esc = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function page(res, status, title, bodyHtml) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end('<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>' + esc(title) + ' | Proteva</title><link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/assets/styles.css"></head>'
    + '<body><main class="loved-one setup-page"><a class="logo" href="/" aria-label="Proteva home"><img src="/assets/proteva-icon.svg" alt=""><span>Pro<em>teva</em></span></a>'
    + '<header><p class="eyebrow">Scam alerts</p><h1>' + esc(title) + '</h1>' + bodyHtml + '</header></main></body></html>');
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  const url = new URL(req.url || '/', 'https://getproteva.com');
  const userId = url.searchParams.get('u') || '', token = url.searchParams.get('t') || '';
  const kind = url.searchParams.get('k') === 'weekly' ? 'weekly' : 'alerts', weekly = kind === 'weekly';
  if (req.method !== 'GET' && req.method !== 'POST') { res.setHeader('Allow', 'GET, POST'); return page(res, 405, 'Not available', '<p>Open the link from your Proteva email.</p>'); }
  if (!USER.test(userId) || !verifyUnsubscribe(userId, token, kind)) return page(res, 400, 'This link isn\u2019t valid', '<p>Open the link from your most recent Proteva email, or change your alerts in Proteva under Settings &rsaquo; Scam alerts.</p>');
  if (req.method === 'GET') {
    const action = '/api/alerts-unsubscribe?u=' + encodeURIComponent(userId) + '&t=' + encodeURIComponent(token) + (weekly ? '&k=weekly' : '');
    if (weekly) return page(res, 200, 'Stop the weekly report?', '<p>You won&rsquo;t get the weekly email anymore. Protection and your other scam alerts stay as they are.</p>'
      + '<form method="post" action="' + esc(action) + '"><button class="btn btn-primary" type="submit">Stop the weekly report</button></form>'
      + '<p>You can turn it back on anytime in Proteva under Settings &rsaquo; Scam alerts.</p>');
    return page(res, 200, 'Stop scam alert emails?', '<p>You won&rsquo;t get an email when Proteva blocks a scam website, or the weekly report. Protection keeps working, and blocks still show in your Proteva activity.</p>'
      + '<form method="post" action="' + esc(action) + '"><button class="btn btn-primary" type="submit">Stop alert emails</button></form>'
      + '<p>Changed your mind? You can turn them back on anytime in Proteva under Settings &rsaquo; Scam alerts.</p>');
  }
  const store = deviceStore();
  if (!store) return page(res, 503, 'Not available right now', '<p>Please try again in a minute, or change your alerts in Proteva under Settings &rsaquo; Scam alerts.</p>');
  try {
    await turnOffAlerts(store, userId, kind);
    if (weekly) return page(res, 200, 'The weekly report is off', '<p>Protection and your other scam alerts stay as they are.</p><p>To turn it back on, open <a href="/app.html">Proteva</a> and go to Settings &rsaquo; Scam alerts.</p>');
    return page(res, 200, 'Alert emails are off', '<p>You won&rsquo;t get scam alerts or the weekly report anymore. Protection keeps working, and blocks still show in your Proteva activity.</p><p>To turn them back on, open <a href="/app.html">Proteva</a> and go to Settings &rsaquo; Scam alerts.</p>');
  } catch {
    return page(res, 503, 'Something went wrong', '<p>We couldn&rsquo;t change your alerts just now. Please try again in a minute.</p>');
  }
}
