// The loved one's setup page posts its one-time code here and receives an Apple
// configuration profile that points the iPhone's DNS lookups at Proteva's filter.
// Each download creates a fresh filter credential, so only the latest profile works.
import { randomUUID } from 'node:crypto';
import { deviceStore, newSecret, tokenHash, publicOrigin } from '../lib/device.js';

const CODE = /^[A-Za-z0-9_-]{43}$/;
const xml = text => String(text).replace(/[<>&'"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[c]);

export function profileXml({ installationId, serverUrl }) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>${xml(serverUrl)}</string>
      </dict>
      <key>PayloadDisplayName</key>
      <string>Proteva scam-site protection</string>
      <key>PayloadIdentifier</key>
      <string>com.getproteva.dns.${xml(installationId)}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>${randomUUID().toUpperCase()}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Blocks known scam websites. Proteva does not record the websites you visit; only blocked scam sites are shared with the family member who set this up. You can remove this at any time in Settings.</string>
  <key>PayloadDisplayName</key>
  <string>Proteva Protection</string>
  <key>PayloadIdentifier</key>
  <string>com.getproteva.profile.${xml(installationId)}</string>
  <key>PayloadOrganization</key>
  <string>Proteva</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${randomUUID().toUpperCase()}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
}

function page(res, status, title, text) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end('<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' + xml(title) + ' | Proteva</title><link rel="stylesheet" href="/assets/styles.css"></head><body class="site"><main class="setup-page"><h1>' + xml(title) + '</h1><p>' + xml(text) + '</p><p><a href="/">Proteva home</a></p></main></body></html>');
}

// iPhone Safari installs a profile most reliably from a plain link (GET), so the setup
// page opens /api/device-profile?code=... once the person has agreed. POST still works.
function readCode(req) {
  if (req.method === 'GET') return new URL(req.url || '/', 'https://getproteva.com').searchParams.get('code');
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body.code;
  const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : String(req.body || '');
  return raw.length <= 500 ? new URLSearchParams(raw).get('code') : null;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.method !== 'POST' && req.method !== 'GET') { res.setHeader('Allow', 'GET, POST'); return page(res, 405, 'Open your setup link', 'Open the setup link your family member sent you, then tap Install.'); }
  const code = readCode(req);
  if (!CODE.test(code || '')) return page(res, 400, 'This setup link isn\u2019t complete', 'Open the full link your family member sent you, or ask them for a new one.');
  const store = deviceStore();
  if (!store) return page(res, 503, 'Not available yet', 'Proteva device protection isn\u2019t available yet. Please try again later.');
  try {
    const { data: installation, error } = await store.from('device_installations').select('id,activated_at')
      .eq('setup_code_hash', tokenHash(code)).is('revoked_at', null).gt('setup_expires_at', new Date().toISOString()).maybeSingle();
    if (error) throw error;
    if (!installation) return page(res, 410, 'This setup link has expired', 'Setup links work for one hour. Ask your family member to send a new one from their Proteva account.');
    // Each download creates a new credential and only the newest works, so once a phone is
    // using its profile, downloading again would break it. Until then (for example when a
    // downloaded profile was never installed), downloading again is allowed.
    if (installation.activated_at) return page(res, 409, 'This iPhone is already protected', 'This setup link has already been used to turn on protection. To protect another device, ask your family member for a new link.');
    const token = newSecret();
    const { data: updated, error: updateError } = await store.from('device_installations').update({ token_hash: tokenHash(token) }).eq('id', installation.id).is('revoked_at', null).is('activated_at', null).select('id');
    if (updateError) throw updateError;
    if (!updated?.length) return page(res, 409, 'This iPhone is already protected', 'This setup link has already been used to turn on protection. To protect another device, ask your family member for a new link.');
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/x-apple-aspen-config');
    // Served inline (not as an attachment) so Safari hands it to Settings instead of Downloads.
    res.setHeader('Content-Disposition', 'inline; filename="Proteva.mobileconfig"');
    res.end(profileXml({ installationId: installation.id, serverUrl: publicOrigin(req) + '/dns-query/' + token }));
  } catch {
    return page(res, 503, 'Something went wrong', 'We couldn\u2019t prepare your protection just now. Please try the link again in a minute.');
  }
}
