// Proteva's scam-site filter as a DNS-over-HTTPS endpoint (RFC 8484).
// Standard Request -> Response, so the same code can run on Vercel today and on
// Cloudflare Workers or Proteva's own servers later. Storage is passed in.
//
// Privacy: normal lookups are passed to the upstream resolver and never stored.
// Only blocked names are recorded, as caregiver activity for the paired loved one.
import { parseQuery, blockedResponse, refusedResponse, serverFailureResponse, decodeBase64Url } from './dns.js';

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const DNS_TYPE = 'application/dns-message';

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

const answer = body => new Response(body, { status: 200, headers: { 'Content-Type': DNS_TYPE, 'Cache-Control': 'no-store' } });

// options:
//   getPolicy(): the current policy (may be async while the scam list loads)
//   findInstallation(tokenHash): { id, user_id, person_id, revoked_at, activated_at } or null
//   recordBlock(installation, decision, hourKey): stores one caregiver activity row
//   touch(installation): marks the device as recently active
//   upstream: DoH URL for normal lookups
export function createResolver({ getPolicy, findInstallation, recordBlock, touch = async () => {}, upstream = 'https://dns.quad9.net/dns-query', fetchImpl = fetch, now = () => Date.now(), cacheMs = 300000 }) {
  const installations = new Map(); // tokenHash -> { value, until }
  const rates = new Map(); // tokenHash -> { count, until }
  const recorded = new Map(); // installation + host + hour -> until

  async function installationFor(hash) {
    const cached = installations.get(hash);
    if (cached && cached.until > now()) return cached.value;
    const value = await findInstallation(hash);
    if (installations.size > 5000) installations.clear();
    installations.set(hash, { value, until: now() + (value ? cacheMs : 60000) });
    if (value && !value.revoked_at) touch(value).catch(() => {});
    return value;
  }
  function withinRate(hash) {
    const time = now();
    let record = rates.get(hash);
    if (!record || record.until <= time) {
      if (rates.size > 5000) rates.clear();
      record = { count: 0, until: time + 60000 };
      rates.set(hash, record);
    }
    return ++record.count <= 1200;
  }
  async function forward(query) {
    try {
      const response = await fetchImpl(upstream, { method: 'POST', headers: { 'Content-Type': DNS_TYPE, Accept: DNS_TYPE }, body: query, signal: AbortSignal.timeout(3000) });
      if (!response.ok) return null;
      const body = new Uint8Array(await response.arrayBuffer());
      return body.length >= 12 && body.length <= 65535 ? body : null;
    } catch { return null; }
  }

  return async function handle(request, token) {
    if (!TOKEN.test(token || '')) return new Response('Not found', { status: 404 });
    let query;
    if (request.method === 'GET') {
      query = decodeBase64Url(new URL(request.url).searchParams.get('dns'));
    } else if (request.method === 'POST') {
      if (!(request.headers.get('content-type') || '').toLowerCase().startsWith(DNS_TYPE)) return new Response('Unsupported media type', { status: 415 });
      const body = await request.arrayBuffer();
      query = body.byteLength <= 4096 ? new Uint8Array(body) : null;
    } else {
      return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, POST' } });
    }
    const parsed = query && parseQuery(query);
    if (!parsed) return new Response('Bad request', { status: 400 });

    const hash = await sha256Hex(token);
    if (!withinRate(hash)) return answer(refusedResponse(query, parsed));
    let installation;
    try { installation = await installationFor(hash); }
    catch { return answer(serverFailureResponse(query, parsed)); }
    // Unknown credentials get no answers, so this is not an open resolver.
    if (!installation) return answer(refusedResponse(query, parsed));

    // A removed device keeps working without filtering until its profile is deleted,
    // so a loved one never loses the internet because a caregiver removed protection.
    if (!installation.revoked_at) {
      const policy = await getPolicy();
      const decision = policy.decide(parsed.name);
      if (decision) {
        const hour = new Date(now()).toISOString().slice(0, 13);
        const key = installation.id + ' ' + decision.host + ' ' + hour;
        if (!recorded.has(key)) {
          if (recorded.size > 20000) recorded.clear();
          recorded.set(key, true);
          try { await recordBlock(installation, decision, decision.host + ' ' + hour); } catch { recorded.delete(key); }
        }
        return answer(blockedResponse(query, parsed));
      }
    }
    const upstreamAnswer = await forward(query);
    return answer(upstreamAnswer || serverFailureResponse(query, parsed));
  };
}
