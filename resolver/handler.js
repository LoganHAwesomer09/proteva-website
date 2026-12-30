// Proteva's scam-site filter as a DNS-over-HTTPS endpoint (RFC 8484).
// Standard Request -> Response, so the same code can run on Vercel today and on
// Cloudflare Workers or Proteva's own servers later. Storage is passed in.
//
// Privacy: normal lookups are passed to the upstream resolver and never stored.
// Only blocked names are recorded, as caregiver activity for the paired loved one.
import { parseQuery, blockedResponse, refusedResponse, serverFailureResponse, decodeBase64Url } from './dns.js';
import { covers } from './policy.js';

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
//   allowedHosts(installation): hostnames the caregiver has allowed for this loved one
//   touch(installation): marks the device as recently active
//   upstreams: DoH URLs for normal lookups, in order of preference
//
// Reliability: a phone with this profile depends on the filter for every website, so
// the filter fails OPEN. If the database is slow or down, lookups keep working (with
// scam blocking still on, but nothing recorded); if an upstream fails, the next is used.
export const UPSTREAMS = ['https://dns.quad9.net/dns-query', 'https://cloudflare-dns.com/dns-query'];
const UNAVAILABLE = Symbol('database unavailable');

function withTimeout(promise, ms) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ms); })]).finally(() => clearTimeout(timer));
}

export function createResolver({ getPolicy, findInstallation, recordBlock, allowedHosts = async () => [], touch = async () => {}, upstreams = UPSTREAMS, fetchImpl = fetch, now = () => Date.now(), cacheMs = 300000, databaseTimeoutMs = 2500, upstreamTimeoutMs = 2500 }) {
  const installations = new Map(); // tokenHash -> { value, until }
  const allowed = new Map(); // person_id -> { hosts, until }
  const rates = new Map(); // tokenHash -> { count, until }
  const recorded = new Map(); // installation + host + hour -> until
  const upstreamDownUntil = new Map(); // url -> time it may be tried first again

  // Returns the installation, null for an unknown credential, or UNAVAILABLE when the
  // database can't be reached and nothing is cached (an expired cache entry is reused).
  async function installationFor(hash) {
    const cached = installations.get(hash);
    if (cached && cached.until > now()) return cached.value;
    let value;
    try { value = await withTimeout(findInstallation(hash), databaseTimeoutMs); }
    catch {
      if (cached) { cached.until = now() + 60000; return cached.value; }
      return UNAVAILABLE;
    }
    if (installations.size > 5000) installations.clear();
    installations.set(hash, { value, until: now() + (value ? cacheMs : 60000) });
    if (value && !value.revoked_at) touch(value).catch(() => {});
    return value;
  }
  // Asked only when a site is about to be blocked, so ordinary lookups never wait for it.
  // Kept for a minute. If it can't be read, the last known list is used; with none, block.
  async function isAllowed(installation, host) {
    let entry = allowed.get(installation.person_id);
    if (!entry || entry.until <= now()) {
      let hosts = entry?.hosts || new Set();
      try { hosts = new Set(await withTimeout(allowedHosts(installation), 1500)); } catch { /* keep the last list */ }
      if (allowed.size > 5000) allowed.clear();
      entry = { hosts, until: now() + 60000 };
      allowed.set(installation.person_id, entry);
    }
    return covers(entry.hosts, host);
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
  async function ask(url, query) {
    try {
      const response = await fetchImpl(url, { method: 'POST', headers: { 'Content-Type': DNS_TYPE, Accept: DNS_TYPE }, body: query, signal: AbortSignal.timeout(upstreamTimeoutMs) });
      if (!response.ok) return null;
      const body = new Uint8Array(await response.arrayBuffer());
      return body.length >= 12 && body.length <= 65535 ? body : null;
    } catch { return null; }
  }
  // Tries upstreams in order, starting with ones not recently failed. A failed upstream
  // goes to the back of the line for a minute.
  async function forward(query) {
    const time = now();
    const ordered = [...upstreams].sort((a, b) => ((upstreamDownUntil.get(a) || 0) > time) - ((upstreamDownUntil.get(b) || 0) > time));
    for (const url of ordered) {
      const body = await ask(url, query);
      if (body) { upstreamDownUntil.delete(url); return body; }
      upstreamDownUntil.set(url, now() + 60000);
    }
    return null;
  }

  async function handle(request, token) {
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
    const installation = await installationFor(hash);
    // Unknown credentials get no answers, so this is not an open resolver.
    if (!installation) return answer(refusedResponse(query, parsed));
    const unavailable = installation === UNAVAILABLE;

    // A removed device keeps working without filtering until its profile is deleted,
    // so a loved one never loses the internet because a caregiver removed protection.
    if (unavailable || !installation.revoked_at) {
      let decision = null;
      try { decision = (await getPolicy()).decide(parsed.name); } catch { /* fail open */ }
      if (decision && !unavailable && decision.reason !== 'test' && await isAllowed(installation, decision.host)) decision = null;
      if (decision) {
        if (!unavailable) {
          // A site counts once per device per hour (one page load looks a name up many
          // times). Proteva's own test address counts every 5 minutes instead, so a
          // family setting up a phone can try it again without waiting.
          const iso = new Date(now()).toISOString();
          const hour = decision.reason === 'test' ? iso.slice(0, 14) + String(Math.floor(Number(iso.slice(14, 16)) / 5) * 5).padStart(2, '0') : iso.slice(0, 13);
          const key = installation.id + ' ' + decision.host + ' ' + hour;
          if (!recorded.has(key)) {
            if (recorded.size > 20000) recorded.clear();
            recorded.set(key, true);
            // Recording is capped so a slow database barely delays the answer, and a
            // failure never breaks it (it is retried on the next lookup).
            try { await withTimeout(recordBlock(installation, decision, decision.host + ' ' + hour), 1500); } catch { recorded.delete(key); }
          }
        }
        return answer(blockedResponse(query, parsed));
      }
    }
    const upstreamAnswer = await forward(query);
    return answer(upstreamAnswer || serverFailureResponse(query, parsed));
  }

  // For the health check: can a real lookup be answered by an upstream right now?
  handle.checkUpstream = async () => {
    const probe = new Uint8Array([0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, ...new TextEncoder().encode('example'), 3, ...new TextEncoder().encode('com'), 0, 0, 1, 0, 1]);
    return (await forward(probe)) !== null;
  };
  return handle;
}
