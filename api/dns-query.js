// Vercel entry point for the scam-site filter. The filter itself lives in resolver/
// and uses only web-standard APIs so it can move to other hosting unchanged.
// iPhones reach this as /dns-query/<credential> (see the rewrite in vercel.json).
import { createResolver } from '../resolver/handler.js';
import { createPolicy, parseList } from '../resolver/policy.js';
import { deviceStore, blockedActivity } from '../lib/device.js';
import { downloadScamList } from '../resolver/scam-list.js';
import { sendInstantAlert, sendWelcome } from '../lib/alerts.js';
import { waitUntil } from '@vercel/functions';

const REFRESH_MS = 6 * 3600000;
let policy = createPolicy(); // test address only, until the scam list has loaded
let loadedAt = 0, loading = null;

// The copy saved with the site at build time is used first; if the build couldn't
// download it, the list is fetched from its source instead.
async function loadList(origin) {
  const sources = [
    async () => { const r = await fetch(new URL('/device-blocklist.txt', origin), { signal: AbortSignal.timeout(15000) }); return r.ok ? r.text() : ''; },
    () => downloadScamList(fetch, 15000)
  ];
  for (const source of sources) {
    try {
      const list = parseList(await source());
      if (list.size) return list;
    } catch { /* try the next source */ }
  }
  return null;
}
function getPolicy(origin) {
  if (!loading && Date.now() - loadedAt > REFRESH_MS) {
    loading = loadList(origin).then(list => {
      if (list) { policy = createPolicy(list); loadedAt = Date.now(); }
      else loadedAt = Date.now() - REFRESH_MS + 300000; // retry in five minutes
    }).finally(() => { loading = null; });
  }
  // The first lookups after a cold start wait briefly for the list, then go ahead.
  if (!loadedAt && loading) return Promise.race([loading.then(() => policy), new Promise(resolve => setTimeout(() => resolve(policy), 2500))]);
  return policy;
}

// If the server settings were ever missing, lookups still work (the resolver treats it
// like a database outage) rather than cutting families off the internet.
function requireStore() {
  const store = deviceStore();
  if (!store) throw new Error('Device protection settings are missing');
  return store;
}

let resolver = null;
function resolverFor(origin) {
  resolver ??= createResolver({
    getPolicy: () => getPolicy(origin),
    async findInstallation(hash) {
      const { data, error } = await requireStore().from('device_installations').select('id,user_id,person_id,revoked_at,activated_at').eq('token_hash', hash).maybeSingle();
      if (error) throw error;
      if (data) return data;
      // The loved one or account was deleted but the phone still has the profile: treat it
      // like a removed device (unfiltered, nothing recorded) so it keeps its internet.
      const { data: retired, error: retiredError } = await requireStore().from('device_retired_tokens').select('retired_at').eq('token_hash', hash).maybeSingle();
      if (retiredError) throw retiredError;
      return retired ? { id: null, user_id: null, person_id: null, revoked_at: retired.retired_at, activated_at: null } : null;
    },
    async allowedHosts(installation) {
      const { data, error } = await requireStore().from('allowed_sites').select('host').eq('person_id', installation.person_id);
      if (error) throw error;
      return data.map(site => site.host);
    },
    async touch(installation) {
      const time = new Date().toISOString();
      // The first lookup activates the device. From then on its setup link can't download
      // again (api/device-profile.js); the code is kept so the setup page can say it worked.
      const store = requireStore();
      if (installation.activated_at) {
        await store.from('device_installations').update({ last_seen_at: time, quiet_notified_at: null }).eq('id', installation.id);
        return;
      }
      installation.activated_at = time;
      // Only the lookup that actually activates the device sends the welcome email.
      const { data } = await store.from('device_installations').update({ last_seen_at: time, activated_at: time }).eq('id', installation.id).is('activated_at', null).select('id');
      if (data?.length) waitUntil(sendWelcome(store, installation));
      else await store.from('device_installations').update({ last_seen_at: time }).eq('id', installation.id);
    },
    async recordBlock(installation, decision, eventKey) {
      const store = requireStore();
      const { data, error } = await store.from('activity').insert(blockedActivity(installation, decision, eventKey)).select('id,user_id,person_id,device_installation_id').single();
      if (error && error.code !== '23505') throw error;
      // The caregiver's email goes out after the phone has its answer, so it never
      // slows a lookup. Duplicates (23505) were already alerted on.
      if (data) waitUntil(sendInstantAlert(store, data, { host: decision.host, test: decision.reason === 'test' }));
    }
  });
  return resolver;
}

// /filter-health: used by the outage monitor. 200 only when a real lookup can be
// answered, the database is reachable and the scam list is loaded. No private data.
async function health(origin) {
  const timed = (promise, ms) => Promise.race([promise, new Promise(resolve => setTimeout(() => resolve(false), ms))]);
  const [upstream, database, dailyJob] = await Promise.all([
    timed(resolverFor(origin).checkUpstream(), 6000),
    timed((async () => { const { error } = await requireStore().from('device_installations').select('id').limit(1); return !error; })().catch(() => false), 4000),
    // Reported for the daily monitor only; a late email job doesn't make the filter unhealthy.
    timed((async () => { const { data } = await requireStore().from('job_runs').select('last_ok_at').eq('job', 'alerts-daily').maybeSingle(); return Date.now() - Date.parse(data?.last_ok_at) < 26 * 3600000; })().catch(() => false), 4000)
  ]);
  const current = await timed(Promise.resolve(getPolicy(origin)), 8000) || policy;
  const scamSites = current.size;
  const ok = upstream && database && scamSites > 10000;
  return new Response(JSON.stringify({ ok, upstream, database, scamSites, dailyJob }), { status: ok ? 200 : 503, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}

async function handle(request) {
  const url = new URL(request.url);
  if (url.searchParams.has('health') && request.method === 'GET') return health(url.origin);
  return resolverFor(url.origin)(request, url.searchParams.get('token'));
}
export const GET = handle;
export const POST = handle;
