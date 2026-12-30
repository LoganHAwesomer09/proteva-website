// Server-side helpers for device protection. Everything here uses the Supabase secret
// (service role) key, so it must never be imported by browser code.
import { createHash, randomBytes } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { SUPABASE_URL } from '../assets/config.js';

export const tokenHash = token => createHash('sha256').update(token).digest('hex');
// 32 random bytes -> 43 base64url characters.
export const newSecret = () => randomBytes(32).toString('base64url');
export const SETUP_MINUTES = 60;

// Off unless DEVICE_PROTECTION_ENABLED=true and a secret key are set on the server.
export function deviceStore() {
  return process.env.DEVICE_PROTECTION_ENABLED === 'true' ? adminStore() : null;
}
export function adminStore() {
  const key = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!key) return null;
  return createClient(process.env.SUPABASE_URL || SUPABASE_URL, key, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: { fetch: (url, options) => fetch(url, { ...options, signal: AbortSignal.timeout(5000) }) }
  });
}

// The public address a profile points at. Only Proteva's own hosts are accepted, so a
// forged Host header cannot make a profile send lookups somewhere else.
export function publicOrigin(req) {
  if (process.env.PUBLIC_SITE_URL) return process.env.PUBLIC_SITE_URL.replace(/\/+$/, '');
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').toLowerCase();
  if (/^(www\.)?getproteva\.com$/.test(host) || /^[a-z0-9-]+\.vercel\.app$/.test(host)) return 'https://' + host;
  if (/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(host)) return 'http://' + host;
  return 'https://getproteva.com';
}

// Caregiver activity for a blocked site. The host is the only device-derived value,
// and the app escapes it when showing it.
export function blockedActivity(installation, decision, eventKey) {
  const test = decision.reason === 'test';
  return {
    user_id: installation.user_id,
    person_id: installation.person_id,
    device_installation_id: installation.id,
    device_event_key: eventKey,
    icon: 'shield-check',
    tag: 'stopped',
    resolved: false,
    text: test ? 'Proteva\u2019s test site was blocked: ' + decision.host : 'Blocked a scam website: ' + decision.host,
    detail_why: test ? 'This is Proteva\u2019s safe test address. It confirms protection is working on this device.' : 'This website is on a list of known scam and phishing sites.',
    detail_did: 'The website was stopped before it could load on their device. Nothing else they browse is recorded.',
    detail_actions: test ? 'No action is needed.' : 'No action is needed. If you know this website is genuine, you can allow it here. If they were expecting it, ask them where the link came from. Real companies don\u2019t ask for passwords or payment through unexpected links.'
  };
}

// How many devices each loved one may have on the caregiver's plan.
export async function deviceAllowance(store, userId) {
  const { data: account } = await store.from('account_plans').select('plan').eq('user_id', userId).maybeSingle();
  const plan = account?.plan || 'free';
  const { data, error } = await store.from('scam_check_plans').select('plan,display_name,devices_per_person').eq('plan', plan).single();
  if (error || !data) throw new Error('Plan unavailable');
  return { plan: data.plan, name: data.display_name, devices: data.devices_per_person };
}
