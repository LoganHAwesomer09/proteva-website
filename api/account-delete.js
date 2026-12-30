// Permanently deletes the signed-in caregiver's account and everything in it.
// The password is checked again here, so a session left open on a shared device is not
// enough. The database removes all related rows with the account in one transaction
// (supabase/migrations/20261229120000_account_deletion.sql).
import { createClient } from '@supabase/supabase-js';
import { SUPABASE_URL, SUPABASE_ANON_KEY } from '../assets/config.js';
import { prepare, readBody, authorize, withinRateLimit } from '../lib/server.js';
import { adminStore } from '../lib/device.js';

const UNAVAILABLE = 'We couldn\u2019t delete your account just now. Please try again in a moment.';

export default async function handler(req, res) {
  if (!prepare(req, res)) return;
  const body = readBody(req, res, 2000);
  if (!body) return;
  const user = await authorize(req, res);
  if (!user || !withinRateLimit('delete:' + user.id, res)) return;
  if (typeof body.password !== 'string' || !body.password) return res.status(400).json({ error: 'Enter your password to delete your account.' });
  const store = adminStore();
  if (!store) return res.status(503).json({ error: UNAVAILABLE });

  try {
    const checker = createClient(process.env.SUPABASE_URL || SUPABASE_URL, process.env.SUPABASE_ANON_KEY || SUPABASE_ANON_KEY, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
      global: { fetch: (url, options) => fetch(url, { ...options, signal: AbortSignal.timeout(8000) }) }
    });
    const { data, error } = await checker.auth.signInWithPassword({ email: user.email, password: body.password });
    if (error?.status === 400) return res.status(403).json({ error: 'That password isn\u2019t right. Your account has not been deleted.' });
    if (error?.status === 429) return res.status(429).json({ error: 'Too many tries. Please wait a few minutes and try again.' });
    if (error || data.user?.id !== user.id) throw error || new Error('Account mismatch');

    const { error: deleteError } = await store.auth.admin.deleteUser(user.id);
    if (deleteError) throw deleteError;
    return res.status(200).json({ deleted: true });
  } catch {
    return res.status(503).json({ error: UNAVAILABLE });
  }
}
