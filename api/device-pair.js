// Caregiver-only: start setting up a loved one's iPhone, or remove a device.
// Creating returns a one-time setup link (valid for an hour); the database stores only
// its hash. The filter credential is created later, when the profile is downloaded.
import { prepare, readBody, authorize, withinRateLimit, isUuid } from '../lib/server.js';
import { deviceStore, newSecret, tokenHash, publicOrigin, deviceAllowance, SETUP_MINUTES } from '../lib/device.js';

export default async function handler(req, res) {
  if (!prepare(req, res)) return;
  const body = readBody(req, res, 2000);
  if (!body) return;
  const user = await authorize(req, res);
  if (!user || !withinRateLimit('device:' + user.id, res)) return;
  const store = deviceStore();
  if (!store) return res.status(503).json({ error: 'Device protection isn\u2019t available yet.' });

  try {
    if (body.action === 'remove') {
      if (!isUuid(body.installationId)) return res.status(400).json({ error: 'Choose a device to remove.' });
      const { data, error } = await store.from('device_installations')
        .update({ revoked_at: new Date().toISOString(), setup_code_hash: null, setup_expires_at: null })
        .eq('id', body.installationId).eq('user_id', user.id).is('revoked_at', null).select('id');
      if (error) throw error;
      if (!data?.length) return res.status(404).json({ error: 'That device was not found.' });
      return res.status(200).json({ removed: true });
    }

    if (body.action === 'rename') {
      const name = typeof body.label === 'string' ? body.label.trim() : '';
      if (!isUuid(body.installationId) || !name || name.length > 40) return res.status(400).json({ error: 'Enter a name of up to 40 characters.' });
      const { data, error } = await store.from('device_installations').update({ label: name })
        .eq('id', body.installationId).eq('user_id', user.id).is('revoked_at', null).select('id');
      if (error) throw error;
      if (!data?.length) return res.status(404).json({ error: 'That device was not found.' });
      return res.status(200).json({ renamed: true });
    }

    if (body.action !== 'create' || !isUuid(body.personId)) return res.status(400).json({ error: 'Choose a loved one to protect.' });
    const label = typeof body.label === 'string' && body.label.trim() ? body.label.trim().slice(0, 40) : 'iPhone';
    const { data: person, error: personError } = await store.from('protected_people').select('id,name')
      .eq('id', body.personId).eq('user_id', user.id).maybeSingle();
    if (personError) throw personError;
    if (!person) return res.status(404).json({ error: 'That loved one is not in your account.' });

    const allowance = await deviceAllowance(store, user.id);
    if (!allowance.devices) return res.status(403).json({ error: 'Device protection is included with the Home, Family and Shield plans.', reason: 'plan' });

    // Unfinished setups are cleared so trying again doesn't use up a device: links that were
    // never used, and downloads never installed before their link ran out (iPhone deletes
    // those itself). A download from the last hour may still be being installed.
    const now = new Date();
    const { error: clearError } = await store.from('device_installations').delete()
      .eq('user_id', user.id).eq('person_id', person.id).is('revoked_at', null).is('activated_at', null)
      .or('token_hash.is.null,setup_expires_at.lt."' + now.toISOString() + '"');
    if (clearError) throw clearError;
    const { data: active, error: countError } = await store.from('device_installations').select('id')
      .eq('user_id', user.id).eq('person_id', person.id).is('revoked_at', null);
    if (countError) throw countError;
    if (active.length >= allowance.devices) {
      return res.status(403).json({ reason: 'limit', error: 'Your ' + allowance.name + ' plan protects ' + allowance.devices + ' device' + (allowance.devices === 1 ? '' : 's') + ' for each loved one. Remove one to add another.' });
    }

    const code = newSecret();
    const expiresAt = new Date(now.getTime() + SETUP_MINUTES * 60000).toISOString();
    const { data, error } = await store.from('device_installations')
      .insert({ user_id: user.id, person_id: person.id, label, setup_code_hash: tokenHash(code), setup_expires_at: expiresAt })
      .select('id').single();
    if (error || !data) throw error || new Error('No row');
    // The code is in the #fragment so it is never sent in a URL to any server or log.
    return res.status(201).json({ installationId: data.id, setupUrl: publicOrigin(req) + '/setup.html#' + code, expiresAt });
  } catch {
    return res.status(503).json({ error: 'We couldn\u2019t update device protection. Please try again.' });
  }
}
