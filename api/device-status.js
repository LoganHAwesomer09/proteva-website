// How far one setup link has got, so the loved one's setup page and the caregiver's setup
// window can show the next step. The one-time code is the only key, and the answer is a
// single word: no names, accounts or devices.
import { prepare, readBody } from '../lib/server.js';
import { deviceStore, tokenHash } from '../lib/device.js';

export default async function handler(req, res) {
  if (!prepare(req, res)) return;
  const body = readBody(req, res, 500);
  if (!body) return;
  if (typeof body.code !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.code)) return res.status(400).json({ error: 'This setup link isn\u2019t complete.' });
  const store = deviceStore();
  if (!store) return res.status(503).json({ error: 'Not available' });
  try {
    const { data, error } = await store.from('device_installations').select('id,activated_at,token_hash,setup_expires_at,setup_opened_at')
      .eq('setup_code_hash', tokenHash(body.code)).is('revoked_at', null).maybeSingle();
    if (error) throw error;
    const state = !data ? 'gone'
      : data.activated_at ? 'protected'
      : !(Date.parse(data.setup_expires_at) > Date.now()) ? 'gone'
      : data.token_hash ? 'downloaded'
      : data.setup_opened_at || body.opened === true ? 'opened' : 'waiting';
    // The setup page says it is open on a device that can use it. Only a hint for the
    // caregiver's window, so a failed save is ignored.
    if (state === 'opened' && !data.setup_opened_at) {
      await store.from('device_installations').update({ setup_opened_at: new Date().toISOString() }).eq('id', data.id).is('setup_opened_at', null);
    }
    return res.status(200).json({ state });
  } catch {
    return res.status(503).json({ error: 'Not available' });
  }
}
