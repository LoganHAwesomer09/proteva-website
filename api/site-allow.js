// Caregiver-only: allow a website Proteva blocked by mistake, for one loved one, or undo it.
// The site always comes from a recorded block, never from the request, so this can't be used
// to allow something that was never stopped.
import { prepare, readBody, authorize, withinRateLimit, isUuid } from '../lib/server.js';
import { deviceStore } from '../lib/device.js';
import { allowableHost, covers } from '../resolver/policy.js';

const MAX_SITES = 200; // for each loved one

export default async function handler(req, res) {
  if (!prepare(req, res)) return;
  const body = readBody(req, res, 500);
  if (!body) return;
  const user = await authorize(req, res);
  if (!user || !withinRateLimit('site:' + user.id, res)) return;
  const store = deviceStore();
  if (!store) return res.status(503).json({ error: 'Device protection isn\u2019t available yet.' });

  try {
    if (body.action === 'undo') {
      if (!isUuid(body.siteId)) return res.status(400).json({ error: 'Choose a website to block again.' });
      const { data, error } = await store.from('allowed_sites').delete().eq('id', body.siteId).eq('user_id', user.id).select('id');
      if (error) throw error;
      if (!data?.length) return res.status(404).json({ error: 'That website is no longer on the allowed list.' });
      return res.status(200).json({ removed: true });
    }

    if (body.action !== 'allow' || !isUuid(body.activityId)) return res.status(400).json({ error: 'Choose a blocked website to allow.' });
    const { data: block, error: blockError } = await store.from('activity').select('person_id,device_event_key')
      .eq('id', body.activityId).eq('user_id', user.id).maybeSingle();
    if (blockError) throw blockError;
    const host = allowableHost(String(block?.device_event_key || '').split(' ')[0]);
    if (!block?.person_id || !host) return res.status(404).json({ error: 'That blocked website was not found.' });

    const { data: existing, error: listError } = await store.from('allowed_sites').select('host').eq('person_id', block.person_id).eq('user_id', user.id);
    if (listError) throw listError;
    if (!covers(new Set(existing.map(site => site.host)), host)) {
      if (existing.length >= MAX_SITES) return res.status(403).json({ error: 'You\u2019ve reached the most websites that can be allowed. Remove one to add another.' });
      const { error } = await store.from('allowed_sites').insert({ user_id: user.id, person_id: block.person_id, host });
      if (error && error.code !== '23505') throw error; // 23505: already allowed
    }

    // The mistaken blocks don't need attention any more. If this fails they just stay open.
    const { data: open } = await store.from('activity').select('id,device_event_key')
      .eq('user_id', user.id).eq('person_id', block.person_id).eq('resolved', false).not('device_event_key', 'is', null)
      .order('created_at', { ascending: false }).limit(500);
    const same = (open || []).filter(row => covers(new Set([host]), row.device_event_key.split(' ')[0])).map(row => row.id);
    if (same.length) await store.from('activity').update({ resolved: true }).eq('user_id', user.id).in('id', same.slice(0, 100));
    return res.status(200).json({ host });
  } catch {
    return res.status(503).json({ error: 'We couldn\u2019t save that just now. Please try again.' });
  }
}
