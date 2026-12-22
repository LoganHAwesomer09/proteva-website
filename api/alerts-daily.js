// Daily scam-alert summaries. Vercel Cron calls this once a day (see vercel.json) with
// "Authorization: Bearer <CRON_SECRET>"; any other caller is turned away.
import { timingSafeEqual } from 'node:crypto';
import { deviceStore } from '../lib/device.js';
import { sendDailySummaries } from '../lib/alerts.js';

function authorized(header) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return false;
  const expected = Buffer.from('Bearer ' + secret), given = Buffer.from(String(header || ''));
  return expected.length === given.length && timingSafeEqual(expected, given);
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
  if (!authorized(req.headers.authorization)) return res.status(401).json({ error: 'Not allowed' });
  const store = deviceStore();
  if (!store) return res.status(503).json({ error: 'Not available' });
  try {
    return res.status(200).json({ sent: await sendDailySummaries(store) });
  } catch {
    return res.status(500).json({ error: 'Summaries failed' });
  }
}
