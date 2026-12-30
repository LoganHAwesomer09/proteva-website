// Daily scam-alert summaries, "gone quiet" notices and, on Mondays, the weekly report. Vercel Cron calls this once a day
// (see vercel.json) with "Authorization: Bearer <CRON_SECRET>"; any other caller is turned
// away. Each finished run is noted in job_runs, which /filter-health reports as dailyJob.
import { timingSafeEqual } from 'node:crypto';
import { deviceStore } from '../lib/device.js';
import { sendDailySummaries, sendQuietNotices } from '../lib/alerts.js';
import { sendWeeklyReports } from '../lib/weekly.js';

function authorized(header) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return false;
  const expected = Buffer.from('Bearer ' + secret), given = Buffer.from(String(header || ''));
  return expected.length === given.length && timingSafeEqual(expected, given);
}

// The parts are independent: one failing doesn't stop the others, but the run only counts
// as finished when all of them worked.
export async function runDailyJob(store, options = {}) {
  const parts = await Promise.allSettled([sendDailySummaries(store, options), sendQuietNotices(store, options), sendWeeklyReports(store, options)]);
  if (parts.some(part => part.status === 'rejected')) throw new Error('Daily job failed');
  const [sent, quiet, weekly] = parts.map(part => part.value);
  const detail = { sent, quiet, weekly };
  const { error } = await store.from('job_runs').upsert({ job: 'alerts-daily', last_ok_at: new Date(options.now ?? Date.now()).toISOString(), detail }, { onConflict: 'job' });
  if (error) throw error;
  return detail;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
  if (!authorized(req.headers.authorization)) return res.status(401).json({ error: 'Not allowed' });
  const store = deviceStore();
  if (!store) return res.status(503).json({ error: 'Not available' });
  try {
    return res.status(200).json(await runDailyJob(store));
  } catch {
    return res.status(500).json({ error: 'The daily job failed' });
  }
}
