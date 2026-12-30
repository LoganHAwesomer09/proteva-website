-- The weekly report: one email a week to caregivers with a protected device. On by default,
-- with its own switch. weekly_sent_at is written only by the server so nobody gets two.
alter table public.alert_settings
  add column weekly_report boolean not null default true,
  add column weekly_sent_at timestamptz;
grant insert (weekly_report), update (weekly_report) on public.alert_settings to authenticated;

-- Anyone who already turned Proteva's emails off shouldn't start getting a new one.
update public.alert_settings set weekly_report = false where block_alerts = 'off';
