-- Caregiver scam alerts: an email when Proteva blocks a scam site on a loved one's
-- device. Each caregiver picks right away (default), one daily summary, or off.
begin;

create table public.alert_settings (
  user_id uuid primary key default auth.uid() references auth.users (id) on delete cascade,
  block_alerts text not null default 'instant' check (block_alerts in ('instant', 'daily', 'off')),
  updated_at timestamptz not null default now()
);

alter table public.alert_settings enable row level security;
revoke all on public.alert_settings from public, anon, authenticated;
grant select, insert (user_id, block_alerts, updated_at), update (block_alerts, updated_at) on public.alert_settings to authenticated;
grant select, insert, update, delete on public.alert_settings to service_role;
create policy alert_settings_owner_read on public.alert_settings
  for select to authenticated using ((select auth.uid()) = user_id);
create policy alert_settings_owner_insert on public.alert_settings
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy alert_settings_owner_update on public.alert_settings
  for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- When an alert email covered this activity row (instant or daily), so nothing is sent twice.
alter table public.activity add column alert_emailed_at timestamptz;
create index activity_device_alerts_idx on public.activity (user_id, created_at)
  where device_installation_id is not null;

commit;
