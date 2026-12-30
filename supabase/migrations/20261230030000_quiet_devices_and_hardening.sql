-- 1. When the caregiver was told a protected device has gone quiet. Cleared by the filter
--    the next time the device is seen, so a later quiet spell is reported again.
alter table public.device_installations add column quiet_notified_at timestamptz;
create index device_installations_person_idx on public.device_installations (person_id);

-- 2. When each scheduled job last finished, so a job that silently stops can be noticed.
create table public.job_runs (
  job text primary key,
  last_ok_at timestamptz not null default now(),
  detail jsonb not null default '{}'::jsonb
);
alter table public.job_runs enable row level security;
revoke all on public.job_runs from public, anon, authenticated;
grant select, insert, update on public.job_runs to service_role;

-- 3. Least privilege. Row-level security already hides these rows from signed-out visitors,
--    but older default grants gave them (and signed-in users) table-wide rights the app never
--    uses, including TRUNCATE, which row-level security does not cover.
revoke all on public.protected_people, public.activity, public.scam_checks from anon;
revoke truncate, references, trigger on public.protected_people, public.activity, public.scam_checks from authenticated;
revoke all on public.waitlist from anon, authenticated;
grant insert on public.waitlist to anon, authenticated;

-- 4. The homepage form also has to work for someone who is already signed in.
alter policy "Anyone can join the waitlist" on public.waitlist to anon, authenticated;
