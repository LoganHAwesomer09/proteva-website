-- Device protection, phase 1: an iPhone uses Proteva's scam-site filter through an
-- Apple DNS settings profile. Each installed profile is one device installation.
--
-- Credentials are created and checked only by the server (service role). Caregivers can
-- see, but not change, their own installations through the Data API; pairing and removal
-- go through /api/device-pair so plan limits and credentials stay server-side.
begin;

create table public.device_installations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  person_id uuid not null references public.protected_people (id) on delete cascade,
  label text not null default 'iPhone' check (length(label) between 1 and 40),
  -- One-time setup link: only a hash is stored, and it expires.
  setup_code_hash text unique,
  setup_expires_at timestamptz,
  -- The filter credential inside the installed profile: only a hash is stored.
  token_hash text unique,
  created_at timestamptz not null default now(),
  activated_at timestamptz,
  last_seen_at timestamptz,
  revoked_at timestamptz
);
create index device_installations_owner_idx on public.device_installations (user_id, person_id);

alter table public.device_installations enable row level security;
revoke all on public.device_installations from public, anon, authenticated;
grant select (id, person_id, label, created_at, activated_at, last_seen_at, revoked_at, setup_expires_at)
  on public.device_installations to authenticated;
grant select, insert, update, delete on public.device_installations to service_role;
create policy device_installations_owner_read on public.device_installations
  for select to authenticated using ((select auth.uid()) = user_id);

-- Events from a device are grouped by a key (for example one blocked site per hour),
-- so a single page load does not create dozens of identical activity rows.
alter table public.activity
  add column device_installation_id uuid references public.device_installations (id) on delete set null,
  add column device_event_key text check (length(device_event_key) <= 300);
create unique index activity_device_event_unique
  on public.activity (device_installation_id, device_event_key)
  where device_installation_id is not null and device_event_key is not null;

commit;
