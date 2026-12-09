-- Device credentials are generated and stored only by the server. The Data API
-- does not expose this table to browser roles.
create table public.device_installations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  person_id uuid not null references public.protected_people(id) on delete cascade,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

create index device_installations_owner_idx on public.device_installations (user_id, person_id);
alter table public.device_installations enable row level security;
revoke all on public.device_installations from public, anon, authenticated;
grant select, insert, update on public.device_installations to service_role;

-- Event IDs are supplied by an enrolled device for safe retries. A revoked
-- installation remains in the table so its prior activity can be attributed.
alter table public.activity
  add column device_installation_id uuid references public.device_installations(id) on delete set null,
  add column device_event_id uuid;
create unique index activity_device_event_unique
  on public.activity (device_installation_id, device_event_id)
  where device_installation_id is not null and device_event_id is not null;
