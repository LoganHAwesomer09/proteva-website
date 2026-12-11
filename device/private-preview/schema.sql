-- Baseline for a fresh, dedicated Proteva test project. Apply before the device-event migration.
create table public.protected_people (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  relationship text,
  birth_year integer,
  devices text,
  protection_level text not null default 'standard',
  notes text,
  created_at timestamptz not null default now(),
  unique (id, user_id)
);

create table public.activity (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  person_id uuid not null,
  icon text not null,
  text text not null,
  tag text not null check (tag in ('stopped', 'attention')),
  detail_why text,
  detail_did text,
  detail_actions text,
  resolved boolean not null default false,
  created_at timestamptz not null default now(),
  foreign key (person_id, user_id) references public.protected_people(id, user_id) on delete cascade
);

create table public.scam_checks (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  verdict text not null,
  headline text not null,
  why text not null,
  what_to_do text not null,
  snippet text,
  was_photo boolean not null default false,
  created_at timestamptz not null default now()
);

create index protected_people_user_order_idx on public.protected_people (user_id, created_at, id);
create index activity_user_feed_idx on public.activity (user_id, resolved, created_at desc, id);
create index activity_family_idx on public.activity (person_id, user_id);
create index scam_checks_user_feed_idx on public.scam_checks (user_id, created_at desc);

alter table public.protected_people enable row level security;
alter table public.activity enable row level security;
alter table public.scam_checks enable row level security;

revoke all on public.protected_people, public.activity, public.scam_checks from public, anon, authenticated, service_role;
grant select, insert, update, delete on public.protected_people to authenticated;
grant select on public.protected_people to service_role;
grant select on public.activity to authenticated;
grant insert (user_id, person_id, icon, text, tag, detail_why, detail_did, detail_actions, resolved) on public.activity to authenticated;
grant update (resolved) on public.activity to authenticated;
grant insert on public.activity to service_role;
grant select, insert on public.scam_checks to authenticated;

create policy protected_people_owner on public.protected_people for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create policy activity_owner_read on public.activity for select to authenticated
  using (user_id = (select auth.uid()));
create policy activity_owner_sample on public.activity for insert to authenticated
  with check (user_id = (select auth.uid()) and text like 'Sample:%');
create policy activity_owner_archive on public.activity for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create policy scam_checks_owner_read on public.scam_checks for select to authenticated
  using (user_id = (select auth.uid()));
create policy scam_checks_owner_insert on public.scam_checks for insert to authenticated
  with check (user_id = (select auth.uid()));
