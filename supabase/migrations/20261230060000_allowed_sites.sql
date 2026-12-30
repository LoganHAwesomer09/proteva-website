-- Websites a caregiver has allowed for one loved one after Proteva blocked them by mistake.
-- Caregivers can see their own; adding and removing go through /api/site-allow, which only
-- accepts a site that was really blocked on that loved one's device.
create table public.allowed_sites (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  person_id uuid not null references public.protected_people (id) on delete cascade,
  -- Covers this name and everything under it.
  host text not null check (length(host) between 3 and 253 and host = lower(host)),
  created_at timestamptz not null default now(),
  unique (person_id, host)
);
create index allowed_sites_owner_idx on public.allowed_sites (user_id);

alter table public.allowed_sites enable row level security;
revoke all on public.allowed_sites from public, anon, authenticated;
grant select on public.allowed_sites to authenticated;
grant select, insert, update, delete on public.allowed_sites to service_role;
create policy allowed_sites_owner_read on public.allowed_sites
  for select to authenticated using ((select auth.uid()) = user_id);
