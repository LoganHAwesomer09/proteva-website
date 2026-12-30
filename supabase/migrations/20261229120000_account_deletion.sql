-- Account deletion, and phones that stay online after their records are deleted.

-- 1. When a device record is deleted (with its loved one or the whole account), the phone
--    may still have the Proteva profile. Keep only the hash of its random credential so the
--    filter can go on answering that phone, unfiltered and unrecorded, instead of refusing
--    it and cutting off its internet. Nothing here identifies a person or an account.
create table public.device_retired_tokens (
  token_hash text primary key,
  retired_at timestamptz not null default now()
);
alter table public.device_retired_tokens enable row level security;
-- No policies: only the server's secret key can read it.
revoke all on public.device_retired_tokens from public, anon, authenticated;
grant select on public.device_retired_tokens to service_role;

create function public.retire_device_token() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.device_retired_tokens (token_hash) values (old.token_hash)
  on conflict (token_hash) do nothing;
  return null;
end;
$$;
revoke all on function public.retire_device_token() from public, anon, authenticated;

create trigger device_installations_retire_token
  after delete on public.device_installations
  for each row when (old.token_hash is not null)
  execute function public.retire_device_token();

-- 2. Deleting an account removes everything in it, in one transaction. These three tables
--    blocked the deletion before; the account's other tables already cascade.
alter table public.protected_people
  drop constraint protected_people_user_id_fkey,
  add constraint protected_people_user_id_fkey foreign key (user_id) references auth.users (id) on delete cascade;
alter table public.activity
  drop constraint activity_user_id_fkey,
  add constraint activity_user_id_fkey foreign key (user_id) references auth.users (id) on delete cascade;
alter table public.scam_checks
  drop constraint scam_checks_user_id_fkey,
  add constraint scam_checks_user_id_fkey foreign key (user_id) references auth.users (id) on delete cascade;
