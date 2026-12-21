-- Planned device limits per protected loved one, and plainer wording for the
-- family-member limit ("loved ones"; the caregiver's own account is never counted).
-- Device limits are shown on plans now and will be enforced when device pairing ships.
-- Builds on 20261220190000_plan_limits_update.sql.
begin;

alter table public.scam_check_plans
  add column devices_per_person integer not null default 0 check (devices_per_person >= 0);

update public.scam_check_plans set devices_per_person = case plan
  when 'free' then 0 when 'home' then 2 when 'family' then 3 when 'shield' then 5 else 0 end;

create or replace function public.enforce_family_member_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  account_plan text;
  plan_name text;
  member_limit integer;
  member_count integer;
begin
  account_plan := coalesce((select a.plan from public.account_plans as a where a.user_id = new.user_id), 'free');
  select p.display_name, p.family_members into plan_name, member_limit
  from public.scam_check_plans as p where p.plan = account_plan;
  if member_limit is null then return new; end if;

  perform pg_advisory_xact_lock(hashtextextended('protected_people:' || new.user_id::text, 0));
  select count(*) into member_count from public.protected_people as pp where pp.user_id = new.user_id;
  if member_count >= member_limit then
    if member_limit = 1 then
      raise exception 'Your % plan protects 1 loved one.', plan_name
        using errcode = 'P0001', hint = 'family_member_limit';
    end if;
    raise exception 'Your % plan protects up to % loved ones.', plan_name, member_limit
      using errcode = 'P0001', hint = 'family_member_limit';
  end if;
  return new;
end;
$$;
revoke all on function public.enforce_family_member_limit() from public, anon, authenticated;

commit;
