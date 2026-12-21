-- December 2026 plan changes:
--   * Free: 5 scam checks a day and 1 family member.
--   * Shield: shown as "Unlimited" with a 300-a-day fair-use ceiling per account,
--     and not stopped by the project-wide daily cap (only a project cap of 0 stops it).
--   * Each plan's family-member limit is now enforced when a family member is added.
-- Builds on 20261110190000_plan_based_check_limits.sql.
begin;

-- Plans marked unlimited are shown as "Unlimited" and skip the project-wide cap.
-- daily_checks is still enforced for them as a quiet fair-use ceiling.
alter table public.scam_check_plans add column unlimited boolean not null default false;

update public.scam_check_plans set daily_checks = 5, family_members = 1 where plan = 'free';
update public.scam_check_plans set daily_checks = 300, unlimited = true where plan = 'shield';

create or replace function public.claim_scam_check()
returns table (allowed boolean, limit_reason text, remaining integer, resets_at timestamptz)
language plpgsql
security definer
set search_path = ''
as $$
declare
  caller uuid := (select auth.uid());
  today date := (now() at time zone 'utc')::date;
  next_reset timestamptz := ((now() at time zone 'utc')::date + 1)::timestamp at time zone 'utc';
  limits public.scam_check_limits;
  account_created timestamptz;
  is_new boolean;
  account_plan text;
  account_limit integer;
  plan_unlimited boolean;
  account_used integer;
  project_used integer;
begin
  if caller is null or coalesce((select auth.jwt() ->> 'is_anonymous')::boolean, false) then
    raise exception 'Sign in to check a message.' using errcode = '42501';
  end if;

  select * into limits from public.scam_check_limits as l where l.id;
  if not found then
    raise exception 'Scam-check limits are not configured.' using errcode = 'P0001';
  end if;

  select u.created_at into account_created from auth.users as u where u.id = caller;
  if account_created is null then
    raise exception 'Sign in to check a message.' using errcode = '42501';
  end if;

  account_plan := coalesce((select a.plan from public.account_plans as a where a.user_id = caller), 'free');
  select p.daily_checks, p.unlimited into account_limit, plan_unlimited
  from public.scam_check_plans as p where p.plan = account_plan;
  if account_limit is null then
    raise exception 'Scam-check limits are not configured.' using errcode = 'P0001';
  end if;
  is_new := account_plan = 'free' and account_created > now() - interval '24 hours';
  if is_new then account_limit := least(account_limit, limits.new_account_daily); end if;

  insert into public.scam_check_usage as u (user_id, usage_day, checks)
  select caller, today, 1 where account_limit > 0
  on conflict (user_id, usage_day) do update set checks = u.checks + 1
    where u.checks < account_limit
  returning u.checks into account_used;
  if account_used is null then
    return query select false, 'account', 0, next_reset;
    return;
  end if;

  -- Unlimited plans are still counted in the daily total, but only a project cap of 0
  -- (the owner's off switch) stops them.
  insert into public.scam_check_daily_totals as t (usage_day, checks, new_account_checks)
  select today, 1, case when is_new then 1 else 0 end
  where limits.project_daily > 0 and (not is_new or limits.new_accounts_project_daily > 0)
  on conflict (usage_day) do update set
    checks = t.checks + 1,
    new_account_checks = t.new_account_checks + case when is_new then 1 else 0 end
    where (plan_unlimited or t.checks < limits.project_daily)
      and (not is_new or t.new_account_checks < limits.new_accounts_project_daily)
  returning t.checks into project_used;
  if project_used is null then
    update public.scam_check_usage as u set checks = u.checks - 1
    where u.user_id = caller and u.usage_day = today and u.checks > 0;
    return query select false, 'project', 0, next_reset;
    return;
  end if;

  delete from public.scam_check_usage as u
  where u.user_id = caller and u.usage_day < today - 30;

  return query select true, null::text, account_limit - account_used, next_reset;
end;
$$;

-- The usage summary gains an "unlimited" flag, which changes its return type.
drop function public.get_scam_check_usage();
create function public.get_scam_check_usage()
returns table (plan text, plan_name text, daily_limit integer, used_today integer, resets_at timestamptz, unlimited boolean)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  caller uuid := (select auth.uid());
  today date := (now() at time zone 'utc')::date;
  account_plan text;
  account_created timestamptz;
  new_limit integer;
begin
  if caller is null or coalesce((select auth.jwt() ->> 'is_anonymous')::boolean, false) then
    raise exception 'Sign in to see your checks.' using errcode = '42501';
  end if;
  select u.created_at into account_created from auth.users as u where u.id = caller;
  if account_created is null then
    raise exception 'Sign in to see your checks.' using errcode = '42501';
  end if;
  account_plan := coalesce((select a.plan from public.account_plans as a where a.user_id = caller), 'free');
  select l.new_account_daily into new_limit from public.scam_check_limits as l where l.id;

  return query
    select p.plan, p.display_name,
      case when p.plan = 'free' and account_created > now() - interval '24 hours'
        then least(p.daily_checks, coalesce(new_limit, p.daily_checks)) else p.daily_checks end,
      coalesce((select u.checks from public.scam_check_usage as u
        where u.user_id = caller and u.usage_day = today), 0),
      (today + 1)::timestamp at time zone 'utc',
      p.unlimited
    from public.scam_check_plans as p where p.plan = account_plan;
end;
$$;
revoke all on function public.get_scam_check_usage() from public, anon;
grant execute on function public.get_scam_check_usage() to authenticated;

-- Family-member limit per plan, checked whenever a family member is added.
-- Existing members over a new limit are kept; only adding more is refused.
-- A plan with no family_members value has no limit.
create function public.enforce_family_member_limit()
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

  -- Serialize adds for one account so two at once cannot both slip under the limit.
  perform pg_advisory_xact_lock(hashtextextended('protected_people:' || new.user_id::text, 0));
  select count(*) into member_count from public.protected_people as pp where pp.user_id = new.user_id;
  if member_count >= member_limit then
    raise exception 'Your % plan includes up to % family %.', plan_name, member_limit,
      case when member_limit = 1 then 'member' else 'members' end
      using errcode = 'P0001', hint = 'family_member_limit';
  end if;
  return new;
end;
$$;
revoke all on function public.enforce_family_member_limit() from public, anon, authenticated;

create trigger protected_people_member_limit
  before insert on public.protected_people
  for each row execute function public.enforce_family_member_limit();

commit;
