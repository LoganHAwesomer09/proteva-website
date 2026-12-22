-- The app saves the alert setting with its updated time, so a caregiver's first save
-- (an insert) needs that column too. Already included in 20261222150000 for new
-- databases; this keeps production, where it was applied separately, in step.
grant insert (updated_at) on public.alert_settings to authenticated;
