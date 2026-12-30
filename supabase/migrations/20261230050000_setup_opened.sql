-- When a setup link was first opened on an iPhone or iPad that can use it, so the caregiver's
-- setup window can move on from the code. Server-only: caregivers' column grants are unchanged.
alter table public.device_installations add column setup_opened_at timestamptz;
