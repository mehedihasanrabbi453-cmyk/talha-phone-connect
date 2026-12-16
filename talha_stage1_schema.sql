-- =====================================================================
-- Talha Phone Manager - Stage 1 database schema
-- Run once in: Supabase Dashboard -> SQL Editor -> New query -> Run
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Types ----------
do $$ begin
  create type public.device_status as enum ('pending', 'online', 'offline', 'revoked');
exception when duplicate_object then null; end $$;

-- ---------- Tables ----------
create table if not exists public.devices (
  id                uuid primary key default gen_random_uuid(),
  owner_id          uuid not null references auth.users(id) on delete cascade,
  name              text not null default 'Android device' check (char_length(name) <= 80),
  model             text,
  android_version   text,
  battery_level     smallint check (battery_level between 0 and 100),
  status            public.device_status not null default 'pending',
  last_sync_at      timestamptz,
  permissions       jsonb not null default '{}'::jsonb,
  -- SHA-256 hash of the device credential. The raw credential is never stored.
  device_token_hash text,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create table if not exists public.pairing_codes (
  id              uuid primary key default gen_random_uuid(),
  owner_id        uuid not null references auth.users(id) on delete cascade,
  code_hash       text not null,                       -- SHA-256 of the code, never the code
  expires_at      timestamptz not null default (now() + interval '10 minutes'),
  used_at         timestamptz,
  created_at      timestamptz not null default now()
);

create table if not exists public.device_activity (
  id          bigint generated always as identity primary key,
  device_id   uuid not null references public.devices(id) on delete cascade,
  owner_id    uuid not null references auth.users(id) on delete cascade,
  event_type  text not null,
  details     jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);

create table if not exists public.audit_logs (
  id           bigint generated always as identity primary key,
  actor_id     uuid references auth.users(id) on delete set null,
  action       text not null,
  target_type  text,
  target_id    text,
  metadata     jsonb not null default '{}'::jsonb,
  created_at   timestamptz not null default now()
);

create table if not exists public.rate_limits (
  key          text primary key,
  window_start timestamptz not null default now(),
  hits         integer not null default 0
);

-- ---------- Indexes ----------
create index if not exists devices_owner_idx on public.devices(owner_id);
create index if not exists pairing_codes_hash_idx on public.pairing_codes(code_hash);
create index if not exists device_activity_device_idx on public.device_activity(device_id, created_at desc);
create index if not exists audit_logs_actor_idx on public.audit_logs(actor_id, created_at desc);

-- ---------- Triggers ----------
create or replace function public.touch_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists devices_touch on public.devices;
create trigger devices_touch before update on public.devices
  for each row execute function public.touch_updated_at();

-- Log device removal and any status change to revoked
create or replace function public.log_device_removed()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.audit_logs(actor_id, action, target_type, target_id, metadata)
  values (old.owner_id, 'device.removed', 'device', old.id::text,
          jsonb_build_object('name', old.name, 'model', old.model));
  return old;
end $$;

drop trigger if exists devices_log_delete on public.devices;
create trigger devices_log_delete after delete on public.devices
  for each row execute function public.log_device_removed();

create or replace function public.log_device_revoked()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.status = 'revoked' and old.status is distinct from 'revoked' then
    insert into public.audit_logs(actor_id, action, target_type, target_id)
    values (new.owner_id, 'device.revoked', 'device', new.id::text);
  end if;
  return new;
end $$;

drop trigger if exists devices_log_revoke on public.devices;
create trigger devices_log_revoke after update of status on public.devices
  for each row execute function public.log_device_revoked();

-- ---------- Row Level Security ----------
alter table public.devices         enable row level security;
alter table public.pairing_codes   enable row level security;
alter table public.device_activity enable row level security;
alter table public.audit_logs      enable row level security;
alter table public.rate_limits     enable row level security;

-- Devices: owners read, rename, and remove their own devices.
-- Inserts happen only through complete_pairing(), never directly.
revoke insert, update, delete on public.devices from anon, authenticated;
grant select, delete on public.devices to authenticated;
grant update (name) on public.devices to authenticated;

drop policy if exists devices_select_own on public.devices;
create policy devices_select_own on public.devices
  for select to authenticated using (owner_id = auth.uid());

drop policy if exists devices_update_own on public.devices;
create policy devices_update_own on public.devices
  for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());

drop policy if exists devices_delete_own on public.devices;
create policy devices_delete_own on public.devices
  for delete to authenticated using (owner_id = auth.uid());

-- Activity history: owners read only
revoke all on public.device_activity from anon, authenticated;
grant select on public.device_activity to authenticated;

drop policy if exists activity_select_own on public.device_activity;
create policy activity_select_own on public.device_activity
  for select to authenticated using (owner_id = auth.uid());

-- Audit logs: owners read only. Writes come from security definer functions.
revoke all on public.audit_logs from anon, authenticated;
grant select on public.audit_logs to authenticated;

drop policy if exists audit_select_own on public.audit_logs;
create policy audit_select_own on public.audit_logs
  for select to authenticated using (actor_id = auth.uid());

-- Pairing codes and rate limits: no client access at all
revoke all on public.pairing_codes from anon, authenticated;
revoke all on public.rate_limits from anon, authenticated;

-- ---------- Functions ----------

-- Owner creates a one-time pairing code (returned once, stored only as a hash).
create or replace function public.create_pairing_code()
returns text
language plpgsql security definer set search_path = public, extensions
as $$
declare
  v_owner uuid := auth.uid();
  v_code  text;
begin
  if v_owner is null then
    raise exception 'not authenticated';
  end if;

  if (select count(*) from public.pairing_codes
      where owner_id = v_owner and used_at is null and expires_at > now()) >= 3 then
    raise exception 'too many active pairing codes; wait for them to expire';
  end if;

  v_code := upper(substr(encode(extensions.gen_random_bytes(8), 'hex'), 1, 12));

  insert into public.pairing_codes(owner_id, code_hash)
  values (v_owner, encode(extensions.digest(v_code, 'sha256'), 'hex'));

  insert into public.audit_logs(actor_id, action) values (v_owner, 'pairing_code.created');
  return v_code;
end $$;

-- Android app redeems a code. It is callable before login, so it has a global throttle.
create or replace function public.complete_pairing(
  p_code               text,
  p_name               text,
  p_model              text,
  p_android_version    text,
  p_device_token_hash  text
)
returns uuid
language plpgsql security definer set search_path = public, extensions
as $$
declare
  v_pc     public.pairing_codes;
  v_device uuid;
  v_hits   integer;
begin
  -- Global throttle: at most 30 pairing attempts per minute
  insert into public.rate_limits(key, window_start, hits)
  values ('pair:global', now(), 1)
  on conflict (key) do update set
    window_start = case when public.rate_limits.window_start < now() - interval '1 minute'
                        then now() else public.rate_limits.window_start end,
    hits         = case when public.rate_limits.window_start < now() - interval '1 minute'
                        then 1 else public.rate_limits.hits + 1 end
  returning hits into v_hits;

  if v_hits > 30 then
    raise exception 'rate limited, try again shortly';
  end if;

  select * into v_pc from public.pairing_codes
  where code_hash = encode(extensions.digest(upper(trim(p_code)), 'sha256'), 'hex')
    and used_at is null and expires_at > now()
  for update;

  if not found then
    raise exception 'invalid or expired pairing code';
  end if;

  insert into public.devices(owner_id, name, model, android_version, status,
                             last_sync_at, device_token_hash)
  values (v_pc.owner_id,
          coalesce(nullif(trim(p_name), ''), 'Android device'),
          left(p_model, 80), left(p_android_version, 32),
          'online', now(), p_device_token_hash)
  returning id into v_device;

  update public.pairing_codes set used_at = now() where id = v_pc.id;

  insert into public.audit_logs(actor_id, action, target_type, target_id)
  values (v_pc.owner_id, 'device.paired', 'device', v_device::text);

  return v_device;
end $$;

-- Lock down function execution
revoke all on function public.create_pairing_code() from public;
grant execute on function public.create_pairing_code() to authenticated;

revoke all on function public.complete_pairing(text, text, text, text, text) from public;
grant execute on function public.complete_pairing(text, text, text, text, text) to anon, authenticated;
