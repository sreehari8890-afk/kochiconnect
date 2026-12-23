-- 003_security_monitoring.sql
-- KochiConnect Phase 5+ Security Monitoring & DPDP Data Principal Erasure
-- Requires: 001_initial_schema.sql and 002_atomic_rpcs.sql
-- PREPARED FOR REVIEW ONLY — DO NOT EXECUTE AGAINST PRODUCTION WITHOUT EXPLICIT APPROVAL.

-- 1. SECURITY INCIDENTS (Sanitized automated intrusion/abuse/anomaly log)
create table if not exists public.security_incidents (
  id bigint generated always as identity primary key,
  external_incident_id text not null unique check (btrim(external_incident_id) <> ''),
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  category text not null check (btrim(category) <> ''),
  title text not null check (btrim(title) <> ''),
  summary text not null default '',
  affected_system text not null default 'api',
  account_affected boolean not null default false,
  financial_affected boolean not null default false,
  action_taken text not null default 'Logged',
  ip_hash text not null default '',
  target_ref text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists idx_security_incidents_created
  on public.security_incidents(created_at desc);
create index if not exists idx_security_incidents_severity
  on public.security_incidents(severity, created_at desc);

alter table public.security_incidents enable row level security;

revoke all on public.security_incidents from public, anon, authenticated;
grant select, insert on public.security_incidents to service_role;

revoke all on sequence public.security_incidents_id_seq from public, anon, authenticated;
grant usage, select on sequence public.security_incidents_id_seq to service_role;

-- Append-only protection so even compromised app logic cannot alter historical security alerts
create or replace function public.prevent_security_incident_mutation()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  raise exception 'security_incidents table is append-only; UPDATE, DELETE, and TRUNCATE are forbidden';
end;
$$;

drop trigger if exists trg_security_incidents_immutable on public.security_incidents;
create trigger trg_security_incidents_immutable
  before update or delete on public.security_incidents
  for each row execute function public.prevent_security_incident_mutation();

drop trigger if exists trg_security_incidents_no_truncate on public.security_incidents;
create trigger trg_security_incidents_no_truncate
  before truncate on public.security_incidents
  for each statement execute function public.prevent_security_incident_mutation();

revoke all on function public.prevent_security_incident_mutation() from public, anon, authenticated;

-- 2. DPDP AFFIRMATIVE CONSENT AUDIT TRAIL ON USERS
alter table public.users add column if not exists consent_version text;
alter table public.users add column if not exists consent_accepted_at timestamptz;
alter table public.users add column if not exists consent_ip_hash text;

-- 3. DPDP DATA PRINCIPAL ERASURE RPC (Anonymizes personal identity while preserving statutory financial ledgers)
create or replace function public.anonymize_caller_dpdp_atomic(
  p_phone text,
  p_anon_phone text
)
returns table(
  ok boolean,
  user_id bigint,
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_phone text := btrim(coalesce(p_phone, ''));
  v_anon text := btrim(coalesce(p_anon_phone, ''));
  v_user public.users%rowtype;
begin
  if v_phone = '' or v_anon = '' or v_anon !~ '^del_[a-zA-Z0-9_]+$' then
    return query select false, null::bigint, 'Invalid erasure parameters';
    return;
  end if;

  select * into v_user
  from public.users u
  where u.phone = v_phone
  for update;

  if not found then
    return query select false, null::bigint, 'Account not found';
    return;
  end if;

  if exists (
    select 1 from public.calls c
    where c.caller_user_id = v_user.id
      and c.status in ('ringing', 'connecting', 'active')
      and c.ended_at is null
  ) then
    return query select false, v_user.id, 'Cannot delete account while a call is active';
    return;
  end if;

  update public.users u
  set phone = v_anon,
      display_name = 'Deleted User',
      gender = 'Any',
      language = 'Redacted',
      session_token_hash = null,
      session_token_updated_at = null,
      consent_ip_hash = null,
      updated_at = now()
  where u.id = v_user.id;

  delete from public.otp_challenges where phone = v_phone;

  return query select true, v_user.id, null::text;
end;
$$;

revoke all on function public.anonymize_caller_dpdp_atomic(text, text) from public, anon, authenticated;
grant execute on function public.anonymize_caller_dpdp_atomic(text, text) to service_role;
