-- 001_initial_schema.sql
-- KochiConnect Phase 4A Relational Schema (Revised Post-Audits — Review Only, Do Not Execute Yet)
-- Note: Existing legacy table public.kochiconnect_state is left completely untouched.
-- Because CREATE TABLE IF NOT EXISTS does not alter pre-existing tables, run this on a clean
-- schema (or pair with an explicit ALTER migration if earlier partial Phase 4A tables exist).

-- 1. CALLERS (session_token_hash only; never plaintext tokens)
create table if not exists public.users (
  id bigint generated always as identity primary key,
  phone text not null unique check (btrim(phone) <> ''),
  display_name text not null check (btrim(display_name) <> ''),
  gender text not null default 'Any',
  language text not null default 'Malayalam / English',
  session_token_hash text check (session_token_hash is null or btrim(session_token_hash) <> ''),
  session_token_updated_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 2. HOSTS (authoritative pricing ₹5–₹500, 40% commission, approval status lifecycle, scrypt pin_hash, exact total_seconds)
create table if not exists public.hosts (
  id bigint generated always as identity primary key,
  code text not null unique check (btrim(code) <> ''),
  display_name text not null check (btrim(display_name) <> ''),
  gender text not null default 'Female',
  language text not null default 'Malayalam / English',
  rate_per_min numeric(10,2) not null default 10.00
    check (rate_per_min >= 5.00 and rate_per_min <= 500.00 and rate_per_min = round(rate_per_min, 2)),
  commission_rate numeric(5,4) not null default 0.4000
    check (commission_rate > 0 and commission_rate <= 0.8000),
  status text not null default 'approved'
    check (status in ('approved', 'pending', 'suspended', 'rejected')),
  status_reason text not null default '',
  status_updated_at timestamptz not null default now(),
  pin_hash text not null default '',
  upi_id text not null default '',
  upi_updated_at timestamptz,
  total_earned numeric(12,2) not null default 0.00
    check (total_earned >= 0 and total_earned = round(total_earned, 2)),
  total_paid numeric(12,2) not null default 0.00
    check (total_paid >= 0 and total_paid <= total_earned and total_paid = round(total_paid, 2)),
  total_seconds bigint not null default 0 check (total_seconds >= 0),
  total_minutes numeric(12,2) generated always as (round((total_seconds::numeric / 60.0), 2)) stored,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint hosts_status_active_check check (
    (status = 'approved' and is_active is true)
    or
    (status <> 'approved' and is_active is false)
  )
);

-- 3. WALLETS (composite unique (id, user_id) enforces wallet ownership on transactions)
create table if not exists public.wallets (
  id bigint generated always as identity primary key,
  user_id bigint not null unique references public.users(id) on delete restrict,
  balance numeric(12,2) not null default 0.00
    check (balance >= 0 and balance = round(balance, 2)),
  total_credited numeric(12,2) not null default 0.00
    check (total_credited >= 0 and total_credited = round(total_credited, 2)),
  total_spent numeric(12,2) not null default 0.00
    check (total_spent >= 0 and total_spent = round(total_spent, 2)),
  pre_migration_spent numeric(12,2) not null default 0.00
    check (pre_migration_spent >= 0 and pre_migration_spent <= total_spent and pre_migration_spent = round(pre_migration_spent, 2)),
  updated_at timestamptz not null default now(),
  constraint wallets_id_user_id_uq unique (id, user_id)
);

-- 4. CALLS (includes connecting handshake, Agora/WebRTC media readiness outcomes, & immutable snapshots)
create table if not exists public.calls (
  id bigint generated always as identity primary key,
  external_call_id text not null unique check (btrim(external_call_id) <> ''),
  caller_user_id bigint not null references public.users(id) on delete restrict,
  host_id bigint not null references public.hosts(id) on delete restrict,
  caller_name_snapshot text not null default 'Caller',
  host_name_snapshot text not null default 'Host',
  host_code_snapshot text not null default '',
  rate_per_min numeric(10,2) not null
    check (rate_per_min >= 5.00 and rate_per_min <= 500.00 and rate_per_min = round(rate_per_min, 2)),
  commission_rate numeric(5,4) not null default 0.4000
    check (commission_rate > 0 and commission_rate <= 0.8000),
  status text not null default 'ringing' check (
    status in (
      'ringing',
      'connecting',
      'active',
      'ended',
      'ended_by_user',
      'no_answer',
      'rejected',
      'blocked',
      'reported',
      'insufficient_balance',
      'disconnected',
      'media_timeout',
      'media_failed',
      'invalid_rate'
    )
  ),
  duration_sec integer not null default 0 check (duration_sec >= 0),
  total_charged numeric(12,2) not null default 0.00
    check (total_charged >= 0 and total_charged = round(total_charged, 2)),
  host_earned numeric(12,2) not null default 0.00
    check (host_earned >= 0 and host_earned <= total_charged and host_earned = round(host_earned, 2)),
  accepted_at timestamptz,
  started_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz not null default now(),
  constraint calls_state_timestamps_check check (
    (
      status = 'ringing'
      and accepted_at is null
      and started_at is null
      and ended_at is null
      and duration_sec = 0
      and total_charged = 0.00
      and host_earned = 0.00
    )
    or
    (
      status = 'connecting'
      and accepted_at is not null
      and started_at is null
      and ended_at is null
      and duration_sec = 0
      and total_charged = 0.00
      and host_earned = 0.00
    )
    or
    (status = 'active' and started_at is not null and ended_at is null)
    or
    (status not in ('ringing', 'connecting', 'active') and ended_at is not null)
  )
);

-- 5. TRANSACTIONS (append-only ledger; composite FK guarantees wallet belongs to user)
create table if not exists public.transactions (
  id bigint generated always as identity primary key,
  wallet_id bigint not null,
  user_id bigint not null references public.users(id) on delete restrict,
  call_id bigint references public.calls(id) on delete restrict,
  tx_type text not null check (
    tx_type in (
      'signup_bonus',
      'migration_opening',
      'demo_topup',
      'razorpay_topup',
      'call_debit',
      'refund',
      'adjustment'
    )
  ),
  direction text not null check (direction in ('credit', 'debit')),
  amount numeric(12,2) not null
    check (amount > 0 and amount = round(amount, 2)),
  balance_before numeric(12,2) not null
    check (balance_before >= 0 and balance_before = round(balance_before, 2)),
  balance_after numeric(12,2) not null
    check (balance_after >= 0 and balance_after = round(balance_after, 2)),
  idempotency_key text not null unique check (btrim(idempotency_key) <> ''),
  reference_id text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint transactions_wallet_owner_fk
    foreign key (wallet_id, user_id)
    references public.wallets(id, user_id)
    on delete restrict,
  constraint transactions_balance_math_check check (
    (direction = 'credit' and balance_after = balance_before + amount)
    or
    (direction = 'debit' and balance_after = balance_before - amount)
  )
);

-- 6. PAYMENTS (standard PostgreSQL UNIQUE permits multiple NULLs while blocking duplicate IDs)
create table if not exists public.payments (
  id bigint generated always as identity primary key,
  user_id bigint not null references public.users(id) on delete restrict,
  razorpay_order_id text not null check (btrim(razorpay_order_id) <> ''),
  razorpay_payment_id text check (razorpay_payment_id is null or btrim(razorpay_payment_id) <> ''),
  amount_inr numeric(12,2) not null
    check (amount_inr > 0 and amount_inr = round(amount_inr, 2)),
  amount_paise integer not null
    check (amount_paise > 0 and round((amount_paise::numeric / 100.0), 2) = amount_inr),
  currency text not null default 'INR' check (currency = 'INR'),
  status text not null default 'created' check (status in ('created', 'captured', 'failed', 'refunded')),
  signature_verified boolean not null default false,
  webhook_event_id text check (webhook_event_id is null or btrim(webhook_event_id) <> ''),
  raw_payload jsonb not null default '{}'::jsonb,
  credited_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint payments_razorpay_order_id_uq unique (razorpay_order_id),
  constraint payments_razorpay_payment_id_uq unique (razorpay_payment_id),
  constraint payments_webhook_event_id_uq unique (webhook_event_id),
  constraint payments_captured_integrity check (
    status <> 'captured'
    or (
      razorpay_payment_id is not null
      and signature_verified is true
      and credited_at is not null
    )
  )
);

-- 7. PAYMENT WEBHOOK EVENTS (tracks multiple legitimate webhook events per payment e.g. payment.captured + order.paid)
create table if not exists public.payment_webhook_events (
  id bigint generated always as identity primary key,
  event_id text not null unique check (btrim(event_id) <> ''),
  razorpay_order_id text not null check (btrim(razorpay_order_id) <> ''),
  razorpay_payment_id text not null check (btrim(razorpay_payment_id) <> ''),
  event_type text not null default 'payment.captured',
  received_at timestamptz not null default now()
);

-- 8. PAYOUTS (integrated single definition; append-only audit trail)
create table if not exists public.payouts (
  id bigint generated always as identity primary key,
  host_id bigint not null references public.hosts(id) on delete restrict,
  amount numeric(12,2) not null
    check (amount > 0 and amount = round(amount, 2)),
  upi_id_snapshot text not null check (btrim(upi_id_snapshot) <> ''),
  payout_type text not null check (payout_type in ('completed_transfer', 'marked_paid')),
  status text not null check (status in ('completed', 'marked_paid')),
  external_payout_ref text check (external_payout_ref is null or btrim(external_payout_ref) <> ''),
  idempotency_key text not null check (btrim(idempotency_key) <> ''),
  admin_actor text not null check (btrim(admin_actor) <> ''),
  notes text not null default '',
  created_at timestamptz not null default now(),
  constraint payouts_external_ref_uq unique (external_payout_ref),
  constraint payouts_idempotency_key_uq unique (idempotency_key),
  constraint payouts_type_status_consistency check (
    (payout_type = 'completed_transfer' and status = 'completed' and external_payout_ref is not null)
    or
    (payout_type = 'marked_paid' and status = 'marked_paid')
  )
);

-- 9. BLOCKS (supports caller<->host and stranger<->stranger persistent keys)
create table if not exists public.blocks (
  id bigint generated always as identity primary key,
  blocker_key text not null check (btrim(blocker_key) <> ''),
  blocked_key text not null check (btrim(blocked_key) <> ''),
  created_at timestamptz not null default now(),
  constraint blocks_unique_pair unique (blocker_key, blocked_key),
  constraint blocks_no_self check (blocker_key <> blocked_key)
);

-- 10. REPORTS (Voice Call + Stranger Chat source tracking & Admin review workflow)
create table if not exists public.reports (
  id bigint generated always as identity primary key,
  external_report_id text unique,
  source text not null default 'voice_call' check (source in ('voice_call', 'stranger_chat')),
  call_id bigint references public.calls(id) on delete set null,
  external_call_id text,
  reporter_key text not null default '',
  reported_key text not null default '',
  reported_ip_key text not null default '',
  reporter_name text not null check (btrim(reporter_name) <> ''),
  reported_name text not null check (btrim(reported_name) <> ''),
  reason text not null check (btrim(reason) <> ''),
  status text not null default 'pending' check (status in ('pending', 'reviewed', 'dismissed', 'action_taken')),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note text not null default '',
  created_at timestamptz not null default now()
);

-- 11. SAFETY RESTRICTIONS (persistent bans, network bans & 3-report auto-restrictions)
create table if not exists public.safety_restrictions (
  id bigint generated always as identity primary key,
  target_id text not null unique check (btrim(target_id) <> '' and target_id !~ '^stranger_sock:'),
  reporters text[] not null default '{}'::text[],
  restricted_until timestamptz,
  reason text not null default '',
  restricted_by text not null default 'auto_safety',
  restricted_at timestamptz,
  unbanned_by text,
  unbanned_at timestamptz,
  updated_at timestamptz not null default now()
);

-- 12. ADMIN AUDIT LOGS (append-only log of all host, payout & moderation Admin actions)
create table if not exists public.admin_audit_logs (
  id bigint generated always as identity primary key,
  external_log_id text unique,
  action text not null check (btrim(action) <> ''),
  actor text not null check (btrim(actor) <> ''),
  target text not null default '',
  details text not null default '',
  created_at timestamptz not null default now()
);

-- 13. OTP CHALLENGES (restart-safe hashed OTP storage for callers)
create table if not exists public.otp_challenges (
  phone text primary key check (btrim(phone) <> ''),
  otp_hash text not null check (btrim(otp_hash) <> ''),
  expires_at timestamptz not null,
  attempts integer not null default 0 check (attempts >= 0),
  last_sent_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 14. APP SETTINGS (persists server-generated keys such as anon_token_secret when env is omitted)
create table if not exists public.app_settings (
  key text primary key check (btrim(key) <> ''),
  value jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

-- ============================================================================
-- APPEND-ONLY IMMUTABILITY TRIGGERS (UPDATE, DELETE, AND TRUNCATE)
-- ============================================================================

create or replace function public.prevent_transaction_mutation()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  raise exception 'transactions table is append-only; UPDATE, DELETE, and TRUNCATE are forbidden';
end;
$$;

drop trigger if exists trg_transactions_immutable on public.transactions;
create trigger trg_transactions_immutable
  before update or delete on public.transactions
  for each row execute function public.prevent_transaction_mutation();

drop trigger if exists trg_transactions_no_truncate on public.transactions;
create trigger trg_transactions_no_truncate
  before truncate on public.transactions
  for each statement execute function public.prevent_transaction_mutation();

create or replace function public.prevent_payout_mutation()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  raise exception 'payouts audit table is append-only; UPDATE, DELETE, and TRUNCATE are forbidden';
end;
$$;

drop trigger if exists trg_payouts_immutable on public.payouts;
create trigger trg_payouts_immutable
  before update or delete on public.payouts
  for each row execute function public.prevent_payout_mutation();

drop trigger if exists trg_payouts_no_truncate on public.payouts;
create trigger trg_payouts_no_truncate
  before truncate on public.payouts
  for each statement execute function public.prevent_payout_mutation();

create or replace function public.prevent_admin_audit_mutation()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  raise exception 'admin_audit_logs table is append-only; UPDATE, DELETE, and TRUNCATE are forbidden';
end;
$$;

drop trigger if exists trg_admin_audit_logs_immutable on public.admin_audit_logs;
create trigger trg_admin_audit_logs_immutable
  before update or delete on public.admin_audit_logs
  for each row execute function public.prevent_admin_audit_mutation();

drop trigger if exists trg_admin_audit_logs_no_truncate on public.admin_audit_logs;
create trigger trg_admin_audit_logs_no_truncate
  before truncate on public.admin_audit_logs
  for each statement execute function public.prevent_admin_audit_mutation();

-- ============================================================================
-- INDEXES (All Foreign Keys & Hot Paths)
-- ============================================================================

create index if not exists idx_hosts_status on public.hosts(status);
create index if not exists idx_transactions_wallet_created on public.transactions(wallet_id, created_at desc);
create index if not exists idx_transactions_user_created on public.transactions(user_id, created_at desc);
create index if not exists idx_transactions_wallet_owner on public.transactions(wallet_id, user_id);
create index if not exists idx_transactions_call_id on public.transactions(call_id);
create index if not exists idx_calls_caller_created on public.calls(caller_user_id, created_at desc);
create index if not exists idx_calls_host_created on public.calls(host_id, created_at desc);
create index if not exists idx_calls_open_status on public.calls(status) where status in ('ringing', 'connecting', 'active');
create index if not exists idx_calls_ended_at on public.calls(ended_at desc) where ended_at is not null;
create index if not exists idx_payments_user_created on public.payments(user_id, created_at desc);
create index if not exists idx_payments_status_created on public.payments(status, created_at desc);
create index if not exists idx_webhook_events_order on public.payment_webhook_events(razorpay_order_id);
create index if not exists idx_payouts_host_created on public.payouts(host_id, created_at desc);
create index if not exists idx_blocks_blocked_key on public.blocks(blocked_key);
create index if not exists idx_reports_call_id on public.reports(call_id);
create index if not exists idx_reports_created on public.reports(created_at desc);
create index if not exists idx_reports_status_created on public.reports(status, created_at desc);
create index if not exists idx_reports_source_created on public.reports(source, created_at desc);
create index if not exists idx_reports_reported_key on public.reports(reported_key);
create index if not exists idx_safety_restrictions_until on public.safety_restrictions(restricted_until desc) where restricted_until is not null;
create index if not exists idx_admin_audit_logs_created on public.admin_audit_logs(created_at desc);
create index if not exists idx_admin_audit_logs_action on public.admin_audit_logs(action, created_at desc);
create index if not exists idx_otp_challenges_expires on public.otp_challenges(expires_at);

-- ============================================================================
-- SCOPED ROW-LEVEL SECURITY & PERMISSIONS (Scoped only to Phase 4A objects)
-- Leaves schema public and legacy kochiconnect_state untouched.
-- ============================================================================

alter table public.users enable row level security;
alter table public.hosts enable row level security;
alter table public.wallets enable row level security;
alter table public.calls enable row level security;
alter table public.transactions enable row level security;
alter table public.payments enable row level security;
alter table public.payment_webhook_events enable row level security;
alter table public.payouts enable row level security;
alter table public.blocks enable row level security;
alter table public.reports enable row level security;
alter table public.safety_restrictions enable row level security;
alter table public.admin_audit_logs enable row level security;
alter table public.otp_challenges enable row level security;
alter table public.app_settings enable row level security;

revoke all on
  public.users,
  public.hosts,
  public.wallets,
  public.calls,
  public.transactions,
  public.payments,
  public.payment_webhook_events,
  public.payouts,
  public.blocks,
  public.reports,
  public.safety_restrictions,
  public.admin_audit_logs,
  public.otp_challenges,
  public.app_settings
from public, anon, authenticated;

revoke all on function public.prevent_transaction_mutation() from public, anon, authenticated;
revoke all on function public.prevent_payout_mutation() from public, anon, authenticated;
revoke all on function public.prevent_admin_audit_mutation() from public, anon, authenticated;

grant select, insert, update, delete on
  public.users,
  public.hosts,
  public.wallets,
  public.calls,
  public.payments,
  public.payment_webhook_events,
  public.blocks,
  public.reports,
  public.safety_restrictions,
  public.otp_challenges,
  public.app_settings
to service_role;

-- Append-only tables: service_role gets SELECT + INSERT only
revoke all on public.transactions, public.payouts, public.admin_audit_logs from service_role;
grant select, insert on public.transactions, public.payouts, public.admin_audit_logs to service_role;

-- Sequence privileges: revoke from untrusted roles, grant usage/select to service_role
revoke all on sequence
  public.users_id_seq,
  public.hosts_id_seq,
  public.wallets_id_seq,
  public.calls_id_seq,
  public.transactions_id_seq,
  public.payments_id_seq,
  public.payment_webhook_events_id_seq,
  public.payouts_id_seq,
  public.blocks_id_seq,
  public.reports_id_seq,
  public.safety_restrictions_id_seq,
  public.admin_audit_logs_id_seq
from public, anon, authenticated;

grant usage, select on sequence
  public.users_id_seq,
  public.hosts_id_seq,
  public.wallets_id_seq,
  public.calls_id_seq,
  public.transactions_id_seq,
  public.payments_id_seq,
  public.payment_webhook_events_id_seq,
  public.payouts_id_seq,
  public.blocks_id_seq,
  public.reports_id_seq,
  public.safety_restrictions_id_seq,
  public.admin_audit_logs_id_seq
to service_role;
