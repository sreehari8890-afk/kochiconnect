-- 002_atomic_rpcs.sql
-- KochiConnect Phase 4A: Atomic RPCs, Authoritative Call Pricing & State Machine
-- Requires: 001_initial_schema.sql (Revised Post-Audits — Review Only, Do Not Execute Yet)

-- ============================================================================
-- 1. CALL SNAPSHOT & STATE MACHINE TRIGGERS
-- ============================================================================

-- Enforces that non-migrated (live) calls always inherit rate_per_min and
-- commission_rate directly from public.hosts on INSERT and start in ringing.
create or replace function public.enforce_call_authoritative_snapshot()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_host public.hosts%rowtype;
begin
  if new.status in ('connecting', 'active') then
    raise exception 'Live calls must start in ringing status via create_call_atomic';
  end if;
  if new.status = 'ringing' then
    if new.accepted_at is not null or new.started_at is not null or new.ended_at is not null
       or new.duration_sec <> 0 or new.total_charged <> 0.00 or new.host_earned <> 0.00 then
      raise exception 'New ringing calls must have null timestamps and zero billing totals';
    end if;
    select * into v_host from public.hosts h where h.id = new.host_id;
    if not found then
      raise exception 'Host (%) not found for call creation', new.host_id;
    end if;
    if v_host.status <> 'approved' or v_host.is_active is not true then
      raise exception 'Host (%) is not approved/active for call creation', new.host_id;
    end if;
    if new.rate_per_min is distinct from v_host.rate_per_min
       or new.commission_rate is distinct from v_host.commission_rate then
      raise exception 'Call rate_per_min/commission_rate must match authoritative host pricing';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_calls_authoritative_insert on public.calls;
create trigger trg_calls_authoritative_insert
  before insert on public.calls
  for each row execute function public.enforce_call_authoritative_snapshot();

-- Enforces immutable identity/pricing columns and permitted state transitions on UPDATE.
-- Explicitly requires ringing -> connecting -> active (blocks direct ringing -> active).
create or replace function public.enforce_call_state_transition()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_terminal_statuses constant text[] := array[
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
  ];
begin
  if new.external_call_id is distinct from old.external_call_id then
    raise exception 'Call external_call_id is immutable after creation';
  end if;
  if new.caller_user_id is distinct from old.caller_user_id then
    raise exception 'Call caller_user_id is immutable after creation';
  end if;
  if new.host_id is distinct from old.host_id then
    raise exception 'Call host_id is immutable after creation';
  end if;
  if new.rate_per_min is distinct from old.rate_per_min then
    raise exception 'Call rate_per_min snapshot is immutable after creation';
  end if;
  if new.commission_rate is distinct from old.commission_rate then
    raise exception 'Call commission_rate snapshot is immutable after creation';
  end if;
  if new.created_at is distinct from old.created_at then
    raise exception 'Call created_at is immutable';
  end if;
  if old.accepted_at is not null and new.accepted_at is distinct from old.accepted_at then
    raise exception 'Call accepted_at cannot be modified once set';
  end if;
  if old.started_at is not null and new.started_at is distinct from old.started_at then
    raise exception 'Call started_at cannot be modified once set';
  end if;

  if (old.status = any(v_terminal_statuses)) or old.ended_at is not null then
    raise exception 'Terminal call (%) in status (%) cannot transition or clear ended_at', old.id, old.status;
  end if;

  if old.status = 'ringing' then
    if new.status in ('ringing', 'connecting') then
      if new.ended_at is not null
         or new.started_at is not null
         or new.duration_sec <> 0
         or new.total_charged <> 0.00
         or new.host_earned <> 0.00 then
        raise exception 'Call (%) in status (%) cannot set started_at, ended_at, or non-zero totals', old.id, new.status;
      end if;
      if new.status = 'connecting' and new.accepted_at is null then
        raise exception 'Transitioning call (%) to connecting requires accepted_at', old.id;
      end if;
      return new;
    elsif new.status in ('rejected', 'no_answer', 'disconnected', 'ended_by_user', 'blocked', 'reported', 'ended') then
      if new.ended_at is null
         or new.duration_sec <> old.duration_sec
         or new.total_charged <> old.total_charged
         or new.host_earned <> old.host_earned then
        raise exception 'Terminal transition (%) from ringing requires ended_at and unchanged zero totals', new.status;
      end if;
      return new;
    else
      raise exception 'Forbidden call transition from ringing to %', new.status;
    end if;

  elsif old.status = 'connecting' then
    if new.status in ('connecting', 'active') then
      if new.ended_at is not null
         or new.duration_sec <> 0
         or new.total_charged <> 0.00
         or new.host_earned <> 0.00 then
        raise exception 'Call (%) in status (%) cannot set ended_at or non-zero totals', old.id, new.status;
      end if;
      if new.status = 'active' and new.started_at is null then
        raise exception 'Transitioning call (%) to active requires started_at after media_ready', old.id;
      end if;
      return new;
    elsif new.status in ('media_timeout', 'media_failed', 'insufficient_balance', 'disconnected', 'ended_by_user', 'blocked', 'reported', 'ended') then
      if new.ended_at is null
         or new.duration_sec <> old.duration_sec
         or new.total_charged <> old.total_charged
         or new.host_earned <> old.host_earned then
        raise exception 'Terminal transition (%) from connecting requires ended_at and unchanged zero totals', new.status;
      end if;
      return new;
    else
      raise exception 'Forbidden call transition from connecting to %', new.status;
    end if;

  elsif old.status = 'active' then
    if new.status = 'active' then
      if new.ended_at is not null
         or new.duration_sec < old.duration_sec
         or new.total_charged < old.total_charged
         or new.host_earned < old.host_earned then
        raise exception 'Active call (%) billing counters may only advance monotonically while ended_at IS NULL', old.id;
      end if;
      return new;
    elsif new.status in ('ended_by_user', 'disconnected', 'insufficient_balance', 'blocked', 'reported', 'media_failed', 'invalid_rate', 'ended') then
      if new.ended_at is null
         or new.duration_sec <> old.duration_sec
         or new.total_charged <> old.total_charged
         or new.host_earned <> old.host_earned then
        raise exception 'Terminal transition (%) from active requires ended_at and unmodified totals', new.status;
      end if;
      return new;
    else
      raise exception 'Forbidden call transition from active to %', new.status;
    end if;
  end if;

  raise exception 'Invalid call state transition from % to %', old.status, new.status;
end;
$$;

drop trigger if exists trg_calls_state_machine on public.calls;
create trigger trg_calls_state_machine
  before update on public.calls
  for each row execute function public.enforce_call_state_transition();

-- ============================================================================
-- 2. AUTHORITATIVE CALL CREATION, LIFECYCLE & CRASH RECOVERY RPCs
-- ============================================================================

create or replace function public.create_call_atomic(
  p_external_call_id text,
  p_caller_phone text,
  p_host_code text,
  p_min_tick_seconds integer default 10
)
returns table(
  ok boolean,
  call_id bigint,
  rate_per_min numeric(10,2),
  commission_rate numeric(5,4),
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ext_id text := btrim(coalesce(p_external_call_id, ''));
  v_phone text := btrim(coalesce(p_caller_phone, ''));
  v_code text := upper(btrim(coalesce(p_host_code, '')));
  v_user public.users%rowtype;
  v_wallet_bal numeric(12,2);
  v_host public.hosts%rowtype;
  v_min_charge numeric(12,2);
  v_new_id bigint;
  v_caller_key text;
  v_host_key text;
begin
  if v_ext_id = '' or v_phone = '' or v_code = '' then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Missing call identifiers';
    return;
  end if;

  if p_min_tick_seconds is null or p_min_tick_seconds <= 0 or p_min_tick_seconds > 300 then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Invalid min_tick_seconds';
    return;
  end if;

  select u.* into v_user from public.users u where u.phone = v_phone;
  if not found then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Caller not found';
    return;
  end if;

  v_caller_key := 'caller:' || v_phone;
  if exists (
    select 1 from public.safety_restrictions sr
    where sr.target_id = v_caller_key
      and sr.restricted_until is not null
      and sr.restricted_until > now()
  ) then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Caller account is temporarily restricted';
    return;
  end if;

  select w.balance into v_wallet_bal from public.wallets w where w.user_id = v_user.id;
  select h.* into v_host from public.hosts h where h.code = v_code;
  if not found or v_host.status <> 'approved' or v_host.is_active is not true then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Host unavailable or not approved';
    return;
  end if;

  if v_host.rate_per_min < 5.00 or v_host.rate_per_min > 500.00 then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Invalid host rate configuration';
    return;
  end if;

  v_host_key := 'host:' || v_code;
  if exists (
    select 1 from public.blocks b
    where (b.blocker_key = v_caller_key and b.blocked_key = v_host_key)
       or (b.blocker_key = v_host_key and b.blocked_key = v_caller_key)
  ) then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Participants are blocked';
    return;
  end if;

  v_min_charge := round(((v_host.rate_per_min * p_min_tick_seconds::numeric) / 60.0)::numeric, 2)::numeric(12,2);
  if coalesce(v_wallet_bal, 0.00::numeric(12,2)) < v_min_charge or coalesce(v_wallet_bal, 0.00::numeric(12,2)) <= 0 then
    return query select false, null::bigint, 0.00::numeric(10,2), 0.0000::numeric(5,4), 'Insufficient wallet balance';
    return;
  end if;

  insert into public.calls(
    external_call_id, caller_user_id, host_id,
    caller_name_snapshot, host_name_snapshot, host_code_snapshot,
    rate_per_min, commission_rate, status
  ) values (
    v_ext_id, v_user.id, v_host.id,
    v_user.display_name, v_host.display_name, v_host.code,
    v_host.rate_per_min, v_host.commission_rate, 'ringing'
  )
  returning id into v_new_id;

  return query select true, v_new_id, v_host.rate_per_min, v_host.commission_rate, null::text;
end;
$$;

create or replace function public.transition_call_status_atomic(
  p_external_call_id text,
  p_new_status text
)
returns table(
  ok boolean,
  final_status text,
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ext_id text := btrim(coalesce(p_external_call_id, ''));
  v_new text := lower(btrim(coalesce(p_new_status, '')));
  v_call public.calls%rowtype;
begin
  if v_ext_id = '' or p_new_status is null or v_new = '' then
    return query select false, null::text, 'Call ID and target status are required';
    return;
  end if;

  select * into v_call
  from public.calls c
  where c.external_call_id = v_ext_id
  for update;

  if not found then
    return query select false, null::text, 'Call not found';
    return;
  end if;

  begin
    if v_new = 'connecting' then
      update public.calls c
      set status = 'connecting',
          accepted_at = now()
      where c.id = v_call.id;
    elsif v_new = 'active' then
      update public.calls c
      set status = 'active',
          started_at = now()
      where c.id = v_call.id;
    else
      update public.calls c
      set status = v_new,
          ended_at = now()
      where c.id = v_call.id;
    end if;
  exception when others then
    return query select false, v_call.status, sqlerrm;
    return;
  end;

  return query select true, v_new, null::text;
end;
$$;

-- Closes any non-terminal calls orphaned across an unexpected Node process restart.
create or replace function public.recover_stale_calls_on_startup()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_closed integer := 0;
begin
  update public.calls c
  set status = case
        when c.status = 'ringing' then 'no_answer'
        when c.status = 'connecting' then 'media_failed'
        else 'disconnected'
      end,
      ended_at = now()
  where c.status in ('ringing', 'connecting', 'active')
    and c.ended_at is null;

  get diagnostics v_closed = row_count;
  return v_closed;
end;
$$;

-- ============================================================================
-- 3. ATOMIC WALLET CREDIT (NULL-Safe, Concurrency-Safe Idempotency)
-- ============================================================================

create or replace function public.credit_wallet_atomic(
  p_phone text,
  p_amount numeric,
  p_tx_type text,
  p_idempotency_key text,
  p_reference_id text default null,
  p_metadata jsonb default '{}'::jsonb
)
returns table(
  ok boolean,
  new_balance numeric(12,2),
  already_processed boolean,
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_phone text := btrim(coalesce(p_phone, ''));
  v_key text := btrim(coalesce(p_idempotency_key, ''));
  v_ref text := nullif(btrim(coalesce(p_reference_id, '')), '');
  v_amount numeric(12,2);
  v_user_id bigint;
  v_wallet_id bigint;
  v_bal numeric(12,2);
  v_next numeric(12,2);
  v_existing public.transactions%rowtype;
begin
  if v_phone = '' then
    return query select false, 0.00::numeric(12,2), false, 'Phone is required';
    return;
  end if;

  if v_key = '' or char_length(v_key) > 255 then
    return query select false, 0.00::numeric(12,2), false, 'Valid non-empty idempotency_key is required';
    return;
  end if;

  if p_tx_type is null
     or p_tx_type not in ('signup_bonus', 'migration_opening', 'demo_topup', 'razorpay_topup', 'refund', 'adjustment') then
    return query select false, 0.00::numeric(12,2), false, 'Invalid or NULL credit transaction type';
    return;
  end if;

  if p_amount is null
     or p_amount <= 0
     or p_amount > 1000000.00
     or p_amount <> round(p_amount, 2) then
    return query select false, 0.00::numeric(12,2), false, 'Amount must be > 0, <= 1000000.00, with exact 2-decimal INR precision';
    return;
  end if;
  v_amount := p_amount::numeric(12,2);

  select u.id, w.id, w.balance
  into v_user_id, v_wallet_id, v_bal
  from public.users u
  join public.wallets w on w.user_id = u.id
  where u.phone = v_phone
  for update of w;

  if v_wallet_id is null then
    return query select false, 0.00::numeric(12,2), false, 'Wallet not found';
    return;
  end if;

  select * into v_existing
  from public.transactions t
  where t.idempotency_key = v_key;

  if found then
    if v_existing.user_id = v_user_id
       and v_existing.wallet_id = v_wallet_id
       and v_existing.tx_type = p_tx_type
       and v_existing.direction = 'credit'
       and v_existing.amount = v_amount
       and v_existing.reference_id is not distinct from v_ref then
      return query select true, v_bal, true, null::text;
    else
      return query select false, v_bal, false, 'Idempotency key already used for a different transaction';
    end if;
    return;
  end if;

  v_next := (v_bal + v_amount)::numeric(12,2);

  begin
    update public.wallets w
    set balance = v_next,
        total_credited = (w.total_credited + v_amount)::numeric(12,2),
        updated_at = now()
    where w.id = v_wallet_id;

    insert into public.transactions(
      wallet_id, user_id, tx_type, direction, amount,
      balance_before, balance_after, idempotency_key, reference_id, metadata
    ) values (
      v_wallet_id, v_user_id, p_tx_type, 'credit', v_amount,
      v_bal, v_next, v_key, v_ref, coalesce(p_metadata, '{}'::jsonb)
    );
  exception when unique_violation then
    select * into v_existing
    from public.transactions t
    where t.idempotency_key = v_key;

    if found
       and v_existing.user_id = v_user_id
       and v_existing.wallet_id = v_wallet_id
       and v_existing.tx_type = p_tx_type
       and v_existing.direction = 'credit'
       and v_existing.amount = v_amount
       and v_existing.reference_id is not distinct from v_ref then
      return query select true, v_bal, true, null::text;
    else
      return query select false, v_bal, false, 'Idempotency key conflict with a different transaction';
    end if;
    return;
  end;

  return query select true, v_next, false, null::text;
end;
$$;

-- ============================================================================
-- 4. ATOMIC CALL BILLING TICK (Cumulative Billing + Server Elapsed Guard)
-- ============================================================================

create or replace function public.debit_call_tick_atomic(
  p_phone text,
  p_host_code text,
  p_external_call_id text,
  p_tick_seconds integer,
  p_idempotency_key text
)
returns table(
  ok boolean,
  caller_balance numeric(12,2),
  host_unpaid numeric(12,2),
  charged_amount numeric(12,2),
  host_cut numeric(12,2),
  reason text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_phone text := btrim(coalesce(p_phone, ''));
  v_host_code text := upper(btrim(coalesce(p_host_code, '')));
  v_ext_call_id text := btrim(coalesce(p_external_call_id, ''));
  v_key text := btrim(coalesce(p_idempotency_key, ''));
  v_call public.calls%rowtype;
  v_user_id bigint;
  v_wallet_id bigint;
  v_bal numeric(12,2);
  v_next numeric(12,2);
  v_host_id bigint;
  v_host_earned numeric(12,2);
  v_host_paid numeric(12,2);
  v_new_duration integer;
  v_target_total numeric(12,2);
  v_target_host numeric(12,2);
  v_charge numeric(12,2);
  v_cut numeric(12,2);
  v_elapsed_sec numeric;
  v_existing public.transactions%rowtype;
begin
  if v_phone = '' or v_host_code = '' or v_ext_call_id = '' then
    return query select false, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'missing_call_identifiers';
    return;
  end if;

  if v_key = '' or char_length(v_key) > 255 then
    return query select false, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'invalid_idempotency_key';
    return;
  end if;

  if p_tick_seconds is null or p_tick_seconds <= 0 or p_tick_seconds > 300 then
    return query select false, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'invalid_tick_duration';
    return;
  end if;

  -- 1. Lock call record FIRST and validate identity & participants
  select * into v_call
  from public.calls c
  where c.external_call_id = v_ext_call_id
  for update;

  if not found then
    return query select false, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'call_not_found';
    return;
  end if;

  if v_call.rate_per_min is null
     or v_call.rate_per_min < 5.00
     or v_call.rate_per_min > 500.00
     or v_call.rate_per_min <> round(v_call.rate_per_min, 2)
     or v_call.commission_rate is null
     or v_call.commission_rate <= 0
     or v_call.commission_rate > 0.8000 then
    return query select false, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'invalid_call_rate_or_commission';
    return;
  end if;

  select u.id, w.id, w.balance
  into v_user_id, v_wallet_id, v_bal
  from public.users u
  join public.wallets w on w.user_id = u.id
  where u.phone = v_phone
  for update of w;

  if v_wallet_id is null or v_call.caller_user_id is distinct from v_user_id then
    return query select false, greatest(0.00::numeric(12,2), coalesce(v_bal, 0.00::numeric(12,2))), 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'call_caller_mismatch';
    return;
  end if;

  select h.id, h.total_earned, h.total_paid
  into v_host_id, v_host_earned, v_host_paid
  from public.hosts h
  where h.code = v_host_code
  for update;

  if v_host_id is null or v_call.host_id is distinct from v_host_id then
    return query select false, v_bal, 0.00::numeric(12,2), 0.00::numeric(12,2), 0.00::numeric(12,2), 'call_host_mismatch';
    return;
  end if;

  -- 2. Check existing tick idempotency BEFORE checking whether call has since ended
  select * into v_existing
  from public.transactions t
  where t.idempotency_key = v_key;

  if found then
    if v_existing.user_id = v_user_id
       and v_existing.wallet_id = v_wallet_id
       and v_existing.call_id = v_call.id
       and v_existing.tx_type = 'call_debit'
       and v_existing.direction = 'debit'
       and v_existing.reference_id = v_ext_call_id
       and (v_existing.metadata->>'tick_seconds') = p_tick_seconds::text then
      return query select
        true,
        v_bal,
        greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)),
        v_existing.amount,
        coalesce((v_existing.metadata->>'host_cut')::numeric(12,2), 0.00::numeric(12,2)),
        'idempotent_replay';
    else
      return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'idempotency_key_mismatch';
    end if;
    return;
  end if;

  -- 3. New tick requires call to be active (after media_ready), started, and within server elapsed time
  if v_call.status is null or v_call.status <> 'active' or v_call.ended_at is not null or v_call.started_at is null then
    return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'call_not_active';
    return;
  end if;

  v_new_duration := v_call.duration_sec + p_tick_seconds;
  v_elapsed_sec := extract(epoch from (now() - v_call.started_at));
  if v_new_duration > floor(v_elapsed_sec) + 2 then
    return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'billing_exceeds_elapsed_call_time';
    return;
  end if;

  -- 4. Cumulative billing calculation (eliminates per-tick rounding drift)
  v_target_total := round(((v_call.rate_per_min * v_new_duration::numeric) / 60.0)::numeric, 2)::numeric(12,2);
  v_charge := (v_target_total - v_call.total_charged)::numeric(12,2);

  v_target_host := round((v_target_total * v_call.commission_rate)::numeric, 2)::numeric(12,2);
  v_cut := (v_target_host - v_call.host_earned)::numeric(12,2);

  if v_charge <= 0 or v_cut < 0 or v_cut > v_charge then
    return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'invalid_computed_charge';
    return;
  end if;

  -- 5. Verify sufficient balance
  if v_bal < v_charge or v_bal <= 0 then
    return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'insufficient_balance';
    return;
  end if;

  v_next := (v_bal - v_charge)::numeric(12,2);

  -- 6. Atomic 4-table write
  begin
    update public.wallets w
    set balance = v_next,
        total_spent = (w.total_spent + v_charge)::numeric(12,2),
        updated_at = now()
    where w.id = v_wallet_id;

    v_host_earned := (v_host_earned + v_cut)::numeric(12,2);
    update public.hosts h
    set total_earned = v_host_earned,
        total_seconds = h.total_seconds + p_tick_seconds,
        updated_at = now()
    where h.id = v_host_id;

    update public.calls c
    set duration_sec = v_new_duration,
        total_charged = v_target_total,
        host_earned = v_target_host
    where c.id = v_call.id
      and c.status = 'active'
      and c.ended_at is null;

    if not found then
      raise exception 'Call (%) ceased to be active during billing', v_call.id;
    end if;

    insert into public.transactions(
      wallet_id, user_id, call_id, tx_type, direction, amount,
      balance_before, balance_after, idempotency_key, reference_id, metadata
    ) values (
      v_wallet_id, v_user_id, v_call.id, 'call_debit', 'debit', v_charge,
      v_bal, v_next, v_key, v_ext_call_id,
      jsonb_build_object(
        'tick_seconds', p_tick_seconds,
        'cumulative_duration_sec', v_new_duration,
        'cumulative_total_charged', v_target_total::text,
        'rate_per_min', v_call.rate_per_min::text,
        'commission_rate', v_call.commission_rate::text,
        'host_cut', v_cut::text,
        'host_code', v_host_code
      )
    );
  exception when unique_violation then
    select * into v_existing
    from public.transactions t
    where t.idempotency_key = v_key;

    if found
       and v_existing.user_id = v_user_id
       and v_existing.wallet_id = v_wallet_id
       and v_existing.call_id = v_call.id
       and v_existing.tx_type = 'call_debit'
       and v_existing.direction = 'debit'
       and v_existing.reference_id = v_ext_call_id
       and (v_existing.metadata->>'tick_seconds') = p_tick_seconds::text then
      return query select
        true,
        v_bal,
        greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)),
        v_existing.amount,
        coalesce((v_existing.metadata->>'host_cut')::numeric(12,2), 0.00::numeric(12,2)),
        'idempotent_replay';
    else
      return query select false, v_bal, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), 0.00::numeric(12,2), 0.00::numeric(12,2), 'idempotency_key_mismatch';
    end if;
    return;
  end;

  return query select true, v_next, greatest(0.00::numeric(12,2), (v_host_earned - v_host_paid)::numeric(12,2)), v_charge, v_cut, 'ok';
end;
$$;

-- ============================================================================
-- 5. RAZORPAY CHECKOUT & WEBHOOK SHARED ATOMIC CREDIT
-- ============================================================================

create or replace function public.verify_and_credit_razorpay_payment(
  p_order_id text,
  p_payment_id text,
  p_verified_order_id text,
  p_paid_amount_paise integer,
  p_paid_currency text,
  p_payment_status text,
  p_signature_verified boolean,
  p_source text,
  p_webhook_event_id text default null,
  p_webhook_event_type text default 'payment.captured',
  p_raw_payload jsonb default '{}'::jsonb
)
returns table(
  ok boolean,
  credited_user_id bigint,
  new_balance numeric(12,2),
  already_credited boolean,
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_order_id text := btrim(coalesce(p_order_id, ''));
  v_payment_id text := btrim(coalesce(p_payment_id, ''));
  v_verified_order_id text := btrim(coalesce(p_verified_order_id, ''));
  v_currency text := upper(btrim(coalesce(p_paid_currency, '')));
  v_status text := lower(btrim(coalesce(p_payment_status, '')));
  v_event_id text := nullif(btrim(coalesce(p_webhook_event_id, '')), '');
  v_event_type text := coalesce(nullif(btrim(coalesce(p_webhook_event_type, '')), ''), 'payment.captured');
  v_payment public.payments%rowtype;
  v_event_row public.payment_webhook_events%rowtype;
  v_other_order text;
  v_user_phone text;
  v_credit record;
  v_bal numeric(12,2);
begin
  if p_signature_verified is not true then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Signature verification required before crediting payment';
    return;
  end if;

  if p_source is null or p_source not in ('checkout', 'webhook') then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Invalid or NULL verification source';
    return;
  end if;

  if p_source = 'webhook' and v_event_id is null then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Webhook event ID is required';
    return;
  end if;

  if v_order_id = '' or v_payment_id = '' or v_verified_order_id = '' then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Order ID, verified order ID, and payment ID are required';
    return;
  end if;

  if v_verified_order_id <> v_order_id then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Razorpay payment does not belong to this order';
    return;
  end if;

  if p_payment_status is null or v_status <> 'captured' then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Payment is not in captured state';
    return;
  end if;

  if p_paid_currency is null or v_currency <> 'INR' or p_paid_amount_paise is null or p_paid_amount_paise <= 0 then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Invalid or NULL currency or payment amount';
    return;
  end if;

  -- Check webhook_events first: same event_id on different order/payment is always an error
  if v_event_id is not null then
    select * into v_event_row
    from public.payment_webhook_events we
    where we.event_id = v_event_id;

    if found and (
      v_event_row.razorpay_order_id <> v_order_id
      or v_event_row.razorpay_payment_id <> v_payment_id
    ) then
      return query select false, null::bigint, 0.00::numeric(12,2), false, 'Webhook event ID already associated with a different payment';
      return;
    end if;
  end if;

  -- Lock authoritative payment record (serializes checkout and webhook races)
  select * into v_payment
  from public.payments p
  where p.razorpay_order_id = v_order_id
  for update;

  if not found then
    return query select false, null::bigint, 0.00::numeric(12,2), false, 'Order not found';
    return;
  end if;

  if v_payment.user_id is null
     or v_payment.currency is null
     or v_payment.amount_inr is null
     or v_payment.amount_paise is null then
    return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Stored payment record is missing required fields';
    return;
  end if;

  if v_payment.currency <> v_currency
     or v_payment.amount_paise <> p_paid_amount_paise
     or round((p_paid_amount_paise::numeric / 100.0), 2) <> v_payment.amount_inr then
    return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Payment amount or currency mismatch against stored order';
    return;
  end if;

  select p.razorpay_order_id into v_other_order
  from public.payments p
  where p.razorpay_payment_id = v_payment_id
    and p.id <> v_payment.id;

  if found then
    return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Payment ID already used on a different order';
    return;
  end if;

  select u.phone into v_user_phone from public.users u where u.id = v_payment.user_id;
  if v_user_phone is null then
    return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'User record for payment not found';
    return;
  end if;

  -- Already captured: allow second legitimate event (e.g. order.paid after payment.captured)
  if v_payment.status = 'captured' or v_payment.credited_at is not null then
    if v_payment.razorpay_payment_id is distinct from v_payment_id then
      return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Order already captured with a different payment ID';
      return;
    end if;

    if v_event_id is not null then
      begin
        insert into public.payment_webhook_events(event_id, razorpay_order_id, razorpay_payment_id, event_type)
        values (v_event_id, v_order_id, v_payment_id, v_event_type);
      exception when unique_violation then
        select * into v_event_row
        from public.payment_webhook_events we
        where we.event_id = v_event_id;

        if v_event_row.razorpay_order_id is distinct from v_order_id
           or v_event_row.razorpay_payment_id is distinct from v_payment_id then
          return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Webhook event ID already associated with a different payment';
          return;
        end if;
      end;
    end if;

    select w.balance into v_bal from public.wallets w where w.user_id = v_payment.user_id;
    return query select true, v_payment.user_id, coalesce(v_bal, 0.00::numeric(12,2)), true, null::text;
    return;
  end if;

  begin
    if v_event_id is not null then
      insert into public.payment_webhook_events(event_id, razorpay_order_id, razorpay_payment_id, event_type)
      values (v_event_id, v_order_id, v_payment_id, v_event_type);
    end if;

    update public.payments p
    set razorpay_payment_id = v_payment_id,
        status = 'captured',
        signature_verified = true,
        webhook_event_id = coalesce(p.webhook_event_id, v_event_id),
        raw_payload = coalesce(p_raw_payload, p.raw_payload),
        credited_at = now(),
        updated_at = now()
    where p.id = v_payment.id;

    select * into v_credit
    from public.credit_wallet_atomic(
      v_user_phone,
      v_payment.amount_inr,
      'razorpay_topup',
      'rzp_pay_' || v_payment_id,
      v_order_id,
      jsonb_build_object(
        'razorpay_payment_id', v_payment_id,
        'source', p_source,
        'webhook_event_id', v_event_id
      )
    );

    if not v_credit.ok then
      raise exception using message = coalesce(v_credit.error_msg, 'Wallet credit failed'), errcode = 'P0001';
    end if;
  exception
    when unique_violation then
      return query select false, v_payment.user_id, 0.00::numeric(12,2), false, 'Concurrent payment_id or webhook_event_id conflict across orders';
      return;
    when sqlstate 'P0001' then
      return query select false, v_payment.user_id, 0.00::numeric(12,2), false, sqlerrm;
      return;
  end;

  return query select true, v_payment.user_id, v_credit.new_balance, v_credit.already_processed, null::text;
end;
$$;

-- ============================================================================
-- 6. PAYOUT SAFETY (Backend-Derived admin_actor Only)
-- ============================================================================

create or replace function public.record_host_payout_atomic(
  p_host_code text,
  p_payout_type text,
  p_idempotency_key text,
  p_admin_actor text,
  p_external_ref text default null,
  p_notes text default ''
)
returns table(
  ok boolean,
  payout_id bigint,
  paid_amount numeric(12,2),
  payout_status text,
  host_total_earned numeric(12,2),
  host_total_paid numeric(12,2),
  already_processed boolean,
  error_msg text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_code text := upper(btrim(coalesce(p_host_code, '')));
  v_type text := lower(btrim(coalesce(p_payout_type, '')));
  v_key text := btrim(coalesce(p_idempotency_key, ''));
  v_actor text := btrim(coalesce(p_admin_actor, ''));
  v_ext_ref text := nullif(btrim(coalesce(p_external_ref, '')), '');
  v_status text;
  v_host public.hosts%rowtype;
  v_existing public.payouts%rowtype;
  v_unpaid numeric(12,2);
  v_new_payout_id bigint;
begin
  if v_code = '' or v_actor = '' then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, 0.00::numeric(12,2), 0.00::numeric(12,2), false, 'Host code and authenticated admin_actor are required';
    return;
  end if;

  if p_payout_type is null or v_type not in ('completed_transfer', 'marked_paid') then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, 0.00::numeric(12,2), 0.00::numeric(12,2), false, 'Invalid or NULL payout_type';
    return;
  end if;

  if v_key = '' or char_length(v_key) > 255 then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, 0.00::numeric(12,2), 0.00::numeric(12,2), false, 'Valid idempotency_key is required';
    return;
  end if;

  if v_type = 'completed_transfer' and v_ext_ref is null then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, 0.00::numeric(12,2), 0.00::numeric(12,2), false, 'External payout reference / UTR is required for completed_transfer';
    return;
  end if;

  v_status := case when v_type = 'completed_transfer' then 'completed' else 'marked_paid' end;

  select * into v_host from public.hosts h where h.code = v_code for update;
  if not found then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, 0.00::numeric(12,2), 0.00::numeric(12,2), false, 'Host not found';
    return;
  end if;

  select * into v_existing from public.payouts po where po.idempotency_key = v_key;
  if found then
    if v_existing.host_id = v_host.id
       and v_existing.payout_type = v_type
       and v_existing.external_payout_ref is not distinct from v_ext_ref then
      return query select true, v_existing.id, v_existing.amount, v_existing.status, v_host.total_earned, v_host.total_paid, true, null::text;
    else
      return query select false, null::bigint, 0.00::numeric(12,2), null::text, v_host.total_earned, v_host.total_paid, false, 'Payout idempotency key mismatch';
    end if;
    return;
  end if;

  if btrim(coalesce(v_host.upi_id, '')) = ''
     or v_host.upi_id !~ '^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,64}$' then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, v_host.total_earned, v_host.total_paid, false, 'Host does not have a valid UPI ID configured';
    return;
  end if;

  v_unpaid := (v_host.total_earned - v_host.total_paid)::numeric(12,2);
  if v_unpaid <= 0 then
    return query select false, null::bigint, 0.00::numeric(12,2), null::text, v_host.total_earned, v_host.total_paid, false, 'No unpaid earnings available for payout';
    return;
  end if;

  begin
    insert into public.payouts(
      host_id, amount, upi_id_snapshot, payout_type, status,
      external_payout_ref, idempotency_key, admin_actor, notes
    ) values (
      v_host.id, v_unpaid, v_host.upi_id, v_type, v_status,
      v_ext_ref, v_key, v_actor, coalesce(p_notes, '')
    )
    returning id into v_new_payout_id;

    update public.hosts h
    set total_paid = (h.total_paid + v_unpaid)::numeric(12,2),
        updated_at = now()
    where h.id = v_host.id;
  exception when unique_violation then
    select * into v_existing from public.payouts po where po.idempotency_key = v_key;
    if found
       and v_existing.host_id = v_host.id
       and v_existing.payout_type = v_type
       and v_existing.external_payout_ref is not distinct from v_ext_ref then
      return query select true, v_existing.id, v_existing.amount, v_existing.status, v_host.total_earned, v_host.total_paid, true, null::text;
    else
      return query select false, null::bigint, 0.00::numeric(12,2), null::text, v_host.total_earned, v_host.total_paid, false, 'Duplicate payout reference or idempotency conflict';
    end if;
    return;
  end;

  return query select true, v_new_payout_id, v_unpaid, v_status, v_host.total_earned, (v_host.total_paid + v_unpaid)::numeric(12,2), false, null::text;
end;
$$;

-- ============================================================================
-- 7. ATOMIC SAFETY REPORT & 3-STRIKE AUTO-RESTRICTION
-- ============================================================================

create or replace function public.record_abuse_report_and_autoban_atomic(
  p_external_report_id text,
  p_source text,
  p_reporter_key text,
  p_reported_key text,
  p_reported_ip_key text,
  p_external_call_id text,
  p_reporter_name text,
  p_reported_name text,
  p_reason text
)
returns table(
  ok boolean,
  report_id bigint,
  auto_restricted boolean,
  restricted_until timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_source text := case when p_source = 'stranger_chat' then 'stranger_chat' else 'voice_call' end;
  v_ext_rep_id text := btrim(coalesce(p_external_report_id, ''));
  v_rep_key text := btrim(coalesce(p_reporter_key, ''));
  v_tgt_key text := btrim(coalesce(p_reported_key, ''));
  v_ext_call_id text := nullif(btrim(coalesce(p_external_call_id, '')), '');
  v_call_id bigint;
  v_rep_id bigint;
  v_rec public.safety_restrictions%rowtype;
  v_reporters text[];
  v_auto boolean := false;
  v_until timestamptz := null;
begin
  if v_ext_rep_id = '' then
    raise exception 'external_report_id is required';
  end if;

  if v_ext_call_id is not null then
    select c.id into v_call_id from public.calls c where c.external_call_id = v_ext_call_id;
  end if;

  insert into public.reports(
    external_report_id, source, call_id, external_call_id,
    reporter_key, reported_key, reported_ip_key,
    reporter_name, reported_name, reason, status
  ) values (
    v_ext_rep_id, v_source, v_call_id, v_ext_call_id,
    v_rep_key, v_tgt_key, coalesce(p_reported_ip_key, ''),
    coalesce(nullif(btrim(coalesce(p_reporter_name, '')), ''), 'Anonymous'),
    coalesce(nullif(btrim(coalesce(p_reported_name, '')), ''), 'Stranger'),
    coalesce(nullif(btrim(coalesce(p_reason, '')), ''), 'Inappropriate behavior'),
    'pending'
  )
  returning id into v_rep_id;

  if v_tgt_key <> '' and v_tgt_key !~ '^stranger_sock:' and v_rep_key <> '' then
    insert into public.safety_restrictions(target_id)
    values (v_tgt_key)
    on conflict (target_id) do nothing;

    select * into v_rec
    from public.safety_restrictions sr
    where sr.target_id = v_tgt_key
    for update;

    v_reporters := coalesce(v_rec.reporters, '{}'::text[]);
    if not (v_rep_key = any(v_reporters)) then
      v_reporters := array_append(v_reporters, v_rep_key);
    end if;

    if coalesce(array_length(v_reporters, 1), 0) >= 3 then
      v_auto := true;
      v_until := now() + interval '24 hours';
      update public.safety_restrictions sr
      set reporters = v_reporters,
          restricted_until = greatest(coalesce(sr.restricted_until, now()), v_until),
          reason = coalesce(nullif(sr.reason, ''), 'Automatic 24h restriction after 3 distinct safety reports'),
          restricted_by = coalesce(nullif(sr.restricted_by, ''), 'auto_safety'),
          restricted_at = coalesce(sr.restricted_at, now()),
          updated_at = now()
      where sr.id = v_rec.id
      returning sr.restricted_until into v_until;
    else
      update public.safety_restrictions sr
      set reporters = v_reporters,
          updated_at = now()
      where sr.id = v_rec.id;
    end if;
  end if;

  return query select true, v_rep_id, v_auto, v_until;
end;
$$;

-- ============================================================================
-- 8. PRIVILEGE LOCKDOWN (service_role only)
-- ============================================================================

revoke all on function public.enforce_call_authoritative_snapshot() from public, anon, authenticated;
revoke all on function public.enforce_call_state_transition() from public, anon, authenticated;
revoke all on function public.create_call_atomic(text, text, text, integer) from public, anon, authenticated;
revoke all on function public.transition_call_status_atomic(text, text) from public, anon, authenticated;
revoke all on function public.recover_stale_calls_on_startup() from public, anon, authenticated;
revoke all on function public.credit_wallet_atomic(text, numeric, text, text, text, jsonb) from public, anon, authenticated;
revoke all on function public.debit_call_tick_atomic(text, text, text, integer, text) from public, anon, authenticated;
revoke all on function public.verify_and_credit_razorpay_payment(text, text, text, integer, text, text, boolean, text, text, text, jsonb) from public, anon, authenticated;
revoke all on function public.record_host_payout_atomic(text, text, text, text, text, text) from public, anon, authenticated;
revoke all on function public.record_abuse_report_and_autoban_atomic(text, text, text, text, text, text, text, text, text) from public, anon, authenticated;

grant execute on function public.create_call_atomic(text, text, text, integer) to service_role;
grant execute on function public.transition_call_status_atomic(text, text) to service_role;
grant execute on function public.recover_stale_calls_on_startup() to service_role;
grant execute on function public.credit_wallet_atomic(text, numeric, text, text, text, jsonb) to service_role;
grant execute on function public.debit_call_tick_atomic(text, text, text, integer, text) to service_role;
grant execute on function public.verify_and_credit_razorpay_payment(text, text, text, integer, text, text, boolean, text, text, text, jsonb) to service_role;
grant execute on function public.record_host_payout_atomic(text, text, text, text, text, text) to service_role;
grant execute on function public.record_abuse_report_and_autoban_atomic(text, text, text, text, text, text, text, text, text) to service_role;
