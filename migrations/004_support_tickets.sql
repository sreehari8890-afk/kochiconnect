-- 004_support_tickets.sql
-- Kochi Connect Customer & Host Support Tickets Module
-- Requires: 001_initial_schema.sql, 002_atomic_rpcs.sql, 003_security_monitoring.sql
-- LOCAL DEVELOPMENT MIGRATION — DO NOT APPLY TO NEON, SUPABASE, OR PRODUCTION WITHOUT EXPLICIT APPROVAL.

create table if not exists public.support_tickets (
  id bigint generated always as identity primary key,
  ticket_code text not null unique check (btrim(ticket_code) <> ''),
  requester_role text not null check (requester_role in ('caller', 'host')),
  requester_key text not null check (btrim(requester_key) <> ''),
  requester_name text not null default '',
  category text not null check (
    category in (
      'billing_wallet',
      'refund_review',
      'safety_complaint',
      'technical_audio',
      'host_earnings',
      'privacy_dpdp',
      'other'
    )
  ),
  priority text not null default 'normal' check (priority in ('normal', 'escalated')),
  status text not null default 'open' check (status in ('open', 'in_progress', 'resolved')),
  subject text not null check (char_length(btrim(subject)) between 3 and 120),
  description text not null check (char_length(btrim(description)) between 5 and 1000),
  related_ref text not null default '' check (char_length(related_ref) <= 80),
  admin_reply text not null default '' check (char_length(admin_reply) <= 1000),
  admin_private_note text not null default '' check (char_length(admin_private_note) <= 1000),
  handled_by text,
  escalated_at timestamptz,
  resolved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_support_tickets_requester
  on public.support_tickets(requester_role, requester_key, created_at desc);

create index if not exists idx_support_tickets_open_count
  on public.support_tickets(requester_role, requester_key)
  where status = 'open';

create index if not exists idx_support_tickets_admin_queue
  on public.support_tickets(
    (case when priority = 'escalated' then 0 else 1 end),
    (case when status = 'open' then 0 when status = 'in_progress' then 1 else 2 end),
    created_at desc
  );

alter table public.support_tickets enable row level security;

revoke all on public.support_tickets from public, anon, authenticated;
grant select, insert, update on public.support_tickets to service_role;

revoke all on sequence public.support_tickets_id_seq from public, anon, authenticated;
grant usage, select on sequence public.support_tickets_id_seq to service_role;
