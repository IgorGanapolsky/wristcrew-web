-- Multi-tenant Supabase Postgres schema with Row-Level Security (RLS)
-- for Wristcrew Tesla Fleet, Turo Reimbursement, and Q2 2027 Robotaxi Readiness Ops.
-- Target: fresh Supabase Postgres installations (starter schema; not an in-place migration).

create table if not exists public.fleets (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  company_name text not null,
  airport_market text not null default 'MIA / FLL',
  stripe_customer_id text,
  plan_tier text not null default 'pilot_29',
  created_at timestamptz not null default now()
);

create table if not exists public.vehicles (
  id uuid primary key default gen_random_uuid(),
  fleet_id uuid not null references public.fleets(id) on delete cascade,
  vin text not null unique,
  display_name text not null,
  model_year int not null,
  ai4_fsd_eligible boolean not null default false,
  virtual_key_paired boolean not null default false,
  last_soc_pct numeric(5,2),
  last_odometer_mi numeric(10,1),
  readiness_state text not null default 'ready_for_next_guest',
  updated_at timestamptz not null default now(),
  unique (id, fleet_id)
);

create table if not exists public.trips (
  id uuid primary key default gen_random_uuid(),
  fleet_id uuid not null references public.fleets(id) on delete cascade,
  vehicle_id uuid not null,
  foreign key (vehicle_id, fleet_id) references public.vehicles(id, fleet_id) on delete cascade,
  external_trip_id text not null,
  channel text not null default 'turo',
  guest_name text not null,
  starts_at timestamptz not null,
  ends_at timestamptz not null,
  start_soc_pct numeric(5,2),
  end_soc_pct numeric(5,2),
  start_odometer_mi numeric(10,1),
  end_odometer_mi numeric(10,1),
  included_miles_per_day int not null default 200,
  overage_rate_usd numeric(6,2) not null default 0.35,
  guest_key_revoked_at timestamptz,
  created_at timestamptz not null default now(),
  unique (id, fleet_id)
);

create table if not exists public.telemetry_events (
  id bigserial primary key,
  fleet_id uuid not null references public.fleets(id) on delete cascade,
  vehicle_id uuid not null,
  foreign key (vehicle_id, fleet_id) references public.vehicles(id, fleet_id) on delete cascade,
  event_type text not null,
  soc_pct numeric(5,2),
  energy_remaining_kwh numeric(6,2),
  odometer_mi numeric(10,1),
  speed_mph numeric(5,1),
  outside_geofence boolean not null default false,
  payload jsonb not null default '{}'::jsonb,
  recorded_at timestamptz not null default now()
);

create table if not exists public.reimbursement_packets (
  id uuid primary key default gen_random_uuid(),
  fleet_id uuid not null references public.fleets(id) on delete cascade,
  trip_id uuid not null,
  foreign key (trip_id, fleet_id) references public.trips(id, fleet_id) on delete cascade,
  supercharging_usd numeric(10,2) not null default 0,
  idle_fee_usd numeric(10,2) not null default 0,
  toll_usd numeric(10,2) not null default 0,
  recharge_fee_usd numeric(10,2) not null default 0,
  mileage_overage_usd numeric(10,2) not null default 0,
  total_claim_usd numeric(10,2) not null default 0,
  claim_deadline_at timestamptz,
  submitted_at timestamptz,
  created_at timestamptz not null default now()
);

alter table public.fleets enable row level security;
alter table public.vehicles enable row level security;
alter table public.trips enable row level security;
alter table public.telemetry_events enable row level security;
alter table public.reimbursement_packets enable row level security;

create policy "fleet_owners_manage_own_fleets" on public.fleets
  for all using (owner_user_id = auth.uid());

create policy "fleet_owners_manage_own_vehicles" on public.vehicles
  for all using (fleet_id in (select id from public.fleets where owner_user_id = auth.uid()));

create policy "fleet_owners_manage_own_trips" on public.trips
  for all using (fleet_id in (select id from public.fleets where owner_user_id = auth.uid()));

create policy "fleet_owners_read_own_telemetry" on public.telemetry_events
  for all using (fleet_id in (select id from public.fleets where owner_user_id = auth.uid()));

create policy "fleet_owners_manage_own_packets" on public.reimbursement_packets
  for all using (fleet_id in (select id from public.fleets where owner_user_id = auth.uid()));
