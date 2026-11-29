-- FIXTURE LIMPA: RLS ligado + policies por dono
create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  total numeric not null
);

alter table public.orders enable row level security;

create policy "orders are visible to their owner" on public.orders
  for select using (auth.uid() = user_id);

create policy "orders are insertable by their owner" on public.orders
  for insert with check (auth.uid() = user_id);
