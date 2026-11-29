-- FIXTURE VULNERÁVEL: tabela sem RLS + policy aberta
create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid,
  total numeric
);

-- ERRO: policy que libera leitura para qualquer um
create policy "anyone can read orders" on public.orders
  for select using (true);
