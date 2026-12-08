-- DEMO ONLY: deliberately insecure.

-- BAD: no row-level security, so anyone with the anon key can read every profile
create table public.profiles (
  id uuid primary key references auth.users,
  email text,
  phone text
);

create table orders (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users,
  total numeric,
  status text
);

alter table orders enable row level security;

-- BAD: anyone can update any order
create policy "anyone can update orders" on orders
  for update using (true);
