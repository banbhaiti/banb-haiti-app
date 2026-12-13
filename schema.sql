-- Banb Haiti schema for Supabase. Run this once in the Supabase SQL Editor.
-- The browser app uses only the publishable key; row-level security is required.
-- After registering the owner account, promote it once from the SQL Editor:
-- update public.profiles set role = 'admin', approved = true
-- where email = 'owner@example.com';

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('client', 'vendor', 'courier', 'admin')),
  name text not null default '',
  phone text not null default '',
  email text not null default '',
  biz text not null default '',
  addr text not null default '',
  id_number text not null default '',
  photo text not null default '',
  approved boolean not null default false,
  active boolean not null default true,
  lat double precision,
  lng double precision,
  pos_accuracy integer,
  pos_updated_at timestamptz,
  notify_whatsapp boolean not null default false,
  notify_sms boolean not null default false,
  terms_version text not null default '',
  terms_accepted_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references public.profiles(id),
  vendor_name text not null default '',
  name text not null,
  price numeric(12,2) not null check (price > 0),
  qty integer not null default 0 check (qty >= 0),
  descr text not null default '',
  cat text not null default '',
  img text not null default '',
  sizes jsonb not null default '[]'::jsonb check (jsonb_typeof(sizes) = 'array'),
  created_at timestamptz not null default now()
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  client_id uuid not null references public.profiles(id),
  vendor_id uuid not null references public.profiles(id),
  courier_id uuid references public.profiles(id),
  items jsonb not null check (jsonb_typeof(items) = 'array' and jsonb_array_length(items) > 0),
  total numeric(12,2) not null check (total >= 0),
  payment_method text not null,
  status text not null default 'nouvo'
    check (status in ('nouvo', 'valide', 'peye_kliyan', 'peye', 'livrezon', 'livre', 'anile')),
  archived_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id) on delete cascade,
  sender_id uuid not null references public.profiles(id),
  body text not null default '',
  photo_path text,
  sys boolean not null default false,
  archived_at timestamptz,
  created_at timestamptz not null default now(),
  check (length(body) <= 10000)
);

create table if not exists public.support_messages (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id),
  sender_id uuid not null references public.profiles(id),
  body text not null check (length(body) between 1 and 2000),
  archived_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  body text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists products_vendor_created_idx on public.products (vendor_id, created_at desc);
create index if not exists products_created_idx on public.products (created_at desc);
create index if not exists orders_client_created_idx on public.orders (client_id, created_at desc);
create index if not exists orders_vendor_created_idx on public.orders (vendor_id, created_at desc);
create index if not exists orders_courier_created_idx on public.orders (courier_id, created_at desc);
create index if not exists messages_order_created_idx on public.messages (order_id, created_at);
create index if not exists support_user_created_idx on public.support_messages (user_id, created_at);

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'admin' and active
  );
$$;

create or replace function public.is_order_participant(target_order_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.active
  ) and exists (
    select 1 from public.orders o
    where o.id = target_order_id
      and (o.client_id = (select auth.uid())
        or o.vendor_id = (select auth.uid())
        or o.courier_id = (select auth.uid()))
  );
$$;

create or replace function public.vendor_can_publish(target_vendor_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = target_vendor_id and p.role = 'vendor'
      and p.approved and p.active
  );
$$;

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = public, auth, pg_temp
as $$
declare
  requested_role text := coalesce(new.raw_user_meta_data->>'role', 'client');
begin
  if requested_role not in ('client', 'vendor', 'courier') then
    requested_role := 'client';
  end if;

  insert into public.profiles (
    id, role, name, phone, email, biz, addr, id_number, photo,
    approved, terms_version, terms_accepted_at
  ) values (
    new.id,
    requested_role,
    coalesce(new.raw_user_meta_data->>'name', ''),
    coalesce(new.raw_user_meta_data->>'phone', ''),
    coalesce(new.email, ''),
    coalesce(new.raw_user_meta_data->>'biz', ''),
    coalesce(new.raw_user_meta_data->>'addr', ''),
    case when requested_role in ('vendor', 'courier')
      then coalesce(new.raw_user_meta_data->>'id_number', '') else '' end,
    case when requested_role in ('vendor', 'courier')
      then coalesce(new.raw_user_meta_data->>'photo', '') else '' end,
    requested_role = 'client',
    coalesce(new.raw_user_meta_data->>'terms_version', ''),
    nullif(new.raw_user_meta_data->>'terms_accepted_at', '')::timestamptz
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_banb on auth.users;
create trigger on_auth_user_created_banb
after insert on auth.users
for each row execute function public.create_profile_for_new_user();

create or replace function public.protect_profile_fields()
returns trigger
language plpgsql
security invoker
set search_path = public, pg_temp
as $$
begin
  if current_user in ('postgres', 'service_role') or public.is_admin() then
    return new;
  end if;
  if new.role is distinct from old.role
    or new.active is distinct from old.active
    or new.approved is distinct from old.approved
    or new.id_number is distinct from old.id_number
    or new.terms_version is distinct from old.terms_version
    or new.terms_accepted_at is distinct from old.terms_accepted_at then
    raise exception 'Protected profile fields can only be changed by an administrator';
  end if;
  return new;
end;
$$;

drop trigger if exists protect_profile_fields_banb on public.profiles;
create trigger protect_profile_fields_banb
before update on public.profiles
for each row execute function public.protect_profile_fields();

create or replace function public.my_account_is_active()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and active
  );
$$;

create or replace function public.can_view_profile_location(target_profile_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select public.is_admin()
    or (
      target_profile_id = (select auth.uid())
      and exists (
        select 1 from public.profiles actor
        where actor.id = (select auth.uid()) and actor.active
      )
    )
    or exists (
      select 1
      from public.orders o
      join public.profiles actor on actor.id = (select auth.uid()) and actor.active
      join public.profiles target on target.id = target_profile_id and target.active
      where o.archived_at is null
        and o.status in ('nouvo', 'valide', 'peye_kliyan', 'peye', 'livrezon')
        and (o.client_id = actor.id or o.vendor_id = actor.id or o.courier_id = actor.id)
        and target_profile_id in (o.client_id, o.vendor_id, o.courier_id)
    );
$$;

create or replace function public.list_visible_profiles()
returns table (
  id uuid, role text, name text, phone text, email text, biz text, addr text,
  id_number text, photo text, approved boolean, active boolean,
  lat double precision, lng double precision, pos_accuracy integer,
  pos_updated_at timestamptz, notify_whatsapp boolean, notify_sms boolean
)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select p.id, p.role, p.name,
    case when public.is_admin() or p.id = (select auth.uid()) or exists (
      select 1 from public.orders o
      where (o.client_id = (select auth.uid())
          or o.vendor_id = (select auth.uid())
          or o.courier_id = (select auth.uid()))
        and p.id in (o.client_id, o.vendor_id, o.courier_id)
    ) then p.phone else '' end,
    case when public.is_admin() or p.id = (select auth.uid())
      then p.email else '' end,
    p.biz,
    case when public.is_admin() or p.id = (select auth.uid()) or exists (
      select 1 from public.orders o
      where (o.client_id = (select auth.uid())
          or o.vendor_id = (select auth.uid())
          or o.courier_id = (select auth.uid()))
        and p.id in (o.client_id, o.vendor_id, o.courier_id)
    ) then p.addr else '' end,
    case when public.is_admin() then p.id_number else '' end,
    case when public.is_admin() or p.id = (select auth.uid()) then p.photo else '' end,
    p.approved, p.active,
    case when public.can_view_profile_location(p.id) then p.lat end,
    case when public.can_view_profile_location(p.id) then p.lng end,
    case when public.can_view_profile_location(p.id) then p.pos_accuracy end,
    case when public.can_view_profile_location(p.id) then p.pos_updated_at end,
    case when p.id = (select auth.uid()) or public.is_admin() then p.notify_whatsapp else false end,
    case when p.id = (select auth.uid()) or public.is_admin() then p.notify_sms else false end
  from public.profiles p
  where p.id = (select auth.uid())
     or public.is_admin()
     or (p.role = 'vendor' and p.approved and p.active)
     or exists (
       select 1 from public.orders o
       where (o.client_id = (select auth.uid())
           or o.vendor_id = (select auth.uid())
           or o.courier_id = (select auth.uid()))
         and p.id in (o.client_id, o.vendor_id, o.courier_id)
     );
$$;

create or replace view public.couriers as
  select id, name, phone
  from public.profiles
  where role = 'courier' and approved and active
    and exists (
      select 1 from public.profiles actor
      where actor.id = (select auth.uid())
        and actor.role = 'vendor' and actor.approved and actor.active
    )
    and exists (
      select 1 from public.orders o
      where o.vendor_id = (select auth.uid()) and o.status = 'peye'
    );

create or replace function public.update_order_status(
  target_order_id uuid,
  new_status text,
  target_courier_id uuid default null
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  o public.orders%rowtype;
  actor_role text;
  actor_approved boolean;
begin
  select * into o from public.orders where id = target_order_id for update;
  if not found then raise exception 'Order not found'; end if;
  select role, approved into actor_role, actor_approved from public.profiles
    where id = (select auth.uid()) and active;

  if actor_role = 'vendor' and o.vendor_id = (select auth.uid()) then
    if not actor_approved then raise exception 'Vendor account is not approved'; end if;
    if o.status = 'nouvo' and new_status in ('valide', 'anile') then
      update public.orders set status = new_status where id = target_order_id;
    elsif o.status = 'peye_kliyan' and new_status = 'peye' then
      update public.orders set status = new_status where id = target_order_id;
    elsif o.status = 'peye' and new_status = 'livrezon' then
      if target_courier_id is null then raise exception 'Choose a courier'; end if;
      if target_courier_id <> (select auth.uid()) and not exists (
        select 1 from public.profiles p
        where p.id = target_courier_id and p.role = 'courier'
          and p.approved and p.active
      ) then raise exception 'Courier is not approved and active'; end if;
      update public.orders
        set status = new_status, courier_id = target_courier_id
        where id = target_order_id;
    else
      raise exception 'Invalid status transition';
    end if;
  elsif actor_role = 'client' and o.client_id = (select auth.uid())
      and o.status = 'valide' and new_status = 'peye_kliyan'
      and target_courier_id is null then
    update public.orders set status = new_status where id = target_order_id;
  elsif actor_role = 'courier' and o.courier_id = (select auth.uid())
      and o.status = 'livrezon' and new_status = 'livre'
      and target_courier_id is null then
    update public.orders set status = new_status where id = target_order_id;
  else
    raise exception 'Not authorized for this status transition';
  end if;
end;
$$;

create or replace function public.place_order(cart jsonb, payment_method text)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  client_role text;
  vendor_key uuid;
  new_order_id uuid;
  item_rows jsonb;
  order_total numeric(12,2);
begin
  select role into client_role from public.profiles
    where id = (select auth.uid()) and active;
  if client_role is distinct from 'client' then
    raise exception 'An active client account is required';
  end if;
  if jsonb_typeof(cart) <> 'array' or jsonb_array_length(cart) = 0 then
    raise exception 'Cart must contain at least one product';
  end if;
  if payment_method is null or length(trim(payment_method)) not between 1 and 60 then
    raise exception 'Payment method is required';
  end if;
  if exists (
    select 1 from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
    where c.pid is null or c.qty is null or c.qty < 1
  ) then raise exception 'Invalid cart quantity'; end if;

  perform p.id from public.products p
  where p.id in (select c.pid from jsonb_to_recordset(cart) as c(pid uuid, qty integer))
  order by p.id for update;

  if exists (
    select 1 from (
      select pid, sum(qty)::integer as qty
      from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
      group by pid
    ) c left join public.products p on p.id = c.pid
    left join public.profiles v on v.id = p.vendor_id
    where p.id is null or p.qty < c.qty or v.role <> 'vendor'
      or not v.approved or not v.active
  ) then raise exception 'Product unavailable or stock insufficient'; end if;
  if exists (
    select 1 from jsonb_to_recordset(cart) as c(pid uuid, qty integer, size text)
    join public.products p on p.id = c.pid
    where jsonb_array_length(p.sizes) > 0
      and (c.size is null or not (p.sizes ? c.size))
  ) then raise exception 'Selected size is unavailable'; end if;

  for vendor_key in
    select distinct p.vendor_id
    from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
    join public.products p on p.id = c.pid
    order by p.vendor_id
  loop
    select jsonb_agg(jsonb_build_object(
      'pid', p.id, 'name', p.name, 'price', p.price, 'qty', c.qty,
      'size', c.size, 'img', p.img
    ) order by p.id), sum(p.price * c.qty)::numeric(12,2)
    into item_rows, order_total
    from (
      select pid, sum(qty)::integer as qty, size
      from jsonb_to_recordset(cart) as x(pid uuid, qty integer, size text)
      group by pid, size
    ) c
    join public.products p on p.id = c.pid
    where p.vendor_id = vendor_key;

    insert into public.orders (
      code, client_id, vendor_id, items, total, payment_method
    ) values (
      'BANB-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10)),
      (select auth.uid()), vendor_key, item_rows, order_total, trim(payment_method)
    ) returning id into new_order_id;

    update public.products p set qty = p.qty - c.qty
    from (
      select pid, sum(qty)::integer as qty
      from jsonb_to_recordset(cart) as x(pid uuid, qty integer)
      group by pid
    ) c
    where p.id = c.pid and p.vendor_id = vendor_key;
  end loop;
end;
$$;

create or replace function public.update_order_items(order_id uuid, cart jsonb)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  o public.orders%rowtype;
  item_rows jsonb;
  order_total numeric(12,2);
begin
  if not exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'client' and active
  ) then raise exception 'Active client account required'; end if;
  select * into o from public.orders where id = order_id for update;
  if not found or o.client_id <> (select auth.uid()) or o.status <> 'nouvo' then
    raise exception 'Order cannot be edited';
  end if;
  if jsonb_typeof(cart) <> 'array' or jsonb_array_length(cart) = 0 then
    raise exception 'Cart must contain at least one product';
  end if;
  if exists (
    select 1 from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
    where c.pid is null or c.qty is null or c.qty < 1
  ) then raise exception 'Invalid cart quantity'; end if;

  perform p.id from public.products p
  where p.id in (
    select c.pid from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
    union
    select (x->>'pid')::uuid from jsonb_array_elements(o.items) x
    where x ? 'pid'
  )
  order by p.id for update;

  update public.products p set qty = p.qty + old_items.qty
  from (
    select (x->>'pid')::uuid as pid, sum((x->>'qty')::integer)::integer as qty
    from jsonb_array_elements(o.items) x
    group by (x->>'pid')::uuid
  ) old_items
  where p.id = old_items.pid and p.vendor_id = o.vendor_id;

  if exists (
    select 1 from (
      select pid, sum(qty)::integer as qty
      from jsonb_to_recordset(cart) as c(pid uuid, qty integer)
      group by pid
    ) c left join public.products p on p.id = c.pid
    where p.id is null or p.vendor_id <> o.vendor_id or p.qty < c.qty
  ) then raise exception 'Product unavailable or stock insufficient'; end if;
  if exists (
    select 1 from jsonb_to_recordset(cart) as c(pid uuid, qty integer, size text)
    join public.products p on p.id = c.pid
    where jsonb_array_length(p.sizes) > 0
      and (c.size is null or not (p.sizes ? c.size))
  ) then raise exception 'Selected size is unavailable'; end if;

  select jsonb_agg(jsonb_build_object(
    'pid', p.id, 'name', p.name, 'price', p.price, 'qty', c.qty,
    'size', c.size, 'img', p.img
  ) order by p.id), sum(p.price * c.qty)::numeric(12,2)
  into item_rows, order_total
  from (
    select pid, sum(qty)::integer as qty, size
    from jsonb_to_recordset(cart) as x(pid uuid, qty integer, size text)
    group by pid, size
  ) c
  join public.products p on p.id = c.pid;

  update public.products p set qty = p.qty - c.qty
  from (
    select pid, sum(qty)::integer as qty
    from jsonb_to_recordset(cart) as x(pid uuid, qty integer)
    group by pid
  ) c where p.id = c.pid;

  update public.orders set items = item_rows, total = order_total
  where id = order_id;
end;
$$;

create or replace function public.deactivate_my_account()
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  update public.profiles set active = false where id = (select auth.uid());
  if not found then raise exception 'Profile not found'; end if;
end;
$$;

create or replace function public.admin_set_profile_approved(
  target_profile_id uuid,
  new_approved boolean
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.profiles
  set approved = new_approved
  where id = target_profile_id and role in ('vendor', 'courier');
  if not found then raise exception 'Vendor or courier profile not found'; end if;
end;
$$;

create or replace function public.admin_archive_order(target_order_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.orders set archived_at = now()
    where id = target_order_id and archived_at is null;
end; $$;

create or replace function public.admin_archive_message(target_message_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.messages set archived_at = now()
    where id = target_message_id and archived_at is null;
end; $$;

create or replace function public.admin_archive_support_message(target_message_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.support_messages set archived_at = now()
    where id = target_message_id and archived_at is null;
end; $$;

create or replace function public.admin_restore_order(target_order_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.orders set archived_at = null
    where id = target_order_id and archived_at > now() - interval '14 days';
  if not found then raise exception 'Archive expired or not found'; end if;
end; $$;

create or replace function public.admin_restore_message(target_message_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.messages set archived_at = null
    where id = target_message_id and archived_at > now() - interval '14 days';
  if not found then raise exception 'Archive expired or not found'; end if;
end; $$;

create or replace function public.admin_restore_support_message(target_message_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  update public.support_messages set archived_at = null
    where id = target_message_id and archived_at > now() - interval '14 days';
  if not found then raise exception 'Archive expired or not found'; end if;
end; $$;

create or replace function public.purge_expired_archives()
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  delete from public.orders where archived_at <= now() - interval '14 days';
  delete from public.messages where archived_at <= now() - interval '14 days';
  delete from public.support_messages where archived_at <= now() - interval '14 days';
end; $$;

alter table public.profiles enable row level security;
alter table public.products enable row level security;
alter table public.orders enable row level security;
alter table public.messages enable row level security;
alter table public.support_messages enable row level security;
alter table public.notifications enable row level security;

drop policy if exists profile_update_self_or_admin on public.profiles;
drop policy if exists profile_read_id_self_or_admin on public.profiles;
create policy profile_read_id_self_or_admin on public.profiles
  for select to authenticated
  using (id = (select auth.uid()) or public.is_admin());
create policy profile_update_self_or_admin on public.profiles
  for update to authenticated
  using (id = (select auth.uid()) or public.is_admin())
  with check (id = (select auth.uid()) or public.is_admin());

drop policy if exists products_public_read on public.products;
create policy products_public_read on public.products
  for select to anon, authenticated
  using (public.vendor_can_publish(vendor_id) or vendor_id = (select auth.uid()) or public.is_admin());
drop policy if exists products_vendor_insert on public.products;
create policy products_vendor_insert on public.products
  for insert to authenticated
  with check (
    vendor_id = (select auth.uid())
    and public.vendor_can_publish(vendor_id)
  );
drop policy if exists products_vendor_update on public.products;
create policy products_vendor_update on public.products
  for update to authenticated
  using (vendor_id = (select auth.uid()) and public.vendor_can_publish(vendor_id))
  with check (vendor_id = (select auth.uid()) and public.vendor_can_publish(vendor_id));
drop policy if exists products_vendor_delete on public.products;
create policy products_vendor_delete on public.products
  for delete to authenticated
  using (vendor_id = (select auth.uid()) and public.vendor_can_publish(vendor_id));

drop policy if exists orders_participant_read on public.orders;
create policy orders_participant_read on public.orders
  for select to authenticated
  using (public.is_order_participant(id) or public.is_admin());

drop policy if exists messages_participant_read on public.messages;
create policy messages_participant_read on public.messages
  for select to authenticated
  using (public.is_order_participant(order_id) or public.is_admin());
drop policy if exists messages_participant_insert on public.messages;
create policy messages_participant_insert on public.messages
  for insert to authenticated
  with check (
    sender_id = (select auth.uid())
    and sys = false
    and archived_at is null
    and public.is_order_participant(order_id)
    and exists (select 1 from public.orders o where o.id = order_id and o.archived_at is null)
    and (photo_path is null or (
      split_part(photo_path, '/', 1) = (select auth.uid())::text
      and split_part(photo_path, '/', 2) = order_id::text
    ))
  );

drop policy if exists support_select_own_or_admin on public.support_messages;
create policy support_select_own_or_admin on public.support_messages
  for select to authenticated
  using (user_id = (select auth.uid()) or public.is_admin());
drop policy if exists support_insert_own_or_admin on public.support_messages;
create policy support_insert_own_or_admin on public.support_messages
  for insert to authenticated
  with check (
    sender_id = (select auth.uid()) and archived_at is null
    and (user_id = (select auth.uid()) or public.is_admin())
  );

drop policy if exists notifications_read_own on public.notifications;
create policy notifications_read_own on public.notifications
  for select to authenticated using (user_id = (select auth.uid()) or public.is_admin());

revoke all on public.profiles, public.products, public.orders, public.messages,
  public.support_messages, public.notifications from anon, authenticated;
grant select (id) on public.profiles to authenticated;
revoke update (approved) on public.profiles from authenticated;
grant update (name, phone, email, biz, addr, photo, lat, lng,
  pos_accuracy, pos_updated_at, notify_whatsapp, notify_sms)
  on public.profiles to authenticated;
grant select on public.products to anon, authenticated;
grant insert (vendor_id, vendor_name, name, price, qty, descr, cat, img, sizes)
  on public.products to authenticated;
grant update (qty) on public.products to authenticated;
grant delete on public.products to authenticated;
grant select on public.orders, public.messages, public.support_messages,
  public.notifications to authenticated;
grant insert (order_id, sender_id, body, photo_path) on public.messages to authenticated;
grant insert (user_id, sender_id, body) on public.support_messages to authenticated;
grant select on public.couriers to authenticated;

revoke all on function public.is_admin() from public, anon, authenticated;
revoke all on function public.is_order_participant(uuid) from public, anon, authenticated;
revoke all on function public.vendor_can_publish(uuid) from public, anon, authenticated;
revoke all on function public.create_profile_for_new_user() from public, anon, authenticated;
revoke all on function public.protect_profile_fields() from public, anon, authenticated;
revoke all on function public.my_account_is_active() from public, anon, authenticated;
revoke all on function public.can_view_profile_location(uuid) from public, anon, authenticated;
revoke all on function public.list_visible_profiles() from public, anon, authenticated;
revoke all on function public.update_order_status(uuid, text, uuid) from public, anon, authenticated;
revoke all on function public.place_order(jsonb, text) from public, anon, authenticated;
revoke all on function public.update_order_items(uuid, jsonb) from public, anon, authenticated;
revoke all on function public.deactivate_my_account() from public, anon, authenticated;
revoke all on function public.admin_set_profile_approved(uuid, boolean) from public, anon, authenticated;
revoke all on function public.admin_archive_order(uuid) from public, anon, authenticated;
revoke all on function public.admin_archive_message(uuid) from public, anon, authenticated;
revoke all on function public.admin_archive_support_message(uuid) from public, anon, authenticated;
revoke all on function public.admin_restore_order(uuid) from public, anon, authenticated;
revoke all on function public.admin_restore_message(uuid) from public, anon, authenticated;
revoke all on function public.admin_restore_support_message(uuid) from public, anon, authenticated;
revoke all on function public.purge_expired_archives() from public, anon, authenticated;

grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_order_participant(uuid) to authenticated;
grant execute on function public.vendor_can_publish(uuid) to anon, authenticated;
grant execute on function public.my_account_is_active() to authenticated;
grant execute on function public.list_visible_profiles() to authenticated;
grant execute on function public.update_order_status(uuid, text, uuid) to authenticated;
grant execute on function public.place_order(jsonb, text) to authenticated;
grant execute on function public.update_order_items(uuid, jsonb) to authenticated;
grant execute on function public.deactivate_my_account() to authenticated;
grant execute on function public.admin_set_profile_approved(uuid, boolean) to authenticated;
grant execute on function public.admin_archive_order(uuid) to authenticated;
grant execute on function public.admin_archive_message(uuid) to authenticated;
grant execute on function public.admin_archive_support_message(uuid) to authenticated;
grant execute on function public.admin_restore_order(uuid) to authenticated;
grant execute on function public.admin_restore_message(uuid) to authenticated;
grant execute on function public.admin_restore_support_message(uuid) to authenticated;
grant execute on function public.purge_expired_archives() to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('message-photos', 'message-photos', false, 52428800,
  array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('product-images', 'product-images', true, 10485760,
  array['image/jpeg'])
on conflict (id) do update set
  public = true,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists product_images_public_read on storage.objects;
create policy product_images_public_read on storage.objects
  for select to anon, authenticated using (bucket_id = 'product-images');
drop policy if exists product_images_vendor_insert on storage.objects;
create policy product_images_vendor_insert on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'product-images'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and public.vendor_can_publish((select auth.uid()))
  );
drop policy if exists product_images_vendor_delete on storage.objects;
create policy product_images_vendor_delete on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'product-images'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and public.vendor_can_publish((select auth.uid()))
  );

drop policy if exists message_photos_read on storage.objects;
create policy message_photos_read on storage.objects
  for select to authenticated
  using (
    bucket_id = 'message-photos'
    and (public.is_admin() or public.is_order_participant(((storage.foldername(name))[2])::uuid))
  );
drop policy if exists message_photos_insert on storage.objects;
create policy message_photos_insert on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'message-photos'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and public.is_order_participant(((storage.foldername(name))[2])::uuid)
  );
drop policy if exists message_photos_delete on storage.objects;
create policy message_photos_delete on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'message-photos'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and public.is_order_participant(((storage.foldername(name))[2])::uuid)
  );

do $$
declare table_name text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach table_name in array array['products', 'orders', 'messages', 'notifications'] loop
      if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime'
          and schemaname = 'public' and tablename = table_name
      ) then
        execute format('alter publication supabase_realtime add table public.%I', table_name);
      end if;
    end loop;
  end if;
end;
$$;

notify pgrst, 'reload schema';
