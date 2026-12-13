-- Repair order status RPC and private order-message photo storage.
-- Run in Supabase Dashboard > SQL Editor, then reload the app.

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
  target_order public.orders%rowtype;
  actor_role text;
  actor_approved boolean;
begin
  select * into target_order
  from public.orders
  where id = target_order_id
  for update;
  if not found then raise exception 'Order not found'; end if;

  select role, approved into actor_role, actor_approved
  from public.profiles
  where id = (select auth.uid()) and active;

  if actor_role = 'vendor' and target_order.vendor_id = (select auth.uid()) then
    if not actor_approved then raise exception 'Vendor account is not approved'; end if;
    if target_order.status = 'nouvo' and new_status in ('valide', 'anile') then
      update public.orders set status = new_status where id = target_order_id;
    elsif target_order.status = 'peye_kliyan' and new_status = 'peye' then
      update public.orders set status = new_status where id = target_order_id;
    elsif target_order.status = 'peye' and new_status = 'livrezon' then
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
  elsif actor_role = 'client'
      and target_order.client_id = (select auth.uid())
      and target_order.status = 'valide'
      and new_status = 'peye_kliyan'
      and target_courier_id is null then
    update public.orders set status = new_status where id = target_order_id;
  elsif actor_role = 'courier'
      and target_order.courier_id = (select auth.uid())
      and target_order.status = 'livrezon'
      and new_status = 'livre'
      and target_courier_id is null then
    update public.orders set status = new_status where id = target_order_id;
  else
    raise exception 'Not authorized for this status transition';
  end if;
end;
$$;

revoke all on function public.update_order_status(uuid, text, uuid)
  from public, anon, authenticated;
grant execute on function public.update_order_status(uuid, text, uuid)
  to authenticated;

alter table public.messages enable row level security;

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
    and exists (
      select 1 from public.orders o
      where o.id = order_id and o.archived_at is null
    )
    and (photo_path is null or (
      split_part(photo_path, '/', 1) = (select auth.uid())::text
      and split_part(photo_path, '/', 2) = order_id::text
    ))
  );

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'message-photos',
  'message-photos',
  false,
  52428800,
  array['image/jpeg', 'image/png', 'image/webp']
)
on conflict (id) do update set
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists message_photos_read on storage.objects;
create policy message_photos_read on storage.objects
  for select to authenticated
  using (
    bucket_id = 'message-photos'
    and (
      public.is_admin()
      or (
        exists (
          select 1 from public.profiles p
          where p.id = (select auth.uid()) and p.active
        )
        and exists (
          select 1 from public.orders o
          where o.id::text = (storage.foldername(name))[2]
            and (o.client_id = (select auth.uid())
              or o.vendor_id = (select auth.uid())
              or o.courier_id = (select auth.uid()))
        )
      )
    )
  );

drop policy if exists message_photos_insert on storage.objects;
create policy message_photos_insert on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'message-photos'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (
      select 1 from public.profiles p
      where p.id = (select auth.uid()) and p.active
    )
    and exists (
      select 1 from public.orders o
      where o.id::text = (storage.foldername(name))[2]
        and o.archived_at is null
        and (o.client_id = (select auth.uid())
          or o.vendor_id = (select auth.uid())
          or o.courier_id = (select auth.uid()))
    )
  );

drop policy if exists message_photos_delete on storage.objects;
create policy message_photos_delete on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'message-photos'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (
      select 1 from public.profiles p
      where p.id = (select auth.uid()) and p.active
    )
    and exists (
      select 1 from public.orders o
      where o.id::text = (storage.foldername(name))[2]
        and (o.client_id = (select auth.uid())
          or o.vendor_id = (select auth.uid())
          or o.courier_id = (select auth.uid()))
    )
  );

grant select on public.orders, public.messages to authenticated;
grant insert (order_id, sender_id, body, photo_path)
  on public.messages to authenticated;

notify pgrst, 'reload schema';
