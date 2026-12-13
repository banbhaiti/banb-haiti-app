-- Limit precise GPS visibility to admins and participants in active orders.
-- Run in Supabase Dashboard > SQL Editor.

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

revoke all on function public.can_view_profile_location(uuid) from public, anon, authenticated;
revoke all on function public.list_visible_profiles() from public, anon, authenticated;
grant execute on function public.list_visible_profiles() to authenticated;

notify pgrst, 'reload schema';
