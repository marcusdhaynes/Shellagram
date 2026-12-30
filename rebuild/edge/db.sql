-- Somniel one-QR assertion exchange: replay store + identity lookup.
-- Service-role only; RLS on with no policies, RPCs revoked from
-- anon/authenticated/public.

create table if not exists public.somniel_one_qr_used_jti (
  jti_hash text primary key,
  expires timestamptz not null
);
alter table public.somniel_one_qr_used_jti enable row level security;
revoke all on public.somniel_one_qr_used_jti from anon, authenticated, public;

create or replace function public.somniel_one_qr_consume_jti(p_jti_hash text, p_expires timestamptz)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare inserted boolean;
begin
  if p_jti_hash !~ '^[0-9a-f]{64}$' or p_expires <= now() or p_expires > now() + interval '5 minutes' then
    return false;
  end if;
  delete from public.somniel_one_qr_used_jti where expires <= now();
  insert into public.somniel_one_qr_used_jti (jti_hash, expires)
  values (p_jti_hash, p_expires)
  on conflict (jti_hash) do nothing
  returning true into inserted;
  return coalesce(inserted, false);
end;
$$;

create or replace function public.somniel_one_qr_find_user(p_telegram_id text)
returns table (user_id uuid, email text)
language sql
security definer
set search_path = public
as $$
  select u.id, u.email
  from auth.identities i
  join auth.users u on u.id = i.user_id
  where i.provider = 'custom:telegram'
    and p_telegram_id ~ '^[1-9][0-9]{0,23}$'
    and i.identity_data -> 'custom_claims' ->> 'id' = p_telegram_id
  limit 2;
$$;

revoke all on function public.somniel_one_qr_consume_jti(text, timestamptz) from anon, authenticated, public;
revoke all on function public.somniel_one_qr_find_user(text) from anon, authenticated, public;
grant execute on function public.somniel_one_qr_consume_jti(text, timestamptz) to service_role;
grant execute on function public.somniel_one_qr_find_user(text) to service_role;
