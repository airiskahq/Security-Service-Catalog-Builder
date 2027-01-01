-- Security Service Catalog Builder — Wave 3 auth, invite, and rate-limit hardening.
-- Apply after 0022_wave2_security_hardening.sql. This file has no credentials.
-- Idempotent. Touches only Security Service Catalog Builder objects in public.
-- Safe on a fresh CI database, on re-apply, and on a live production database.
-- Does not drop tables or columns, and does not delete catalog rows.
-- Reads auth.users.email_confirmed_at; it does not alter the auth schema.

-- ---------------------------------------------------------------------------
-- SSCB-10: mailbox confirmation helper
-- ---------------------------------------------------------------------------

create or replace function public.account_email_confirmed()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from auth.users
    where id = auth.uid()
      and email_confirmed_at is not null
  );
$$;

revoke all on function public.account_email_confirmed() from public, anon;
grant execute on function public.account_email_confirmed() to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-31/46: rate-limit function is server-only; add callback buckets
-- ---------------------------------------------------------------------------

create or replace function public.enforce_rate_limit(p_action text, p_bucket text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_limit integer;
  v_window interval;
  v_count integer;
  v_bucket text;
begin
  if p_action in ('invite_send', 'invite_accept', 'finish_account', 'provision_tenant') then
    if auth.uid() is not null then
      v_bucket := encode(digest(convert_to(auth.uid()::text, 'UTF8'), 'sha256'), 'hex');
    else
      v_bucket := lower(trim(coalesce(p_bucket, '')));
      if v_bucket !~ '^[a-f0-9]{64}$' then
        raise exception 'Authentication required';
      end if;
    end if;
  else
    v_bucket := lower(trim(coalesce(p_bucket, '')));
    if v_bucket !~ '^[a-f0-9]{64}$' then
      raise exception 'rate limit bucket is invalid';
    end if;
  end if;

  case p_action
    when 'sign_in_email' then
      v_limit := 5; v_window := interval '15 minutes';
    when 'sign_in_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'magic_link_email' then
      v_limit := 5; v_window := interval '15 minutes';
    when 'magic_link_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'sign_up_email' then
      v_limit := 5; v_window := interval '15 minutes';
    when 'sign_up_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'password_reset_email' then
      v_limit := 5; v_window := interval '15 minutes';
    when 'password_reset_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'callback_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'callback_token' then
      v_limit := 10; v_window := interval '15 minutes';
    when 'invite_send' then
      v_limit := 20; v_window := interval '1 hour';
    when 'invite_accept' then
      v_limit := 10; v_window := interval '15 minutes';
    when 'invite_accept_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'finish_account' then
      v_limit := 10; v_window := interval '15 minutes';
    when 'finish_account_ip' then
      v_limit := 20; v_window := interval '15 minutes';
    when 'provision_tenant' then
      v_limit := 10; v_window := interval '1 hour';
    else
      raise exception 'unknown rate limit action';
  end case;

  perform pg_advisory_xact_lock(hashtext(p_action || ':' || v_bucket));

  delete from public.rate_limits
  where created_at < now() - interval '2 hours';

  select count(*) into v_count
  from public.rate_limits
  where action = p_action
    and bucket = v_bucket
    and created_at > now() - v_window;

  if v_count >= v_limit then
    raise exception 'rate_limited';
  end if;

  insert into public.rate_limits (action, bucket) values (p_action, v_bucket);
end;
$$;

revoke all on function public.enforce_rate_limit(text, text) from public, anon, authenticated;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant execute on function public.enforce_rate_limit(text, text) to service_role;
  end if;
end $$;

-- ---------------------------------------------------------------------------
-- SSCB-09: invites are accepted only through accept_invitation
-- ---------------------------------------------------------------------------

create or replace function public.ensure_practitioner_access()
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_email text;
  v_existing uuid;
  v_slug text;
  v_first text;
  v_name text := 'My workspace';
begin
  if v_uid is null then
    raise exception 'Authentication required';
  end if;
  if not public.account_is_active() then
    raise exception 'This account is deactivated';
  end if;

  perform pg_advisory_xact_lock(481001);

  select lower(email) into v_email from auth.users where id = v_uid;
  if v_email is null or length(trim(v_email)) = 0 then
    raise exception 'Authentication required';
  end if;

  select tenant_id into v_existing
  from public.tenant_members
  where user_id = v_uid
  order by created_at
  limit 1;

  if v_existing is not null then
    return v_existing;
  end if;

  if exists (select 1 from public.tenant_members) then
    raise exception 'No workspace membership for this account. An Admin must invite you.';
  end if;

  select regexp_replace(btrim(first_name), '[[:space:]]+', ' ', 'g')
  into v_first
  from public.user_profiles
  where user_id = v_uid;

  if v_first is not null
     and char_length(v_first) >= 1
     and v_first !~ '[[:cntrl:]]'
     and char_length(v_first || '''s workspace') <= 80 then
    v_name := v_first || '''s workspace';
  end if;

  v_slug := 'starter-workspace';
  if exists (select 1 from public.tenants where slug = v_slug) then
    v_slug := 'starter-workspace-' || substr(replace(v_uid::text, '-', ''), 1, 8);
  end if;

  return public.provision_tenant_internal(v_name, v_slug, v_uid, 'tenant_admin');
end;
$$;

revoke all on function public.ensure_practitioner_access() from public, anon;
grant execute on function public.ensure_practitioner_access() to authenticated;

create or replace function public.accept_invitation(p_token text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_row public.workspace_invitations%rowtype;
  v_member uuid;
  v_inserted boolean := false;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  perform public.enforce_rate_limit('invite_accept', null);
  if not public.account_is_active() then
    raise exception 'This account is deactivated';
  end if;
  if not public.account_email_confirmed() then
    raise exception 'Confirm your email before accepting this invite.';
  end if;
  select lower(email) into v_email from auth.users where id = auth.uid();
  select * into v_row
  from public.workspace_invitations
  where token = p_token
  for update;
  if v_row.id is null or v_row.email <> v_email then
    raise exception 'This invite is for a different email address.';
  end if;
  if v_row.accepted_at is not null then
    raise exception 'This invite was already accepted.';
  end if;
  if v_row.cancelled_at is not null then
    raise exception 'This invite was cancelled.';
  end if;
  if v_row.expires_at is not null and v_row.expires_at <= now() then
    raise exception 'This invite has expired.';
  end if;
  if not public.invite_issuer_can_grant(v_row.tenant_id, v_row.invited_by, v_row.becomes_owner) then
    raise exception 'This invite is no longer valid.';
  end if;

  insert into public.tenant_members (tenant_id, user_id, role)
  values (v_row.tenant_id, auth.uid(), v_row.role)
  on conflict (tenant_id, user_id) do update set role = excluded.role
  returning id into v_member;
  v_inserted := true;

  if v_row.becomes_owner then
    perform public.claim_workspace_owner(v_row.tenant_id, auth.uid());
  end if;

  update public.workspace_invitations
  set accepted_at = now(),
      token = public.new_invite_token()
  where id = v_row.id
    and accepted_at is null
    and cancelled_at is null;

  if v_inserted then
    perform public.record_audit(
      v_row.tenant_id,
      'tenant_members',
      v_member,
      'insert',
      null,
      jsonb_build_object(
        'user_id', auth.uid(),
        'email', v_email,
        'role', v_row.role,
        'accepted_invite', true,
        'becomes_owner', v_row.becomes_owner
      )
    );
  end if;

  return v_row.tenant_id;
end;
$$;

revoke all on function public.accept_invitation(text) from public, anon;
grant execute on function public.accept_invitation(text) to authenticated;

create or replace function public.preview_invitation(p_token text)
returns table (
  email text,
  role text,
  workspace_name text,
  expires_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_row public.workspace_invitations%rowtype;
  v_name text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.account_is_active() then
    raise exception 'This account is deactivated';
  end if;
  if not public.account_email_confirmed() then
    raise exception 'Confirm your email before accepting this invite.';
  end if;
  select lower(u.email) into v_email from auth.users u where u.id = auth.uid();
  select * into v_row from public.workspace_invitations wi where wi.token = p_token;
  if v_row.id is null or v_row.email <> v_email then
    raise exception 'This invite is for a different email address.';
  end if;
  if v_row.accepted_at is not null then
    raise exception 'This invite was already accepted.';
  end if;
  if v_row.cancelled_at is not null then
    raise exception 'This invite was cancelled.';
  end if;
  if v_row.expires_at is not null and v_row.expires_at <= now() then
    raise exception 'This invite has expired.';
  end if;
  select t.name into v_name from public.tenants t where t.id = v_row.tenant_id;
  email := v_row.email;
  role := v_row.role;
  workspace_name := v_name;
  expires_at := v_row.expires_at;
  return next;
end;
$$;

revoke all on function public.preview_invitation(text) from public, anon;
grant execute on function public.preview_invitation(text) to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-10: existing accounts join only through a token invitation
-- ---------------------------------------------------------------------------

create or replace function public.add_tenant_member(p_tenant uuid, p_email text, p_role text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
  v_user uuid;
  v_id uuid;
  v_token text;
  v_name text;
  v_existing_id uuid;
  v_old_role text;
  v_pending public.workspace_invitations%rowtype;
  v_owner uuid;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can invite members';
  end if;
  perform public.enforce_rate_limit('invite_send', null);
  if v_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' or length(v_email) > 320 then
    raise exception 'Enter a valid email address';
  end if;
  if p_role not in ('tenant_admin', 'editor', 'viewer', 'service_manager', 'platform_owner') then
    raise exception 'Unknown role';
  end if;
  if p_role = 'platform_owner' and not public.is_platform_owner() then
    raise exception 'Only a platform owner can grant platform owner';
  end if;

  select name, owner_user_id into v_name, v_owner
  from public.tenants
  where id = p_tenant
  for update;
  select id into v_user from auth.users where lower(email) = v_email;

  select * into v_pending
  from public.workspace_invitations
  where tenant_id = p_tenant
    and email = v_email
    and accepted_at is null
    and cancelled_at is null
  for update;

  if v_pending.id is not null and v_pending.becomes_owner and not public.can_manage_site() then
    raise exception 'A pending ownership invite can only be changed by a platform owner';
  end if;

  if v_user is not null then
    select id, role into v_existing_id, v_old_role
    from public.tenant_members
    where tenant_id = p_tenant and user_id = v_user;

    if v_existing_id is not null then
      if (v_old_role = 'platform_owner' or p_role = 'platform_owner') and not public.is_platform_owner() then
        raise exception 'Only a platform owner can grant platform owner';
      end if;
      if v_owner is not distinct from v_user and p_role not in ('tenant_admin', 'platform_owner') then
        raise exception 'Transfer ownership before changing the owner role';
      end if;
      perform public.assert_admin_remains(p_tenant, v_user, p_role);

      insert into public.tenant_members (tenant_id, user_id, role)
      values (p_tenant, v_user, p_role)
      on conflict (tenant_id, user_id) do update set role = excluded.role
      returning id into v_id;

      if v_pending.id is not null then
        update public.workspace_invitations
        set accepted_at = now(),
            token = public.new_invite_token()
        where id = v_pending.id
          and accepted_at is null
          and cancelled_at is null;
        if v_pending.becomes_owner then
          perform public.claim_workspace_owner(p_tenant, v_user);
        end if;
      end if;

      if v_old_role is distinct from p_role then
        perform public.record_audit(
          p_tenant,
          'tenant_members',
          v_id,
          'update',
          jsonb_build_object('user_id', v_user, 'email', v_email, 'role', v_old_role),
          jsonb_build_object('user_id', v_user, 'email', v_email, 'role', p_role)
        );
      end if;

      return jsonb_build_object(
        'status', 'member',
        'id', v_id,
        'email', v_email,
        'role', p_role,
        'workspace_name', v_name
      );
    end if;
  end if;

  if v_user is null and p_role = 'platform_owner' then
    raise exception 'That person needs an account before they can be a platform owner.';
  end if;
  if v_pending.id is not null and v_pending.becomes_owner then
    raise exception 'A pending ownership invite can only be changed by a platform owner';
  end if;
  v_existing_id := v_pending.id;
  v_old_role := v_pending.role;
  v_token := public.new_invite_token();
  insert into public.workspace_invitations (
    tenant_id, email, role, invited_by, expires_at, token, cancelled_at, sent_at, becomes_owner
  )
  values (p_tenant, v_email, p_role, auth.uid(), now() + interval '7 days', v_token, null, null, false)
  on conflict (tenant_id, email) where accepted_at is null and cancelled_at is null
  do update set
    role = excluded.role,
    invited_by = excluded.invited_by,
    created_at = now(),
    expires_at = excluded.expires_at,
    token = excluded.token,
    sent_at = null,
    becomes_owner = false
  returning id, token into v_id, v_token;
  perform public.record_audit(
    p_tenant,
    'workspace_invitations',
    v_id,
    case when v_existing_id is null then 'insert' else 'update' end,
    case
      when v_existing_id is null then null
      else jsonb_build_object('email', v_email, 'role', v_old_role, 'becomes_owner', false)
    end,
    jsonb_build_object('email', v_email, 'role', p_role, 'becomes_owner', false)
  );
  return jsonb_build_object(
    'status', 'invited',
    'id', v_id,
    'token', v_token,
    'email', v_email,
    'role', p_role,
    'workspace_name', v_name
  );
end;
$$;

revoke all on function public.add_tenant_member(uuid, text, text) from public, anon;
grant execute on function public.add_tenant_member(uuid, text, text) to authenticated;
