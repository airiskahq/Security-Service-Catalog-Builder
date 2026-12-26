-- Security Service Catalog Builder — Wave 2 invite, tenant, and deactivation hardening.
-- Apply after 0021_physical_security_category.sql. This file has no credentials.
-- Idempotent. Touches only Security Service Catalog Builder objects in public.
-- Safe on a fresh CI database and on a live database where preview_invitation
-- already exists even if 0019 is missing from migration history.
-- Does not drop tables or columns, and does not delete catalog rows.
-- Invalid logo_url values and cross-workspace default export profile pointers
-- are cleared so the new checks can be applied.

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

create or replace function public.account_user_is_active(p_user uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select p_user is not null
    and not exists (
      select 1
      from public.account_status
      where user_id = p_user
        and deactivated_at is not null
    );
$$;

create or replace function public.invite_issuer_can_grant(
  p_tenant uuid,
  p_invited_by uuid,
  p_becomes_owner boolean
)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select public.account_user_is_active(p_invited_by)
    and (
      case
        when coalesce(p_becomes_owner, false) then
          exists (
            select 1
            from public.tenant_members
            where user_id = p_invited_by
              and role = 'platform_owner'
          )
        else
          exists (
            select 1
            from public.tenant_members
            where user_id = p_invited_by
              and (
                role = 'platform_owner'
                or (tenant_id = p_tenant and role = 'tenant_admin')
              )
          )
      end
    );
$$;

create or replace function public.lock_platform_owners()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  perform pg_advisory_xact_lock(481002);
  perform 1
  from public.tenant_members
  where role = 'platform_owner'
  for update;
end;
$$;

create or replace function public.logo_url_is_valid(p_url text)
returns boolean
language sql
immutable
set search_path = public
as $$
  select p_url is null
    or (
      char_length(p_url) <= 2000
      and p_url ~ '^https://[^[:space:]]+$'
    )
    or (
      char_length(p_url) <= 2000
      and p_url ~ '^http://[^[:space:]]+$'
    )
    or (
      char_length(p_url) <= 130000
      and p_url like 'data:image/%'
    );
$$;

create or replace function public.pin_row_tenant_id()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.tenant_id is distinct from old.tenant_id then
    raise exception 'Rows stay in their workspace';
  end if;
  return new;
end;
$$;

create or replace function public.enforce_default_export_profile_tenant()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.default_export_profile_id is not null and not exists (
    select 1
    from public.export_profiles
    where id = new.default_export_profile_id
      and tenant_id = new.id
  ) then
    raise exception 'That export profile is not in this workspace';
  end if;
  return new;
end;
$$;

create or replace function public.protect_tenant_columns()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if current_user = 'authenticated' then
    if new.id is distinct from old.id
       or new.slug is distinct from old.slug
       or new.owner_user_id is distinct from old.owner_user_id
       or new.is_active is distinct from old.is_active
       or new.created_at is distinct from old.created_at then
      raise exception 'That workspace field can only be changed through a workspace action';
    end if;
  end if;
  return new;
end;
$$;

revoke all on function public.account_user_is_active(uuid) from public, anon, authenticated;
revoke all on function public.invite_issuer_can_grant(uuid, uuid, boolean) from public, anon, authenticated;
revoke all on function public.lock_platform_owners() from public, anon, authenticated;
revoke all on function public.logo_url_is_valid(text) from public, anon, authenticated;
revoke all on function public.pin_row_tenant_id() from public, anon, authenticated;
revoke all on function public.enforce_default_export_profile_tenant() from public, anon, authenticated;
revoke all on function public.protect_tenant_columns() from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-24/25/26/28/29/30 and DB side of 11/12/14/15/21: pin tenant_id
-- ---------------------------------------------------------------------------

drop trigger if exists trg_pin_tenant_id on public.services;
create trigger trg_pin_tenant_id
  before update on public.services
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.artifacts;
create trigger trg_pin_tenant_id
  before update on public.artifacts
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.artifact_service_links;
create trigger trg_pin_tenant_id
  before update on public.artifact_service_links
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.service_outcome_mappings;
create trigger trg_pin_tenant_id
  before update on public.service_outcome_mappings
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.field_definitions;
create trigger trg_pin_tenant_id
  before update on public.field_definitions
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.lookup_options;
create trigger trg_pin_tenant_id
  before update on public.lookup_options
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.service_owners;
create trigger trg_pin_tenant_id
  before update on public.service_owners
  for each row execute function public.pin_row_tenant_id();

drop trigger if exists trg_pin_tenant_id on public.export_profiles;
create trigger trg_pin_tenant_id
  before update on public.export_profiles
  for each row execute function public.pin_row_tenant_id();

-- ---------------------------------------------------------------------------
-- SSCB-22/23/50/57: tenants protection, logo check, default profile scope
-- ---------------------------------------------------------------------------

update public.tenants
set logo_url = null
where logo_url is not null
  and not public.logo_url_is_valid(logo_url);

alter table public.tenants
  drop constraint if exists tenants_logo_url_check;

alter table public.tenants
  add constraint tenants_logo_url_check
  check (public.logo_url_is_valid(logo_url));

update public.tenants t
set default_export_profile_id = null
where t.default_export_profile_id is not null
  and not exists (
    select 1
    from public.export_profiles p
    where p.id = t.default_export_profile_id
      and p.tenant_id = t.id
  );

drop trigger if exists trg_tenants_default_profile on public.tenants;
create trigger trg_tenants_default_profile
  before insert or update on public.tenants
  for each row execute function public.enforce_default_export_profile_tenant();

drop trigger if exists trg_tenants_protect_columns on public.tenants;
create trigger trg_tenants_protect_columns
  before update on public.tenants
  for each row execute function public.protect_tenant_columns();

drop policy if exists tenants_update on public.tenants;
create policy tenants_update on public.tenants
  for update to authenticated
  using (public.can_admin_tenant(id))
  with check (public.can_admin_tenant(id));

revoke insert, update, delete on table public.tenants from authenticated;
grant select on table public.tenants to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-01/08/52/56/64: deactivation on profiles, frameworks, preview
-- ---------------------------------------------------------------------------

drop policy if exists user_profiles_select on public.user_profiles;
create policy user_profiles_select on public.user_profiles
  for select to authenticated
  using (user_id = auth.uid() and public.account_is_active());

drop policy if exists user_profiles_insert on public.user_profiles;
create policy user_profiles_insert on public.user_profiles
  for insert to authenticated
  with check (user_id = auth.uid() and public.account_is_active());

drop policy if exists user_profiles_update on public.user_profiles;
create policy user_profiles_update on public.user_profiles
  for update to authenticated
  using (user_id = auth.uid() and public.account_is_active())
  with check (user_id = auth.uid() and public.account_is_active());

drop policy if exists frameworks_select on public.frameworks;
create policy frameworks_select on public.frameworks
  for select to authenticated
  using (is_active and public.account_is_active());

drop policy if exists framework_elements_select on public.framework_elements;
create policy framework_elements_select on public.framework_elements
  for select to authenticated
  using (
    public.account_is_active()
    and (
      (
        tenant_id is null
        and exists (
          select 1 from public.frameworks
          where frameworks.id = framework_elements.framework_id
            and frameworks.is_active
        )
      )
      or (tenant_id is not null and public.can_access_tenant(tenant_id))
    )
  );

revoke all on function public.account_is_active() from public, anon;
grant execute on function public.account_is_active() to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-32/33: hide invitation audit rows from non-admins
-- ---------------------------------------------------------------------------

drop policy if exists audit_select on public.audit_log;
create policy audit_select on public.audit_log
  for select to authenticated
  using (
    (tenant_id is null and public.can_manage_site())
    or (
      tenant_id is not null
      and public.can_access_tenant(tenant_id)
      and (
        table_name is distinct from 'workspace_invitations'
        or public.can_admin_tenant(tenant_id)
      )
    )
  );

-- ---------------------------------------------------------------------------
-- SSCB-69: framework element writes stay on the import RPC
-- ---------------------------------------------------------------------------

revoke insert, update, delete on table public.framework_elements from authenticated;
grant select on table public.framework_elements to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-49/53/54: stop trusting client-supplied created_by
-- ---------------------------------------------------------------------------

create or replace function public.apply_service_computeds()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.current_maturity_cmmi is not null and new.target_maturity_cmmi is not null then
    new.maturity_gap := (new.target_maturity_cmmi - new.current_maturity_cmmi)::smallint;
  else
    new.maturity_gap := null;
  end if;

  if new.last_reviewed_date is null or new.review_cadence is null or new.review_cadence = 'on_change' then
    new.next_review_date := null;
  elsif new.review_cadence = 'monthly' then
    new.next_review_date := (new.last_reviewed_date + interval '1 month')::date;
  elsif new.review_cadence = 'quarterly' then
    new.next_review_date := (new.last_reviewed_date + interval '3 months')::date;
  elsif new.review_cadence = 'semi_annual' then
    new.next_review_date := (new.last_reviewed_date + interval '6 months')::date;
  elsif new.review_cadence = 'annual' then
    new.next_review_date := (new.last_reviewed_date + interval '1 year')::date;
  else
    new.next_review_date := null;
  end if;

  if tg_op = 'INSERT' then
    if auth.uid() is not null then
      new.created_by := auth.uid();
    end if;
  else
    new.created_by := old.created_by;
  end if;
  new.updated_by := coalesce(auth.uid(), new.updated_by);
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.apply_artifact_computeds()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.last_reviewed_date is null or new.review_cadence is null or new.review_cadence = 'on_change' then
    new.next_review_date := null;
  elsif new.review_cadence = 'monthly' then
    new.next_review_date := (new.last_reviewed_date + interval '1 month')::date;
  elsif new.review_cadence = 'quarterly' then
    new.next_review_date := (new.last_reviewed_date + interval '3 months')::date;
  elsif new.review_cadence = 'semi_annual' then
    new.next_review_date := (new.last_reviewed_date + interval '6 months')::date;
  elsif new.review_cadence = 'annual' then
    new.next_review_date := (new.last_reviewed_date + interval '1 year')::date;
  else
    new.next_review_date := null;
  end if;

  if tg_op = 'INSERT' then
    if auth.uid() is not null then
      new.created_by := auth.uid();
    end if;
  else
    new.created_by := old.created_by;
  end if;
  new.updated_by := coalesce(auth.uid(), new.updated_by);
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.enforce_outcome_mapping()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  v_tenant uuid;
  v_element_tenant uuid;
  v_type text;
begin
  if tg_op = 'UPDATE' and new.tenant_id is distinct from old.tenant_id then
    raise exception 'Rows stay in their workspace';
  end if;
  select tenant_id into v_tenant from public.services where id = new.service_id;
  if v_tenant is null then
    raise exception 'Outcome assessments belong to a service';
  end if;
  if v_tenant <> new.tenant_id then
    raise exception 'Outcome assessments stay in the service workspace';
  end if;
  select tenant_id, element_type into v_element_tenant, v_type
  from public.framework_elements
  where id = new.element_id;
  if v_type is distinct from 'subcategory' then
    raise exception 'Map a subcategory outcome';
  end if;
  if v_element_tenant is not null and v_element_tenant <> new.tenant_id then
    raise exception 'That outcome belongs to another workspace';
  end if;
  if new.coverage not in ('full', 'partial', 'none') then
    raise exception 'Coverage must be full, partial, or none';
  end if;
  new.updated_at := now();
  if tg_op = 'INSERT' then
    if auth.uid() is not null then
      new.created_by := auth.uid();
    end if;
  else
    new.created_by := old.created_by;
  end if;
  new.updated_by := coalesce(auth.uid(), new.updated_by);
  return new;
end;
$$;

create or replace function public.export_profile_one_default()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.is_default then
    update public.export_profiles
      set is_default = false
      where tenant_id = new.tenant_id
        and id <> new.id
        and is_default;
  end if;
  new.updated_at := now();
  if tg_op = 'INSERT' then
    if auth.uid() is not null then
      new.created_by := auth.uid();
    end if;
  else
    new.created_by := old.created_by;
  end if;
  new.updated_by := coalesce(auth.uid(), new.updated_by);
  return new;
end;
$$;

revoke all on function public.apply_service_computeds() from public, anon, authenticated;
revoke all on function public.apply_artifact_computeds() from public, anon, authenticated;
revoke all on function public.enforce_outcome_mapping() from public, anon, authenticated;
revoke all on function public.export_profile_one_default() from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-58: scope service_owner_unchanged to the caller's workspace
-- ---------------------------------------------------------------------------

create or replace function public.service_owner_unchanged(p_service uuid, p_owner uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.services
    where id = p_service
      and owner_id is not distinct from p_owner
      and public.can_access_tenant(tenant_id)
  );
$$;

revoke all on function public.service_owner_unchanged(uuid, uuid) from public, anon;
grant execute on function public.service_owner_unchanged(uuid, uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-51/55/59: cap imports and provision_tenant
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
    if auth.uid() is null then
      raise exception 'Authentication required';
    end if;
    v_bucket := encode(digest(convert_to(auth.uid()::text, 'UTF8'), 'sha256'), 'hex');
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
grant execute on function public.enforce_rate_limit(text, text) to anon, authenticated;

create or replace function public.provision_tenant(p_name text, p_slug text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.account_is_active() then
    raise exception 'This account is deactivated';
  end if;
  if not (
    public.is_platform_owner()
    or exists (
      select 1
      from public.tenant_members
      where user_id = auth.uid()
        and role = 'tenant_admin'
    )
  ) then
    raise exception 'Only an Admin can create a workspace';
  end if;
  perform public.enforce_rate_limit('provision_tenant', null);
  return public.provision_tenant_internal(p_name, p_slug, auth.uid(), 'tenant_admin');
end;
$$;

revoke all on function public.provision_tenant(text, text) from public, anon;
grant execute on function public.provision_tenant(text, text) to authenticated;

create or replace function public.import_lookup_options(
  p_tenant uuid,
  p_field_key text,
  p_rows jsonb
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_created integer := 0;
  v_updated integer := 0;
  v_row jsonb;
  v_code text;
  v_label text;
  v_description text;
  v_prefix text;
  v_existing uuid;
  v_max integer;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only a workspace admin can import dropdown options';
  end if;
  if p_field_key is null or length(trim(p_field_key)) = 0 then
    raise exception 'Choose a lookup group';
  end if;
  if jsonb_typeof(p_rows) <> 'array' then
    raise exception 'Import rows must be a list';
  end if;
  if jsonb_array_length(p_rows) > 5000 then
    raise exception 'Import at most 5000 lookup rows at a time';
  end if;

  select coalesce(max(sort_order), 0) into v_max
  from public.lookup_options
  where tenant_id = p_tenant and field_key = p_field_key;

  perform set_config('sscb.skip_audit', 'on', true);

  for v_row in select value from jsonb_array_elements(p_rows)
  loop
    v_code := lower(trim(coalesce(v_row->>'code', '')));
    v_label := trim(coalesce(v_row->>'label', ''));
    v_description := nullif(trim(coalesce(v_row->>'description', '')), '');
    v_prefix := nullif(upper(trim(coalesce(v_row->>'code_prefix', ''))), '');
    if v_label = '' or v_code !~ '^[a-z0-9_]+$' then
      continue;
    end if;
    if char_length(v_label) > 200 or char_length(coalesce(v_description, '')) > 2000 then
      raise exception 'A lookup label or description is too long';
    end if;

    select id into v_existing
    from public.lookup_options
    where tenant_id = p_tenant and field_key = p_field_key and code = v_code;

    if v_existing is null then
      v_max := v_max + 10;
      insert into public.lookup_options (
        tenant_id, field_key, code, label, description, code_prefix, sort_order, is_active
      ) values (
        p_tenant, p_field_key, v_code, v_label, v_description,
        case when p_field_key = 'category' then v_prefix else null end,
        v_max, true
      );
      v_created := v_created + 1;
    else
      update public.lookup_options
      set label = v_label,
          description = v_description,
          code_prefix = case when p_field_key = 'category' then v_prefix else code_prefix end,
          is_active = true,
          updated_at = now()
      where id = v_existing;
      v_updated := v_updated + 1;
    end if;
  end loop;

  perform set_config('sscb.skip_audit', 'off', true);

  if v_created + v_updated > 0 then
    select email into v_email from auth.users where id = auth.uid();
    insert into public.audit_log (
      tenant_id, actor_user_id, actor_label, table_name, row_id, action, after_data
    ) values (
      p_tenant,
      auth.uid(),
      coalesce(v_email, 'system'),
      'lookup_options',
      p_tenant,
      'insert',
      jsonb_build_object(
        'kind', 'lookup_import',
        'field_key', p_field_key,
        'created', v_created,
        'updated', v_updated
      )
    );
  end if;

  return jsonb_build_object('created', v_created, 'updated', v_updated);
end;
$$;

revoke all on function public.import_lookup_options(uuid, text, jsonb) from public, anon;
grant execute on function public.import_lookup_options(uuid, text, jsonb) to authenticated;

create or replace function public.import_service_owners(p_tenant uuid, p_rows jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row jsonb;
  v_id uuid;
  v_created integer := 0;
  v_updated integer := 0;
  v_first text;
  v_last text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can import owners';
  end if;
  if jsonb_typeof(p_rows) <> 'array' then
    raise exception 'Import rows must be a list';
  end if;
  if jsonb_array_length(p_rows) > 500 then
    raise exception 'Import at most 500 owners at a time';
  end if;
  for v_row in select value from jsonb_array_elements(p_rows) loop
    v_first := btrim(coalesce(v_row->>'first_name', ''));
    v_last := btrim(coalesce(v_row->>'last_name', ''));
    if public.split_person_name(v_last || ', ' || v_first)->>'ok' <> 'true' then
      raise exception 'A row could not be split into a first and last name';
    end if;
    select id into v_id
    from public.service_owners
    where tenant_id = p_tenant
      and lower(first_name) = lower(v_first)
      and lower(last_name) = lower(v_last)
      and lower(coalesce(email, '')) = coalesce(nullif(lower(btrim(coalesce(v_row->>'email', ''))), ''), '');
    perform public.upsert_service_owner(p_tenant, jsonb_build_object(
      'id', v_id,
      'first_name', v_first,
      'last_name', v_last,
      'email', nullif(btrim(coalesce(v_row->>'email', '')), ''),
      'title', v_row->>'title',
      'team_code', v_row->>'team_code',
      'user_id', v_row->>'user_id',
      'history_reason', 'import'
    ));
    if v_id is null then
      v_created := v_created + 1;
    else
      v_updated := v_updated + 1;
    end if;
  end loop;
  return jsonb_build_object('created', v_created, 'updated', v_updated);
end;
$$;

revoke all on function public.import_service_owners(uuid, jsonb) from public, anon;
grant execute on function public.import_service_owners(uuid, jsonb) to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-22/23: audited tenant setting RPCs
-- ---------------------------------------------------------------------------

create or replace function public.save_tenant_logo(p_tenant uuid, p_logo_url text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_logo text := nullif(btrim(coalesce(p_logo_url, '')), '');
  v_old text;
  v_email text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can change the workspace logo';
  end if;
  if not public.logo_url_is_valid(v_logo) then
    raise exception 'That logo cannot be used';
  end if;

  select logo_url into v_old from public.tenants where id = p_tenant;
  if not found then
    raise exception 'Choose a workspace.';
  end if;
  if v_old is not distinct from v_logo then
    return v_logo;
  end if;

  update public.tenants
  set logo_url = v_logo, updated_at = now()
  where id = p_tenant;

  perform public.record_audit(
    p_tenant,
    'tenants',
    p_tenant,
    'update',
    jsonb_build_object('logo_url', v_old),
    jsonb_build_object('logo_url', v_logo)
  );
  return v_logo;
end;
$$;

create or replace function public.save_tenant_code_mode(p_tenant uuid, p_mode text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can change the service ID style';
  end if;
  if p_mode not in ('sequential', 'category_prefix') then
    raise exception 'Unknown service ID style.';
  end if;

  select service_code_mode into v_old from public.tenants where id = p_tenant;
  if v_old is null then
    raise exception 'Choose a workspace.';
  end if;
  if v_old = p_mode then
    return v_old;
  end if;

  update public.tenants
  set service_code_mode = p_mode, updated_at = now()
  where id = p_tenant;

  perform public.record_audit(
    p_tenant,
    'tenants',
    p_tenant,
    'update',
    jsonb_build_object('service_code_mode', v_old),
    jsonb_build_object('service_code_mode', p_mode)
  );
  return p_mode;
end;
$$;

create or replace function public.save_catalog_columns(p_tenant uuid, p_keys jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old jsonb;
  v_next jsonb;
  v_key text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can change catalog columns';
  end if;
  if p_keys is null or jsonb_typeof(p_keys) <> 'array' then
    raise exception 'Those columns are not valid.';
  end if;
  if jsonb_array_length(p_keys) > 80 then
    raise exception 'Those columns are not valid.';
  end if;
  for v_key in select jsonb_array_elements_text(p_keys)
  loop
    if v_key is null or char_length(v_key) = 0 or char_length(v_key) > 80 then
      raise exception 'Those columns are not valid.';
    end if;
  end loop;
  v_next := jsonb_build_object('keys', p_keys);

  select catalog_columns into v_old from public.tenants where id = p_tenant;
  if not found then
    raise exception 'Choose a workspace.';
  end if;
  if v_old is not distinct from v_next then
    return v_next;
  end if;

  update public.tenants
  set catalog_columns = v_next, updated_at = now()
  where id = p_tenant;

  perform public.record_audit(
    p_tenant,
    'tenants',
    p_tenant,
    'update',
    jsonb_build_object('catalog_columns', v_old),
    jsonb_build_object('catalog_columns', v_next)
  );
  return v_next;
end;
$$;

revoke all on function public.save_tenant_logo(uuid, text) from public, anon;
grant execute on function public.save_tenant_logo(uuid, text) to authenticated;
revoke all on function public.save_tenant_code_mode(uuid, text) from public, anon;
grant execute on function public.save_tenant_code_mode(uuid, text) to authenticated;
revoke all on function public.save_catalog_columns(uuid, jsonb) from public, anon;
grant execute on function public.save_catalog_columns(uuid, jsonb) to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-71: lock the tenant row in ownership helpers
-- ---------------------------------------------------------------------------

create or replace function public.claim_workspace_owner(p_tenant uuid, p_user uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old uuid;
  v_name text;
  v_old_role text;
  v_old_member uuid;
  v_old_email text;
  v_new_role text;
  v_new_member uuid;
  v_new_email text;
begin
  select owner_user_id, name into v_old, v_name
  from public.tenants
  where id = p_tenant
  for update;
  if v_name is null then
    raise exception 'Choose a workspace.';
  end if;

  select m.id, m.role, u.email
  into v_new_member, v_new_role, v_new_email
  from public.tenant_members m
  join auth.users u on u.id = m.user_id
  where m.tenant_id = p_tenant and m.user_id = p_user;
  if v_new_member is null then
    raise exception 'That person is not a member of this workspace';
  end if;
  if v_old is not distinct from p_user then
    return;
  end if;

  if v_old is not null then
    select m.id, m.role, u.email
    into v_old_member, v_old_role, v_old_email
    from public.tenant_members m
    join auth.users u on u.id = m.user_id
    where m.tenant_id = p_tenant and m.user_id = v_old;
    if v_old_role is not null and v_old_role not in ('tenant_admin', 'platform_owner') then
      update public.tenant_members
      set role = 'tenant_admin'
      where id = v_old_member;
      perform public.record_audit(
        p_tenant,
        'tenant_members',
        v_old_member,
        'update',
        jsonb_build_object('user_id', v_old, 'email', v_old_email, 'role', v_old_role),
        jsonb_build_object('user_id', v_old, 'email', v_old_email, 'role', 'tenant_admin')
      );
      v_old_role := 'tenant_admin';
    end if;
  end if;

  if v_new_role not in ('tenant_admin', 'platform_owner') then
    update public.tenant_members
    set role = 'tenant_admin'
    where id = v_new_member;
    perform public.record_audit(
      p_tenant,
      'tenant_members',
      v_new_member,
      'update',
      jsonb_build_object('user_id', p_user, 'email', v_new_email, 'role', v_new_role),
      jsonb_build_object('user_id', p_user, 'email', v_new_email, 'role', 'tenant_admin')
    );
  end if;

  update public.tenants
  set owner_user_id = p_user, updated_at = now()
  where id = p_tenant;

  perform public.record_audit(
    p_tenant,
    'tenants',
    p_tenant,
    'update',
    jsonb_build_object('name', v_name, 'owner_user_id', v_old, 'owner_email', v_old_email),
    jsonb_build_object(
      'name', v_name,
      'owner_user_id', p_user,
      'owner_email', v_new_email,
      'previous_owner_role', coalesce(v_old_role, 'tenant_admin')
    )
  );
end;
$$;

revoke all on function public.claim_workspace_owner(uuid, uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-34/39/63: accept path rechecks issuer, locks invite, writes audit
-- Wave 3 email-match acceptance (SSCB-09) is intentionally unchanged.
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
  v_invite public.workspace_invitations%rowtype;
  v_member uuid;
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

  for v_invite in
    select *
    from public.workspace_invitations i
    where i.accepted_at is null
      and i.cancelled_at is null
      and (i.expires_at is null or i.expires_at > now())
      and i.email = v_email
    for update
  loop
    if not public.invite_issuer_can_grant(v_invite.tenant_id, v_invite.invited_by, v_invite.becomes_owner) then
      continue;
    end if;
    insert into public.tenant_members (tenant_id, user_id, role)
    values (v_invite.tenant_id, v_uid, v_invite.role)
    on conflict (tenant_id, user_id) do update set role = excluded.role
    returning id into v_member;
    if v_invite.becomes_owner then
      perform public.claim_workspace_owner(v_invite.tenant_id, v_uid);
    end if;
    update public.workspace_invitations
    set accepted_at = now(),
        token = public.new_invite_token()
    where id = v_invite.id
      and accepted_at is null
      and cancelled_at is null;
    perform public.record_audit(
      v_invite.tenant_id,
      'tenant_members',
      v_member,
      'insert',
      null,
      jsonb_build_object(
        'user_id', v_uid,
        'email', v_email,
        'role', v_invite.role,
        'accepted_invite', true,
        'becomes_owner', v_invite.becomes_owner
      )
    );
  end loop;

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
-- SSCB-02/05/06/36/37/38: invite and member RPC hardening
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

  if v_user is null then
    if p_role = 'platform_owner' then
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
  end if;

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
  end if;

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
      case when v_existing_id is null then 'insert' else 'update' end,
      case
        when v_old_role is null then null
        else jsonb_build_object('user_id', v_user, 'email', v_email, 'role', v_old_role)
      end,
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
end;
$$;

revoke all on function public.add_tenant_member(uuid, text, text) from public, anon;
grant execute on function public.add_tenant_member(uuid, text, text) to authenticated;

create or replace function public.cancel_workspace_invitation(p_invite uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.workspace_invitations%rowtype;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  select * into v_row
  from public.workspace_invitations
  where id = p_invite
  for update;
  if v_row.id is null or v_row.accepted_at is not null or v_row.cancelled_at is not null then
    raise exception 'That invite is no longer pending';
  end if;
  if v_row.becomes_owner and not public.can_manage_site() then
    raise exception 'Only a platform owner can cancel an ownership invite';
  end if;
  if not public.can_admin_tenant(v_row.tenant_id) then
    raise exception 'Only an Admin can cancel an invite';
  end if;
  update public.workspace_invitations
  set cancelled_at = now()
  where id = p_invite
    and accepted_at is null
    and cancelled_at is null;
  perform public.record_audit(
    v_row.tenant_id,
    'workspace_invitations',
    p_invite,
    'update',
    jsonb_build_object('email', v_row.email, 'role', v_row.role, 'becomes_owner', v_row.becomes_owner),
    jsonb_build_object('email', v_row.email, 'role', v_row.role, 'becomes_owner', v_row.becomes_owner, 'cancelled', true)
  );
end;
$$;

revoke all on function public.cancel_workspace_invitation(uuid) from public, anon;
grant execute on function public.cancel_workspace_invitation(uuid) to authenticated;

create or replace function public.resend_workspace_invitation(p_invite uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.workspace_invitations%rowtype;
  v_token text;
  v_name text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  select * into v_row
  from public.workspace_invitations
  where id = p_invite
  for update;
  if v_row.id is null or v_row.accepted_at is not null then
    raise exception 'That invite is no longer pending';
  end if;
  if v_row.cancelled_at is not null then
    raise exception 'That invite is no longer pending';
  end if;
  if v_row.becomes_owner then
    if not public.can_manage_site() then
      raise exception 'Only a platform owner can resend an ownership invite';
    end if;
    if v_row.expires_at is not null and v_row.expires_at <= now() then
      raise exception 'That ownership invite has expired';
    end if;
    if exists (
      select 1
      from public.workspace_invitations
      where tenant_id = v_row.tenant_id
        and becomes_owner
        and accepted_at is null
        and cancelled_at is null
        and (expires_at is null or expires_at > now())
        and id <> v_row.id
    ) then
      raise exception 'Cancel the pending ownership invite before transferring ownership';
    end if;
  end if;
  if not public.can_admin_tenant(v_row.tenant_id) then
    raise exception 'Only an Admin can resend an invite';
  end if;
  perform public.enforce_rate_limit('invite_send', null);
  v_token := public.new_invite_token();
  update public.workspace_invitations
  set
    token = v_token,
    expires_at = now() + interval '7 days',
    cancelled_at = null,
    created_at = now(),
    sent_at = null,
    invited_by = auth.uid()
  where id = p_invite
    and accepted_at is null
    and cancelled_at is null;
  select name into v_name from public.tenants where id = v_row.tenant_id;
  perform public.record_audit(
    v_row.tenant_id,
    'workspace_invitations',
    p_invite,
    'update',
    jsonb_build_object('email', v_row.email, 'role', v_row.role, 'becomes_owner', v_row.becomes_owner),
    jsonb_build_object(
      'email', v_row.email,
      'role', v_row.role,
      'becomes_owner', v_row.becomes_owner,
      'resent', true
    )
  );
  return jsonb_build_object(
    'status', 'invited',
    'id', p_invite,
    'token', v_token,
    'email', v_row.email,
    'role', v_row.role,
    'workspace_name', v_name
  );
end;
$$;

revoke all on function public.resend_workspace_invitation(uuid) from public, anon;
grant execute on function public.resend_workspace_invitation(uuid) to authenticated;

create or replace function public.set_member_role(p_tenant uuid, p_user uuid, p_role text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_current text;
  v_member uuid;
  v_email text;
  v_owner uuid;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can change roles';
  end if;
  if p_role not in ('tenant_admin', 'editor', 'viewer', 'service_manager', 'platform_owner') then
    raise exception 'Unknown role';
  end if;
  select owner_user_id into v_owner
  from public.tenants
  where id = p_tenant
  for update;
  select m.role, m.id, u.email
  into v_current, v_member, v_email
  from public.tenant_members m
  join auth.users u on u.id = m.user_id
  where m.tenant_id = p_tenant and m.user_id = p_user;
  if v_current is null then
    raise exception 'That person is not a member of this workspace';
  end if;
  if (v_current = 'platform_owner' or p_role = 'platform_owner') and not public.is_platform_owner() then
    raise exception 'Only a platform owner can grant platform owner';
  end if;
  if v_owner is not distinct from p_user and p_role not in ('tenant_admin', 'platform_owner') then
    raise exception 'Transfer ownership before changing the owner role';
  end if;
  perform public.assert_admin_remains(p_tenant, p_user, p_role);
  if v_current is distinct from p_role then
    update public.tenant_members
    set role = p_role
    where tenant_id = p_tenant and user_id = p_user;
    perform public.record_audit(
      p_tenant,
      'tenant_members',
      v_member,
      'update',
      jsonb_build_object('user_id', p_user, 'email', v_email, 'role', v_current),
      jsonb_build_object('user_id', p_user, 'email', v_email, 'role', p_role)
    );
    if v_current in ('tenant_admin', 'platform_owner') and p_role not in ('tenant_admin', 'platform_owner') then
      update public.workspace_invitations
      set cancelled_at = now()
      where tenant_id = p_tenant
        and invited_by = p_user
        and accepted_at is null
        and cancelled_at is null;
    end if;
  end if;
end;
$$;

revoke all on function public.set_member_role(uuid, uuid, text) from public, anon;
grant execute on function public.set_member_role(uuid, uuid, text) to authenticated;

create or replace function public.remove_tenant_member(p_tenant uuid, p_user uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_member uuid;
  v_role text;
  v_email text;
  v_owner uuid;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if not public.can_admin_tenant(p_tenant) then
    raise exception 'Only an Admin can remove a member';
  end if;
  select owner_user_id into v_owner
  from public.tenants
  where id = p_tenant
  for update;
  select m.id, m.role, u.email
  into v_member, v_role, v_email
  from public.tenant_members m
  join auth.users u on u.id = m.user_id
  where m.tenant_id = p_tenant and m.user_id = p_user;
  if v_member is null then
    raise exception 'That person is not a member of this workspace';
  end if;
  if v_role = 'platform_owner' and not public.is_platform_owner() then
    raise exception 'Only a platform owner can remove a platform owner';
  end if;
  perform public.assert_admin_remains(p_tenant, p_user, 'viewer');
  if v_owner is not distinct from p_user then
    raise exception 'Transfer ownership before removing the workspace owner';
  end if;
  perform public.record_audit(
    p_tenant,
    'tenant_members',
    v_member,
    'delete',
    jsonb_build_object('user_id', p_user, 'email', v_email, 'role', v_role),
    null
  );
  delete from public.tenant_members where tenant_id = p_tenant and user_id = p_user;
  update public.workspace_invitations
  set cancelled_at = now()
  where tenant_id = p_tenant
    and invited_by = p_user
    and accepted_at is null
    and cancelled_at is null;
end;
$$;

revoke all on function public.remove_tenant_member(uuid, uuid) from public, anon;
grant execute on function public.remove_tenant_member(uuid, uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- SSCB-35/39/62: serialize platform-owner guards and clean pending invites
-- ---------------------------------------------------------------------------

create or replace function public.set_account_active(p_user uuid, p_active boolean)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_services integer := 0;
  v_owners integer := 0;
  v_email text;
  v_scope uuid;
  v_wrote boolean := false;
begin
  if not public.can_manage_site() then
    raise exception 'Only a platform owner can manage accounts';
  end if;
  if p_user = auth.uid() and not p_active then
    raise exception 'You cannot deactivate your own account';
  end if;
  if not exists (select 1 from auth.users where id = p_user) then
    raise exception 'That account was not found';
  end if;
  perform public.lock_platform_owners();
  if not p_active and exists (
    select 1 from public.tenant_members where user_id = p_user and role = 'platform_owner'
  ) and not exists (
    select 1
    from public.tenant_members m
    left join public.account_status s on s.user_id = m.user_id
    where m.role = 'platform_owner'
      and m.user_id <> p_user
      and s.deactivated_at is null
  ) then
    raise exception 'Keep at least one active platform owner';
  end if;

  if p_active then
    update public.account_status
    set deactivated_at = null, deactivated_by = null, updated_at = now()
    where user_id = p_user;
    update public.service_owners
    set deactivated_user = false, updated_at = now()
    where user_id = p_user;
  else
    insert into public.account_status (user_id, deactivated_at, deactivated_by)
    values (p_user, now(), auth.uid())
    on conflict (user_id) do update
      set deactivated_at = now(), deactivated_by = excluded.deactivated_by, updated_at = now();
    update public.service_owners
    set deactivated_user = true, updated_at = now()
    where user_id = p_user;
    get diagnostics v_owners = row_count;
    update public.workspace_invitations
    set cancelled_at = now()
    where invited_by = p_user
      and accepted_at is null
      and cancelled_at is null;
  end if;

  if to_regclass('public.services') is not null and to_regclass('public.service_owners') is not null then
    select count(*) into v_services
    from public.services sv
    join public.service_owners o on o.id = sv.owner_id
    where o.user_id = p_user;
  end if;

  select email into v_email from auth.users where id = p_user;
  for v_scope in
    select m.tenant_id from public.tenant_members m where m.user_id = p_user
  loop
    perform public.record_audit(
      v_scope,
      'account_status',
      p_user,
      'update',
      jsonb_build_object('user_id', p_user, 'email', v_email, 'active', not p_active),
      jsonb_build_object('user_id', p_user, 'email', v_email, 'active', p_active)
    );
    v_wrote := true;
  end loop;
  if not v_wrote then
    perform public.record_audit(
      null,
      'account_status',
      p_user,
      'update',
      jsonb_build_object('user_id', p_user, 'email', v_email, 'active', not p_active),
      jsonb_build_object('user_id', p_user, 'email', v_email, 'active', p_active)
    );
  end if;

  return jsonb_build_object('owners', v_owners, 'services', v_services);
end;
$$;

revoke all on function public.set_account_active(uuid, boolean) from public, anon;
grant execute on function public.set_account_active(uuid, boolean) to authenticated;

create or replace function public.delete_site_account(p_user uuid, p_email text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_scope uuid;
  v_wrote boolean := false;
begin
  if not public.can_manage_site() then
    raise exception 'Only a platform owner can manage accounts';
  end if;
  if p_user = auth.uid() then
    raise exception 'You cannot delete your own account';
  end if;
  select lower(email) into v_email from auth.users where id = p_user;
  if v_email is null then
    raise exception 'That account was not found';
  end if;
  if v_email is distinct from lower(btrim(coalesce(p_email, ''))) then
    raise exception 'Type the account email to confirm deletion';
  end if;
  perform public.lock_platform_owners();
  if exists (
    select 1 from public.tenant_members where user_id = p_user and role = 'platform_owner'
  ) and not exists (
    select 1
    from public.tenant_members m
    left join public.account_status s on s.user_id = m.user_id
    where m.role = 'platform_owner'
      and m.user_id <> p_user
      and s.deactivated_at is null
  ) then
    raise exception 'Keep at least one active platform owner';
  end if;
  if exists (
    select 1
    from public.tenant_members m
    where m.user_id = p_user
      and m.role in ('tenant_admin', 'platform_owner')
      and not exists (
        select 1
        from public.tenant_members other
        where other.tenant_id = m.tenant_id
          and other.user_id <> p_user
          and other.role in ('tenant_admin', 'platform_owner')
      )
  ) then
    raise exception 'Appoint another Admin before deleting the last Admin of a workspace';
  end if;
  if exists (select 1 from public.tenants where owner_user_id = p_user) then
    raise exception 'Transfer ownership before deleting this account';
  end if;

  for v_scope in
    select m.tenant_id from public.tenant_members m where m.user_id = p_user
  loop
    perform public.record_audit(
      v_scope,
      'account_status',
      p_user,
      'delete',
      jsonb_build_object('user_id', p_user, 'email', v_email),
      null
    );
    v_wrote := true;
  end loop;
  if not v_wrote then
    perform public.record_audit(
      null,
      'account_status',
      p_user,
      'delete',
      jsonb_build_object('user_id', p_user, 'email', v_email),
      null
    );
  end if;

  update public.workspace_invitations
  set cancelled_at = now()
  where accepted_at is null
    and cancelled_at is null
    and (email = v_email or invited_by = p_user);

  if to_regclass('public.service_owners') is not null then
    update public.service_owners
    set deactivated_user = true, user_id = null, updated_at = now()
    where user_id = p_user;
  end if;

  delete from auth.users where id = p_user;
end;
$$;

revoke all on function public.delete_site_account(uuid, text) from public, anon;
grant execute on function public.delete_site_account(uuid, text) to authenticated;
