-- name: ListAuditActorFilterChoices :many
-- The base scope is the same as ListAuditEvents. Labels come from that whole
-- scope; choice existence applies every other contextual filter.
with scoped as materialized (
    select a.id, a.created_at,
        a.actor_kind || case when a.actor_id is null then '' else ':' || a.actor_id::text end as value,
        (sqlc.narg(server_id)::uuid is null or a.server_id = sqlc.narg(server_id))
        and (nullif(sqlc.arg(action)::text, '') is null or a.action = sqlc.arg(action))
        and (nullif(sqlc.arg(status)::text, '') is null or a.status = sqlc.arg(status))
        and (nullif(sqlc.arg(resource_type)::text, '') is null or a.resource_type = sqlc.arg(resource_type))
        and (nullif(sqlc.arg(zone_id)::text, '') is null or a.zone_id = sqlc.arg(zone_id))
        and (nullif(sqlc.arg(query)::text, '') is null or strpos(lower(concat_ws(' ', a.action, a.resource_type, a.resource_id, a.zone_id, a.rrset_name, a.rrset_type, a.details::text)), lower(sqlc.arg(query)::text)) > 0)
        and (sqlc.narg(created_after)::timestamptz is null or a.created_at >= sqlc.narg(created_after))
        and (sqlc.narg(created_before)::timestamptz is null or a.created_at < sqlc.narg(created_before)) as matches_filters
    from izena.audit_events a
    where (sqlc.narg(environment_id)::uuid is null or a.environment_id = sqlc.narg(environment_id))
), page_values as (
    select value
    from scoped
    where matches_filters and value is not null
      and value collate "C" > sqlc.arg(after_value)::text collate "C"
    group by value
    order by value collate "C"
    limit sqlc.arg(choice_limit)::integer
), latest_snapshots as (
    select distinct on (scoped.value collate "C") scoped.value, snapshots.name, snapshots.email
    from scoped join page_values on page_values.value = scoped.value
    join izena.audit_events a on a.id = scoped.id
    left join lateral (
        select max(snapshot.value) filter (where snapshot.field = 'name') as name,
               max(snapshot.value) filter (where snapshot.field = 'email') as email
        from (values
            ('name', case when jsonb_typeof(a.details->'actor_name') = 'string' then a.details->>'actor_name' end),
            ('email', case when jsonb_typeof(a.details->'actor_email') = 'string' then a.details->>'actor_email' end)
        ) as snapshot(field, value)
        -- Match the audit display sanitizer. The service sanitizes again before
        -- returning labels; unsafe or missing newer snapshots cannot hide an
        -- older usable snapshot for the same historical identity.
        where snapshot.value ~ '[^[:space:]]' and char_length(snapshot.value) <= 512
          and strpos(snapshot.value, chr(10)) = 0 and strpos(snapshot.value, chr(13)) = 0
    ) snapshots on true
    order by scoped.value collate "C", (snapshots.name is not null or snapshots.email is not null) desc, scoped.created_at desc, scoped.id desc
)
select value::text, coalesce(name, '')::text as name, coalesce(email, '')::text as email
from latest_snapshots
order by value collate "C";

-- name: ListAuditLiteralFilterChoices :many
-- Action and status choices have literal labels and need no snapshot scan.
with choices as (
    select case sqlc.arg(dimension)::text when 'action' then a.action else a.status end as value
    from izena.audit_events a
    where (sqlc.narg(server_id)::uuid is null or a.server_id = sqlc.narg(server_id))
        and (sqlc.narg(actor_id)::uuid is null or a.actor_id = sqlc.narg(actor_id))
        and (nullif(sqlc.arg(actor_kind)::text, '') is null or a.actor_kind = sqlc.arg(actor_kind))
        and (sqlc.arg(dimension)::text = 'action' or nullif(sqlc.arg(action)::text, '') is null or a.action = sqlc.arg(action))
        and (sqlc.arg(dimension)::text = 'status' or nullif(sqlc.arg(status)::text, '') is null or a.status = sqlc.arg(status))
        and (nullif(sqlc.arg(resource_type)::text, '') is null or a.resource_type = sqlc.arg(resource_type))
        and (nullif(sqlc.arg(zone_id)::text, '') is null or a.zone_id = sqlc.arg(zone_id))
        and (nullif(sqlc.arg(query)::text, '') is null or strpos(lower(concat_ws(' ', a.action, a.resource_type, a.resource_id, a.zone_id, a.rrset_name, a.rrset_type, a.details::text)), lower(sqlc.arg(query)::text)) > 0)
        and (sqlc.narg(created_after)::timestamptz is null or a.created_at >= sqlc.narg(created_after))
        and (sqlc.narg(created_before)::timestamptz is null or a.created_at < sqlc.narg(created_before))
        and (sqlc.narg(environment_id)::uuid is null or a.environment_id = sqlc.narg(environment_id))
)
select value::text
from choices
where value collate "C" > sqlc.arg(after_value)::text collate "C"
group by value
order by value collate "C"
limit sqlc.arg(choice_limit)::integer;

-- name: ListAuditServerFilterChoices :many
-- Resolve stored server labels by the existing server/time index.
with eligible as (
    select a.server_id::text as value
    from izena.audit_events a
    where (sqlc.narg(actor_id)::uuid is null or a.actor_id = sqlc.narg(actor_id))
        and (nullif(sqlc.arg(actor_kind)::text, '') is null or a.actor_kind = sqlc.arg(actor_kind))
        and (nullif(sqlc.arg(action)::text, '') is null or a.action = sqlc.arg(action))
        and (nullif(sqlc.arg(status)::text, '') is null or a.status = sqlc.arg(status))
        and (nullif(sqlc.arg(resource_type)::text, '') is null or a.resource_type = sqlc.arg(resource_type))
        and (nullif(sqlc.arg(zone_id)::text, '') is null or a.zone_id = sqlc.arg(zone_id))
        and (nullif(sqlc.arg(query)::text, '') is null or strpos(lower(concat_ws(' ', a.action, a.resource_type, a.resource_id, a.zone_id, a.rrset_name, a.rrset_type, a.details::text)), lower(sqlc.arg(query)::text)) > 0)
        and (sqlc.narg(created_after)::timestamptz is null or a.created_at >= sqlc.narg(created_after))
        and (sqlc.narg(created_before)::timestamptz is null or a.created_at < sqlc.narg(created_before))
        and (sqlc.narg(environment_id)::uuid is null or a.environment_id = sqlc.narg(environment_id))
), page_values as materialized (
    select value
    from eligible
    where value is not null and value collate "C" > sqlc.arg(after_value)::text collate "C"
    group by value
    order by value collate "C"
    limit sqlc.arg(choice_limit)::integer
), latest_snapshots as (
    select page_values.value, snapshot.name
    from page_values
    join lateral (
        select a.details->>'server_name' as name
        from (
            select a.id, a.created_at, a.details
            from izena.audit_events a
            where a.server_id = page_values.value::uuid
              and (sqlc.narg(environment_id)::uuid is null or a.environment_id = sqlc.narg(environment_id))
            -- Preserve the index-ordered stream before evaluating snapshot
            -- usability; the outer LIMIT can stop at its first safe label.
            order by a.created_at desc, a.id desc
            offset 0
        ) a
        where jsonb_typeof(a.details->'server_name') = 'string'
          and a.details->>'server_name' ~ '[^[:space:]]'
          and char_length(a.details->>'server_name') <= 512
          and strpos(a.details->>'server_name', chr(10)) = 0 and strpos(a.details->>'server_name', chr(13)) = 0
        order by a.created_at desc, a.id desc
        limit 1
    ) snapshot on true
)
select page_values.value::text as value, coalesce(latest_snapshots.name, '')::text as name
from page_values left join latest_snapshots on latest_snapshots.value = page_values.value
order by page_values.value collate "C";
