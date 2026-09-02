-- name: ListGrantableIdentities :many
with identities as materialized (
    select id, 'user'::text as kind, display_name as name, email
    from izena.users
    where sqlc.arg(principal_kind)::text in ('', 'user') and status = 'active'
      and (sqlc.arg(search)::text = ''
        or strpos(lower(email), lower(sqlc.arg(search)::text)) > 0
        or strpos(lower(normalized_email), lower(sqlc.arg(search)::text)) > 0
        or strpos(lower(display_name), lower(sqlc.arg(search)::text)) > 0)
    union all
    select id, 'group'::text as kind, name, ''::text as email
    from izena.groups
    where sqlc.arg(principal_kind)::text in ('', 'group')
      and (sqlc.arg(search)::text = ''
        or strpos(lower(name), lower(sqlc.arg(search)::text)) > 0
        or strpos(lower(description), lower(sqlc.arg(search)::text)) > 0)
    union all
    select id, 'service_account'::text as kind, name, ''::text as email
    from izena.service_accounts
    where sqlc.arg(principal_kind)::text in ('', 'service_account') and status = 'active'
      and (sqlc.arg(search)::text = ''
        or strpos(lower(name), lower(sqlc.arg(search)::text)) > 0
        or strpos(lower(description), lower(sqlc.arg(search)::text)) > 0)
)
select page.id, coalesce(page.kind, '')::text as kind,
    coalesce(page.name, '')::text as name, coalesce(page.email, '')::text as email, counts.total
from (select count(*)::bigint as total from identities) counts
left join lateral (
    select id, kind, name, email
    from identities
    order by name collate "C", kind collate "C", id
    limit sqlc.arg(page_limit)::integer offset sqlc.arg(page_offset)::integer
) page on true
order by page.name collate "C", page.kind collate "C", page.id;
