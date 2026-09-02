-- name: CreateLoginState :exec
insert into izena.login_states (
    state_hash,
    nonce,
    pkce_verifier_ciphertext,
    pkce_verifier_nonce,
    return_path,
    binding_hash,
    browser_flow_hash,
    flow_generation,
    expires_at
)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ConsumeLoginState :one
delete from izena.login_states
where state_hash = $1 and binding_hash = $2 and browser_flow_hash = $3 and expires_at > $4
returning nonce, pkce_verifier_ciphertext, pkce_verifier_nonce, return_path, flow_generation;

-- name: DeleteExpiredLoginStates :execrows
with expired as (
	select l.state_hash
	from izena.login_states l
	where l.expires_at <= $1
	order by l.expires_at
    limit $2
    for update skip locked
)
delete from izena.login_states
where state_hash in (select state_hash from expired);

-- name: EnsureBrowserFlow :one
insert into izena.browser_flows (flow_hash, generation, updated_at)
values ($1, 0, $2)
on conflict (flow_hash) do update set updated_at = excluded.updated_at
returning generation;

-- name: LockBrowserFlow :one
select generation
from izena.browser_flows
where flow_hash = $1
for update;

-- name: IncrementBrowserFlowGeneration :execrows
update izena.browser_flows
set generation = generation + 1, updated_at = $2
where flow_hash = $1;

-- name: DeleteUnusedBrowserFlows :execrows
with unused as (
    select f.flow_hash
    from izena.browser_flows f
    where f.updated_at < $1
      and not exists (
          select 1 from izena.login_states l
          where l.browser_flow_hash = f.flow_hash and l.expires_at > $2
      )
      and not exists (
          select 1 from izena.sessions s where s.browser_flow_hash = f.flow_hash
      )
    order by f.updated_at
    limit $3
    for update of f skip locked
)
delete from izena.browser_flows f
where f.flow_hash in (select flow_hash from unused);

-- name: DeleteBrowserFlowSessions :exec
delete from izena.sessions
where browser_flow_hash = $1;
