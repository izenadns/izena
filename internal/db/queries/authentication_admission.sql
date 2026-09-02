-- name: TakeAuthenticationAdmission :one
insert into izena.authentication_admission (bucket, window_end, attempts)
values ($1, date_bin(interval '1 minute', statement_timestamp(), timestamptz '1970-01-01') + interval '1 minute', 1)
on conflict (bucket) do update set
    attempts = case
        when authentication_admission.window_end <= statement_timestamp() then 1
        else least(authentication_admission.attempts + 1, sqlc.arg(maximum)::integer + 1)
    end,
    window_end = case
        when authentication_admission.window_end <= statement_timestamp() then excluded.window_end
        else authentication_admission.window_end
    end
returning attempts <= sqlc.arg(maximum)::integer as allowed,
    greatest(1, ceil(extract(epoch from window_end - statement_timestamp())))::integer as retry_after_seconds;

-- name: DeleteExpiredAdmissionBuckets :execrows
with expired as (
    select bucket from izena.authentication_admission
    where window_end <= statement_timestamp() - interval '2 minutes'
    order by window_end
    limit $1
    for update skip locked
)
delete from izena.authentication_admission
where bucket in (select bucket from expired);
