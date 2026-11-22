#!/bin/sh
set -eu

version=${1:-5.0}
for entry in \
  '5.0 powerdns/pdns-auth-50@sha256:400bbb64be946974c174a07fb439f234cc12ff65c5d807f2f1c2884d89436a8c' \
  '5.1 powerdns/pdns-auth-51@sha256:c0de11726bc54014f8df855ec4cadc988443280804ddd733f982b9c0eb9884dc'; do
  case "${version}" in
    --versions) printf '%s\n' "${entry%% *}" ;;
    "${entry%% *}") printf '%s\n' "${entry#* }"; exit 0 ;;
  esac
done

if [ "${version}" != --versions ]; then
  echo 'PDNS_VERSION must match a supported version. See dev/pdns-image.sh --versions.' >&2
  exit 2
fi
