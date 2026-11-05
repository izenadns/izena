#!/bin/sh
set -eu

case "${1:-5.0}" in
  5.0) printf '%s\n' 'powerdns/pdns-auth-50@sha256:400bbb64be946974c174a07fb439f234cc12ff65c5d807f2f1c2884d89436a8c' ;;
  5.1) printf '%s\n' 'powerdns/pdns-auth-51@sha256:c0de11726bc54014f8df855ec4cadc988443280804ddd733f982b9c0eb9884dc' ;;
  *) echo 'PDNS_VERSION must be 5.0 or 5.1' >&2; exit 2 ;;
esac
