"""DNS fixture metadata shared by the development launcher and seeder."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Provider:
    name: str
    seed_variables: tuple[str, ...] = ()
    ports: tuple[tuple[str, int], ...] = ()


PROVIDERS = {
    "powerdns": Provider("PowerDNS", ports=(
        ("PDNS_HOST_PORT", 58081),
        ("PDNS_DNS_HOST_PORT", 55353),
        ("PDNS_PRIMARY_HOST_PORT", 58082),
        ("PDNS_SECONDARY_HOST_PORT", 58083),
        ("PDNS_PEER_HOST_PORT", 58084),
        ("PDNS_EDGE_HOST_PORT", 58085),
    )),
    "cloudflare": Provider("Cloudflare", (
        "IZENA_CLOUDFLARE_API_TOKEN",
        "IZENA_CLOUDFLARE_ACCOUNT_ID",
        "IZENA_CLOUDFLARE_ZONE",
    )),
}


def parse_provider_selection(selection):
    if selection.endswith(","):
        raise ValueError("DNS_PROVIDERS cannot end with a comma")
    providers = selection.split(",") if selection else []
    for provider in providers:
        if provider not in PROVIDERS:
            raise ValueError(f"Unknown DNS fixture provider: {provider}")
    return list(dict.fromkeys(providers))


def seed_configuration_errors(providers):
    errors = {}
    for provider in providers:
        fixture = PROVIDERS[provider]
        missing = [name for name in fixture.seed_variables if not os.environ.get(name, "").strip()]
        if missing:
            errors[provider] = f"{fixture.name} seeding requires {', '.join(missing)}"
    return errors
