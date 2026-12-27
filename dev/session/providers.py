"""DNS fixture metadata shared by the development launcher and seeder."""

import os
from pathlib import Path
import subprocess
from dataclasses import dataclass

from choices import change_choice, choice_label


LANDING_PAGE = "zones"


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

def configured():
    return "DNS_PROVIDERS" in os.environ


def ports(providers):
    for provider in providers:
        for name, port in PROVIDERS[provider].ports:
            yield f"IZENA_{name}", port, 1


class Selection:
    def __init__(self, interactive):
        self.providers = parse_provider_selection(os.environ.get("DNS_PROVIDERS", ""))
        self.version = os.environ.get("PDNS_VERSION", "")
        self.versions = []
        if interactive and not self.version:
            script = Path(__file__).resolve().parents[1] / "pdns-image.sh"
            self.versions = subprocess.check_output([script, "--versions"], text=True).split()
            self.version = self.versions[0]
        self.errors = seed_configuration_errors(PROVIDERS)

    def launcher_fields(self):
        return ",".join(self.providers), self.version

    def toggle(self, field):
        if field in self.providers:
            self.providers.remove(field)
        elif field in PROVIDERS:
            self.providers.append(field)

    def change(self, field, step):
        if field == "powerdns_version" and self.versions:
            self.version = change_choice(self.versions, self.version, step)

    def menu(self, fields):
        fields.extend([("blank", ""), ("heading", "DNS providers")])
        warnings = []
        for provider, fixture in PROVIDERS.items():
            enabled = provider in self.providers
            box = "[x]" if enabled else "[ ]"
            warning = self.errors.get(provider) if enabled else None
            status = "  ! Missing seed settings" if warning else ""
            fields.append((provider, f"{box} {fixture.name}{status}"))
            if warning:
                warnings.append(warning)
            if provider == "powerdns" and enabled:
                fields.append(("powerdns_version", choice_label("    Version", self.version, not self.versions)))
        return warnings


def registration():
    providers = parse_provider_selection(os.environ.get("DNS_PROVIDERS", ""))
    config = {"dns_providers": providers}
    if "powerdns" in providers:
        names = ["PDNS_URL", "PDNS_PEER_URL", "PDNS_PRIMARY_URL", "PDNS_SECONDARY_URL",
                 "PDNS_EDGE_URL", "PDNS_PRIMARY_IP", "PDNS_SECONDARY_IP", "PDNS_API_KEY"]
        config.update({name.lower(): os.environ["IZENA_" + name] for name in names})
    return config


def local_endpoints(config):
    if "powerdns" in config.get("dns_providers", []):
        return ["pdns_url", "pdns_peer_url", "pdns_primary_url", "pdns_secondary_url", "pdns_edge_url"]
    return []


def seed_settings(config):
    providers = config.get("dns_providers", [])
    errors = seed_configuration_errors(providers)
    if errors:
        raise RuntimeError(". ".join(errors.values()))
    if "cloudflare" in providers:
        from seed_dns import cloudflare_settings
        return cloudflare_settings()
    return None


def seed_resources(demo):
    from seed_dns import DNSFixtures
    dns = DNSFixtures(demo.client, demo.config, demo.environments)
    if "powerdns" in demo.config.get("dns_providers", []):
        dns.connections()
        dns.dns()
    return dns
