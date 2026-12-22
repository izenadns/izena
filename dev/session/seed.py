#!/usr/bin/env python3
"""Optionally populate a running, disposable make dev session via its public API."""

import argparse
import base64
import datetime
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from providers import parse_provider_selection, seed_configuration_errors


ROOT = Path(__file__).resolve().parents[2]
PRODUCTION_ZONES = [
    "northstar.example.", "platform.example.", "customer.example.",
    "edge.example.", "2.0.192.in-addr.arpa.",
]
STAGING_ZONES = [
    "staging.northstar.example.", "dev.northstar.example.",
    "qa.northstar.example.", "preview.northstar.example.",
    "sandbox.northstar.example.", "api.dev.example.", "apps.dev.example.",
    "ci.example.", "internal.example.", "monitoring.example.",
    "observability.example.", "registry.example.", "storage.example.",
    "payments.dev.example.", "search.dev.example.", "analytics.dev.example.",
    "support.dev.example.", "eu.dev.example.", "us.dev.example.",
    "apac.dev.example.", "legacy.dev.example.", "rollout.dev.example.",
    "empty.dev.example.",
]
USERS = [
    ("Avery Blythe", "avery.blythe@example.test", "oidc"),
    ("Bruno Keene", "bruno.keene@example.test", "oidc"),
    ("Calla Rowan", "calla.rowan@example.test", "oidc"),
    ("Elowen Pike", "elowen.pike@example.test", "oidc"),
    ("Maren Ashcroft", "maren.ashcroft@example.test", "ldap"),
    ("Nolan Quill", "nolan.quill@example.test", "ldap"),
    ("Opal Rourke", "opal.rourke@example.test", "ldap"),
    ("Rhea Calder", "rhea.calder@example.test", "ldap"),
    ("Casey Rivera", "casey.rivera@demo.example.test", "local"),
    ("Dana Sato", "dana.sato@demo.example.test", "local"),
    ("Elliot Reed", "elliot.reed@demo.example.test", "local"),
    ("Morgan Hale", "morgan.hale@demo.example.test", "local"),
]
GROUPS = [
    ("Platform Operations", "DNS platform owners and on-call operations.",
     ["avery.blythe", "maren.ashcroft", "casey.rivera"]),
    ("Application Developers", "Application teams managing development DNS.",
     ["bruno.keene", "nolan.quill", "dana.sato"]),
    ("Security Review", "Read-only DNS and audit reviewers.",
     ["elowen.pike", "opal.rourke"]),
    ("Customer Support", "Support access limited to customer-facing zones.",
     ["calla.rowan", "rhea.calder"]),
    ("New Starters", "Onboarding group ready for membership and grants.", []),
]
DIRECTORY_GROUPS = [
    ("OIDC Engineering", "oidc", "engineering"),
    ("OIDC Support", "oidc", "support"),
    ("LDAP Engineering", "ldap", "engineering"),
    ("LDAP Finance", "ldap", "finance"),
]
ACCOUNTS = [
    ("deployment-pipeline", "Publishes DNS during staging deployments."),
    ("external-dns", "Updates selected Production application zones."),
    ("dns-monitoring", "Read-only inventory and availability monitoring."),
    ("legacy-importer", "Retired migration integration; intentionally disabled."),
]


def session_file():
    port = int(os.environ.get("IZENA_WEB_PORT", "5173"))
    if not 1 <= port <= 65535:
        raise ValueError("IZENA_WEB_PORT must be between 1 and 65535")
    return ROOT / ".local" / "dev-sessions" / f"{port}.json"


def write_private(path, text):
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, delete=False, encoding="utf-8"
    ) as output:
        temporary = Path(output.name)
        try:
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def process_exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def register_session(pid, directory):
    path = session_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        previous = json.loads(path.read_text())
        if previous["pid"] != pid and process_exists(previous["pid"]):
            raise RuntimeError("A dev session is already registered on this web port")
    providers = parse_provider_selection(os.environ.get("DNS_PROVIDERS", ""))
    config = {
        "dns_providers": providers,
        "pid": pid,
        "directory": str(Path(directory).resolve()),
        "public_url": os.environ["IZENA_PUBLIC_URL"],
        "bootstrap_service_account_secret_file": os.environ["IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE"],
        "local_login": os.environ["IZENA_DEV_LOCAL_LOGIN"] == "true",
        "identity_fixtures": int(os.environ["IZENA_OIDC_HOST_PORT"]) > 0,
        "password_min_length": int(os.environ.get("IZENA_PASSWORD_MIN_LENGTH", "12")),
        "password_max_length": int(os.environ.get("IZENA_PASSWORD_MAX_LENGTH", "72")),
    }
    if "powerdns" in providers:
        names = ["PDNS_URL", "PDNS_PEER_URL", "PDNS_PRIMARY_URL", "PDNS_SECONDARY_URL",
                 "PDNS_EDGE_URL", "PDNS_PRIMARY_IP", "PDNS_SECONDARY_IP", "PDNS_API_KEY"]
        config.update({name.lower(): os.environ["IZENA_" + name] for name in names})
    write_private(path, json.dumps(config) + "\n")


def unregister_session(directory):
    path = session_file()
    if path.exists():
        config = json.loads(path.read_text())
        if config["directory"] == str(Path(directory).resolve()):
            path.unlink()


def load_session():
    path = session_file()
    if not path.exists():
        raise RuntimeError("Start make dev first, then run make dev-seed in another terminal")
    if path.stat().st_mode & 0o077:
        raise RuntimeError("The dev session file must be private (mode 600)")
    config = json.loads(path.read_text())
    if config["pid"] <= 0 or not process_exists(config["pid"]):
        raise RuntimeError("The recorded dev session has ended; start make dev again")
    directory = Path(config["directory"]).resolve()
    credential_file = Path(config["bootstrap_service_account_secret_file"]).resolve()
    if not directory.is_dir() or credential_file.parent != directory or not credential_file.is_file():
        raise RuntimeError("The dev session's temporary credentials are unavailable")
    endpoints = ["public_url"]
    if "powerdns" in config["dns_providers"]:
        endpoints += ["pdns_url", "pdns_primary_url", "pdns_secondary_url"]
    for name in endpoints:
        url = urllib.parse.urlsplit(config[name])
        if (url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1"}
                or url.username or url.password or url.query or url.fragment
                or url.path not in {"", "/"}):
            raise RuntimeError("Demo seeding only supports the local make dev endpoints")
    return config


def cloudflare_settings():
    token = os.environ["IZENA_CLOUDFLARE_API_TOKEN"].strip()
    account = os.environ["IZENA_CLOUDFLARE_ACCOUNT_ID"].strip().lower()
    zone = os.environ["IZENA_CLOUDFLARE_ZONE"].strip().lower().removesuffix(".")
    if not re.fullmatch(r"[0-9a-f]{32}", account):
        raise RuntimeError("IZENA_CLOUDFLARE_ACCOUNT_ID must be a 32-character hexadecimal ID")
    if not zone:
        raise RuntimeError("IZENA_CLOUDFLARE_ZONE must name the fixture zone")
    return account, zone, token


class APIError(RuntimeError):
    def __init__(self, method, path, status):
        super().__init__(f"{method} {urllib.parse.urlsplit(path).path}: HTTP {status}")


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, config):
        self.origin = config["public_url"].rstrip("/")
        self.token = None
        self.password_min_length = config["password_min_length"]
        self.password_max_length = config["password_max_length"]
        self.opener = urllib.request.build_opener(NoRedirects(), urllib.request.ProxyHandler({}))

    def api(self, path, method="GET", body=None, token=None, *, expected=None):
        url = urllib.parse.urljoin(self.origin, "/api/v1" + path)
        target, origin = urllib.parse.urlsplit(url), urllib.parse.urlsplit(self.origin)
        if (target.scheme, target.netloc) != (origin.scheme, origin.netloc):
            raise RuntimeError("Unexpected demo API destination")
        credential = self.token if token is None else token
        if not credential:
            raise RuntimeError("The demo API client is not authenticated")
        headers = {"Authorization": "Bearer " + credential}
        if expected is not None:
            headers["Izena-Expected-Version"] = expected
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                payload = response.read()
        except urllib.error.HTTPError as error:
            raise APIError(method, target.path, error.code) from None
        return json.loads(payload) if payload else None

    def page(self, path):
        items = []
        while True:
            page = self.api(f"{path}?limit=100&offset={len(items)}")
            items.extend(page["items"])
            if len(items) >= page["total"]:
                return items
            if not page["items"]:
                raise RuntimeError("An API catalog ended before its reported total")

    def new_password(self):
        length = min(self.password_max_length, max(32, self.password_min_length))
        return secrets.token_urlsafe(length)[:length]

    def authenticate(self, config):
        client_id = "izena-machine-00000000-0000-4000-8000-000000000001"
        secret = Path(config["bootstrap_service_account_secret_file"]).read_text().rstrip("\r\n")
        credentials = urllib.parse.quote_plus(client_id) + ":" + urllib.parse.quote_plus(secret)
        basic = base64.b64encode(credentials.encode()).decode()
        request = urllib.request.Request(
            self.origin + "/token", method="POST",
            headers={"Authorization": "Basic " + basic,
                     "Content-Type": "application/x-www-form-urlencoded"},
            data=urllib.parse.urlencode({"grant_type": "client_credentials", "scope": "openid"}).encode(),
        )
        try:
            with self.opener.open(request, timeout=30) as response:
                self.token = json.load(response)["access_token"]
        except urllib.error.HTTPError as error:
            raise APIError("POST", "/token", error.code) from None


class Demo:
    def __init__(self, client, config):
        self.client = client
        self.config = config
        self.environments = {}
        self.users = {}
        self.groups = {}
        self.accounts = {}
        self.new_accounts = set()
        self.servers = {}
        self.zones = {}
        self.added_rrsets = 0

    def catalog(self, path, key):
        return {value[key]: value for value in self.client.page(path)}

    def directory(self):
        api = self.client.api
        self.environments = self.catalog("/environments", "name")
        for name in ["Production", "Staging", "Sandbox"]:
            if name not in self.environments:
                self.environments[name] = api("/environments", "POST", {"name": name})
        # Only the disposable connectors use these demo identities and group claims.
        directory_providers = set()
        if self.config["identity_fixtures"]:
            directory_providers.update(api("/groups?limit=1").get("directory_providers", []))
        providers = directory_providers | ({"local"} if self.config["local_login"] else set())
        existing = self.catalog("/users", "email")
        users = {}
        for name, email, provider in USERS:
            if provider not in providers:
                continue
            if email not in existing:
                body = {"display_name": name, "email": email, "identity_provider": provider}
                if provider == "local":
                    body["password"] = self.client.new_password()
                existing[email] = api("/users", "POST", body)
            if existing[email]["identity_provider"] != provider:
                raise RuntimeError(f"Existing demo identity uses another provider: {email}")
            users[email.split("@")[0]] = existing[email]
        elliot = users.get("elliot.reed")
        if elliot and elliot["status"] != "disabled":
            api(f"/users/{elliot['id']}/disable", "POST")
        groups = self.catalog("/groups", "name")
        for name, description, members in GROUPS:
            if name not in groups:
                groups[name] = api("/groups", "POST", {
                    "name": name,
                    "description": description,
                })
            group = groups[name]
            desired = set(group["member_ids"]) | {users[m]["id"] for m in members if m in users}
            if desired != set(group["member_ids"]):
                api(f"/groups/{group['id']}/members", "PUT", {"user_ids": sorted(desired)})
        mapped_sources = {
            (source["provider"], source["group"])
            for group in groups.values()
            if (source := group.get("directory_source"))
        }
        for name, provider, group_value in DIRECTORY_GROUPS:
            if provider in directory_providers and (provider, group_value) not in mapped_sources:
                groups[name] = api("/groups", "POST", {
                    "name": name,
                    "directory_source": {"provider": provider, "group": group_value},
                })
        self.accounts = self.catalog("/service-accounts", "name")
        for name, description in ACCOUNTS:
            if name not in self.accounts:
                self.accounts[name] = api("/service-accounts", "POST", {
                    "name": name, "description": description,
                })
                self.new_accounts.add(name)
        elowen = users.get("elowen.pike")
        if elowen and not any(a["principal_kind"] == "user" and a["principal_id"] == elowen["id"]
                              for a in api("/system/administrators")):
            api(f"/system/administrators/user/{elowen['id']}", "PUT")
        self.users = users
        self.groups = groups
        print("Environments, users, groups and service accounts ready.")

    def connections(self):
        for environment, name, url in [
            ("Production", "prod-primary-01", self.config["pdns_primary_url"]),
            ("Production", "prod-secondary-01", self.config["pdns_secondary_url"]),
            ("Staging", "staging-auth-01", self.config["pdns_url"]),
            ("Sandbox", "standby-offline-demo", "http://127.0.0.1:65530"),
        ]:
            environment_id = self.environments[environment]["id"]
            path = f"/environments/{environment_id}/servers"
            existing = self.catalog(path, "name")
            server = existing.get(name)
            if server is None:
                server = self.client.api(path, "POST", {
                    "name": name,
                    "connection": {
                        "provider": "powerdns-authoritative",
                        "settings": {"base_url": url, "server_id": "localhost"},
                        "secrets": {"api_key": self.config["pdns_api_key"]},
                    },
                })
            if server["settings"]["base_url"].rstrip("/") != url.rstrip("/"):
                raise RuntimeError(f"Existing demo connection points elsewhere: {name}")
            self.servers[name] = server
            check = self.client.api(path + "/" + server["id"] + "/test", "POST")
            expected = "failed" if name == "standby-offline-demo" else "passed"
            if check["status"] != expected:
                raise RuntimeError(f"Unexpected connection status for {name}")
        print("Three live PowerDNS connections and one offline standby ready.")

    def server_path(self, name):
        server = self.servers[name]
        return f"/environments/{server['environment_id']}/servers/{server['id']}"

    def zone_path(self, server, zone):
        return self.server_path(server) + "/zones/" + urllib.parse.quote(zone["id"], safe="")

    def zone_inventory(self, path):
        cursor = None
        seen = set()
        while True:
            query = "?" + urllib.parse.urlencode({"cursor": cursor}) if cursor else ""
            page = self.client.api(path + query)
            yield from page["items"]
            cursor = page.get("next_cursor")
            if not cursor:
                return
            if cursor in seen:
                raise RuntimeError("Zone inventory repeated a page cursor")
            seen.add(cursor)

    def ensure_zone(self, server, name, kind, nameservers):
        if server not in self.zones:
            self.zones[server] = {
                z["name"]: self.client.api(self.zone_path(server, z))
                for z in self.zone_inventory(self.server_path(server) + "/zones")
            }
        if name not in self.zones[server]:
            created = self.client.api(
                self.server_path(server) + "/zones", "POST",
                {"name": name, "kind": kind, "settings": {
                    "transfer_primaries" if kind == "secondary" else "nameservers": nameservers
                }},
            )
            self.zones[server][name] = self.client.api(self.zone_path(server, created))
        zone = self.zones[server][name]
        if zone["kind"] != kind:
            raise RuntimeError(f"Existing demo zone has another kind: {name}")
        return zone

    def record(self, server, zone, owner, kind, values, ttl=300,
               comment=None, disabled=False):
        name = zone["name"] if owner == "@" else owner + "." + zone["name"]
        if any(r["name"] == name and r["type"] == kind for r in zone["rrsets"]):
            return
        comments = [] if comment is None else [{
            "content": comment, "account": "demo-admin",
            "modified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }]
        rrset = self.client.api(self.zone_path(server, zone) + "/rrsets", "PUT", {
            "name": name, "type": kind, "ttl": ttl, "comments": comments,
            "records": [{"content": value, **({"options": {"disabled": {"boolean": True}}} if disabled else {})}
                        for value in values],
        }, expected="create." + zone["zone_context"])
        zone["rrsets"].append(rrset)
        self.added_rrsets += 1

    def seed_cloudflare(self, settings):
        account, domain, token = settings
        api = self.client.api
        environment_name = "Cloudflare Fixtures"
        if environment_name not in self.environments:
            self.environments[environment_name] = api("/environments", "POST", {"name": environment_name})
        environment_id = self.environments[environment_name]["id"]
        servers_path = f"/environments/{environment_id}/servers"
        name = "cloudflare-demo"
        server = self.catalog(servers_path, "name").get(name)
        if server is not None and (server["provider"] != "cloudflare"
                                   or server["settings"].get("account_id") != account):
            raise RuntimeError("Existing cloudflare-demo connection points to another provider or account")

        # Creating a connection already probes its credentials through the connector.
        # For replacement, perform that probe on a disposable local registration.
        candidate_name = name if server is None else f"cloudflare-probe-{secrets.token_hex(6)}"
        credentials = {"provider": "cloudflare", "secrets": {"token": token}}
        candidate = api(servers_path, "POST", {"name": candidate_name, "connection": {
            **credentials, "settings": {"account_id": account},
        }})
        probe_passed = candidate.get("last_test_status") == "passed"
        if server is not None or not probe_passed:
            api(f"{servers_path}/{candidate['id']}", "DELETE")
        if not probe_passed:
            raise RuntimeError("The cloudflare-demo connection test failed")
        if server is None:
            server = candidate
        else:
            api(f"{servers_path}/{server['id']}", "PATCH", {"connection": credentials})
        server_path = f"{servers_path}/{server['id']}"

        zones_path = server_path + "/zones"

        def find_zone():
            return next((zone for zone in self.zone_inventory(zones_path)
                         if zone["name"].lower().removesuffix(".") == domain), None)

        zone = find_zone()
        if zone is None:
            try:
                zone = api(zones_path, "POST", {"name": domain, "kind": "full"})
            except APIError:
                zone = find_zone()
                if zone is None:
                    raise
        if zone["kind"] != "full" or zone["name"].lower().removesuffix(".") != domain:
            raise RuntimeError("The Cloudflare demo zone must be a full zone with the configured name")
        zone_path = zones_path + "/" + urllib.parse.quote(zone["id"], safe="")

        def records(snapshot):
            if "records" not in snapshot or not snapshot.get("capabilities", {}).get("write_records"):
                raise RuntimeError("The Cloudflare demo zone does not support individual record writes")
            return {(record["name"].lower(), record["type"], record["content"])
                    for record in snapshot["records"]}

        owner = f"izena-demo-pool.{domain}."
        fixtures = [
            (owner, "A", "192.0.2.10"),
            (owner, "A", "192.0.2.11"),
            (owner, "AAAA", "2001:db8::10"),
        ]
        snapshot = api(zone_path)
        existing = records(snapshot)
        if any(name == owner for name, _, _ in existing.difference(fixtures)):
            raise RuntimeError("An existing DNS record uses a reserved Cloudflare demo owner")
        added = 0
        for record in fixtures:
            if record in existing:
                continue
            _, kind, value = record
            try:
                api(zone_path + "/records", "POST", {"name": owner, "type": kind,
                    "content": value, "ttl": 300, "comments": [],
                    "options": {"proxied": {"boolean": False}}},
                    expected="create." + snapshot["zone_context"])
            except APIError:
                if record not in records(api(zone_path)):
                    raise
            else:
                added += 1
        print(f"Cloudflare demo ready. Added {added} missing records.")

    def soa(self, server, zone, nameserver):
        rrset = next(r for r in zone["rrsets"] if r["type"] == "SOA")
        fields = rrset["records"][0]["content"].split()
        if fields[0] == "a.misconfigured.dns.server.invalid.":
            fields[:2] = [nameserver, "hostmaster.northstar.example."]
            self.client.api(self.zone_path(server, zone) + "/rrsets", "PUT", {
                "name": zone["name"], "type": "SOA", "ttl": rrset["ttl"],
                "records": [{"content": " ".join(fields)}],
                "comments": [],
            }, expected=rrset["resource_version"])

    def secure(self, server, zone):
        path = self.zone_path(server, zone)
        if not self.client.api(path + "/dnssec")["enabled"]:
            self.client.api(path + "/dnssec", "PUT", {"enabled": True})
            self.client.api(path + "/actions/rectify", "POST")

    def dns(self):
        primary = "prod-primary-01"
        nameservers = ["ns1.northstar.example.", "ns2.northstar.example."]
        for name in PRODUCTION_ZONES:
            zone = self.ensure_zone(primary, name, "primary", nameservers)
            self.soa(primary, zone, nameservers[0])
        main = self.zones[primary]["northstar.example."]
        records = [
            ("@", "A", ["192.0.2.10", "192.0.2.11"], 300,
             "Public load balancers; both targets are active."),
            ("@", "AAAA", ["2001:db8:100::10"], 300, None),
            ("@", "MX", ["10 mail.northstar.example.", "20 backup-mail.northstar.example."], 3600, None),
            ("@", "TXT", ['"v=spf1 mx -all"', '"Northstar demonstration DNS"'], 3600,
             "Multiple TXT values share one RRset."),
            ("@", "CAA", ['0 issue "letsencrypt.org"', '0 iodef "mailto:security@northstar.example"'], 86400, None),
            ("ns1", "A", ["192.0.2.53"], 3600, None),
            ("ns2", "A", ["192.0.2.54"], 3600, None),
            ("www", "CNAME", ["northstar.example."], 300, None),
            ("api", "A", ["192.0.2.20", "192.0.2.21", "192.0.2.22"], 60,
             "API pool with a short TTL for deployment changes."),
            ("api", "AAAA", ["2001:db8:100::20", "2001:db8:100::21"], 60, None),
            ("app", "CNAME", ["www.northstar.example."], 300, None),
            ("mail", "A", ["192.0.2.25"], 3600, None),
            ("backup-mail", "A", ["192.0.2.26"], 3600, None),
            ("smtp", "CNAME", ["mail.northstar.example."], 3600, None),
            ("status", "A", ["198.51.100.10"], 300, None),
            ("docs", "CNAME", ["docs.platform.example."], 300, None),
            ("cdn", "CNAME", ["assets.edge.example."], 300, None),
            ("*", "A", ["192.0.2.99"], 300, "Wildcard demonstration applications."),
            ("_dmarc", "TXT", ['"v=DMARC1; p=reject; rua=mailto:dmarc@northstar.example"'], 3600, None),
            ("_https._tcp", "SRV", ["0 10 443 api.northstar.example."], 300, None),
            ("_sip._tcp", "SRV", ["10 20 5061 sip.northstar.example."], 3600, None),
            ("sip", "A", ["192.0.2.60"], 3600, None),
            ("_443._tcp.api", "TLSA", ["3 1 1 " + "0123456789abcdef" * 4], 3600, None),
            ("maintenance", "TXT", ['"Maintenance: Sunday 02:00-03:00 UTC"'], 60,
             "Operational note visible in record comments."),
        ]
        for owner, kind, values, ttl, comment in records:
            self.record(primary, main, owner, kind, values, ttl, comment)
        for index, host in enumerate([
            "auth", "billing", "catalog", "checkout", "events", "gateway",
            "metrics", "search", "storage", "support", "telemetry", "webhooks",
        ]):
            self.record(primary, main, host, "A", [f"192.0.2.{100 + index}"])
        self.record(primary, main, "old-api", "A", ["192.0.2.90"],
                    comment="Retired endpoint retained as a disabled record.", disabled=True)
        for name in ["platform.example.", "customer.example.", "edge.example."]:
            zone = self.zones[primary][name]
            self.record(primary, zone, "@", "A", ["198.51.100.20"])
            self.record(primary, zone, "@", "TXT", ['"Environment: Production"'], 3600)
            self.record(primary, zone, "www", "CNAME", [name])
            for index, host in enumerate(["api", "docs", "assets", "status"]):
                self.record(primary, zone, host, "A", [f"198.51.100.{30 + index}"])
        reverse = self.zones[primary]["2.0.192.in-addr.arpa."]
        for number, host in [(10, "northstar.example."), (20, "api.northstar.example."),
                             (25, "mail.northstar.example."), (53, "ns1.northstar.example.")]:
            self.record(primary, reverse, str(number), "PTR", [host], 3600)
        for name in ["northstar.example.", "platform.example.", "edge.example."]:
            self.secure(primary, self.zones[primary][name])

        staging = "staging-auth-01"
        nameservers = ["ns1.staging.northstar.example.", "ns2.staging.northstar.example."]
        for index, name in enumerate(STAGING_ZONES):
            zone = self.ensure_zone(staging, name, "native", nameservers)
            self.soa(staging, zone, nameservers[0])
            if name == "empty.dev.example.":
                continue
            self.record(staging, zone, "@", "A", [f"203.0.113.{10 + index}"],
                        60 if index < 4 else 300)
            self.record(staging, zone, "@", "TXT", ['"Environment: Staging"'])
            self.record(staging, zone, "www", "CNAME", [name])
            if index < 4:
                self.record(staging, zone, "api", "A", [f"203.0.113.{100 + index}"], 60)
                self.record(staging, zone, "@", "AAAA", [f"2001:db8:200::{10 + index}"])
                self.record(staging, zone, "_https._tcp", "SRV", ["0 10 443 api." + name])
            if name == "legacy.dev.example.":
                self.record(staging, zone, "retired", "A", ["203.0.113.250"], 3600,
                            "Previous test endpoint; intentionally disabled.", True)
        main = self.zones[staging][STAGING_ZONES[0]]
        for host, address in [("ns1", "203.0.113.53"), ("ns2", "203.0.113.54")]:
            self.record(staging, main, host, "A", [address], 3600)
        for name in STAGING_ZONES[:2]:
            self.secure(staging, self.zones[staging][name])
        print("Five Production zones and 23 Staging zones ready, including DNSSEC.")

    def access(self):
        api = self.client.api
        production_targets = [("prod-primary-01", "platform.example."),
                              ("prod-primary-01", "customer.example.")]
        grants = {
            "Production": [
                ("group", "Platform Operations", "owner", []),
                ("group", "Application Developers", "operator", production_targets),
                ("group", "Security Review", "viewer", []),
                ("group", "Customer Support", "viewer", [
                    ("prod-primary-01", "northstar.example."),
                    ("prod-primary-01", "customer.example.")]),
                ("user", "avery.blythe", "owner", []),
                ("user", "bruno.keene", "viewer", []),
                ("user", "elowen.pike", "admin", []),
                ("user", "morgan.hale", "viewer", [("prod-primary-01", "edge.example.")]),
                ("service_account", "external-dns", "operator", [
                    ("prod-primary-01", "northstar.example."),
                    ("prod-primary-01", "platform.example.")]),
                ("service_account", "dns-monitoring", "viewer", []),
            ],
            "Staging": [
                ("group", "Platform Operations", "admin", []),
                ("group", "Application Developers", "operator", []),
                ("group", "Security Review", "viewer", []),
                ("group", "Customer Support", "viewer", [("staging-auth-01", STAGING_ZONES[0])]),
                ("user", "avery.blythe", "owner", []),
                ("user", "casey.rivera", "admin", []),
                ("service_account", "deployment-pipeline", "admin", []),
                ("service_account", "dns-monitoring", "viewer", []),
                ("service_account", "legacy-importer", "operator", [("staging-auth-01", "legacy.dev.example.")]),
                ("service_account", "external-dns", "operator", [("staging-auth-01", "preview.northstar.example.")]),
            ],
            "Sandbox": [
                ("group", "Platform Operations", "owner", []),
                ("group", "Application Developers", "operator", []),
                ("group", "Security Review", "viewer", []),
            ],
        }
        directories = {"user": self.users, "group": self.groups,
                       "service_account": self.accounts}
        for environment, entries in grants.items():
            path = f"/environments/{self.environments[environment]['id']}/grants"
            existing = {(g["principal_kind"], g["principal_id"], g["role"])
                        for g in api(path)}
            for kind, name, role, targets in entries:
                if any(server not in self.servers for server, _ in targets):
                    continue
                if kind == "user" and name not in self.users:
                    continue
                principal = directories[kind][name]["id"]
                if (kind, principal, role) not in existing:
                    body = {"principal_kind": kind, "principal_id": principal,
                            "role": role, "scope": "selected_zones" if targets else "all_zones"}
                    if targets:
                        body["zone_targets"] = [{"server_id": self.servers[s]["id"], "zone_id": z}
                                                for s, z in targets]
                    api(path, "POST", body)
        print("Demo access grants ready.")

    def automation(self, token, server, zone, owner, values):
        if any(r["name"] == owner + "." + zone and r["type"] == "TXT"
               for r in self.zones[server][zone]["rrsets"]):
            return
        path = self.zone_path(server, self.zones[server][zone])
        expected = "create." + self.zones[server][zone]["zone_context"]
        for value in values:
            body = {"name": owner + "." + zone, "type": "TXT", "ttl": 60,
                    "records": [{"content": value}], "comments": []}
            saved = self.client.api(path + "/rrsets", "PUT", body, token=token, expected=expected)
            expected = saved["resource_version"]

    def credentials(self):
        api = self.client.api
        token_specs = {
            "deployment-pipeline": [("GitHub Actions staging", False),
                                    ("Previous runner", True), ("Demo staging deployment", False)],
            "external-dns": [("Production application sync", False),
                             ("Demo production publisher", False)],
            "dns-monitoring": [("Inventory collector", False),
                               ("Paused availability check", True), ("Demo inventory collector", False)],
            "legacy-importer": [("Legacy migration job", True)],
        }
        for name, specifications in token_specs.items():
            account = self.accounts[name]
            if account["status"] == "disabled":
                continue
            path = f"/service-accounts/{account['id']}/tokens"
            existing = {t["name"]: t for t in api(path)}
            for label, disabled in specifications:
                if label in existing:
                    continue
                if "powerdns" not in self.config["dns_providers"] and label in {
                    "Demo production publisher", "Demo staging deployment",
                }:
                    continue
                issued = api(path, "POST", {"name": label})
                if label == "Demo production publisher":
                    self.automation(issued["token"], "prod-primary-01", "northstar.example.",
                                    "deployment", ['"release=2026.11.0"', '"release=2026.11.1"'])
                elif label == "Demo staging deployment":
                    self.automation(issued["token"], "staging-auth-01", STAGING_ZONES[0],
                                    "rollout", ['"rollout=ready"', '"rollout=complete"'])
                if disabled:
                    api(path + "/" + issued["id"] + "/disable", "POST")
            if name == "deployment-pipeline" and name in self.new_accounts:
                retired = api(path, "POST", {"name": "Retired runner"})
                api(path + "/" + retired["id"], "DELETE")
        legacy = self.accounts["legacy-importer"]
        if legacy["status"] != "disabled":
            api(f"/service-accounts/{legacy['id']}/disable", "POST")
        print("Active and disabled credentials ready; secrets are not printed or retained.")

    def replicas(self):
        secondary = "prod-secondary-01"
        for name in PRODUCTION_ZONES:
            zone = self.ensure_zone(secondary, name, "secondary",
                                    [self.config["pdns_primary_ip"] + ":5353"])
            self.client.api(self.zone_path(secondary, zone) + "/actions/axfr", "POST")
        # AXFR is asynchronous. Poll reads only; never retry a mutation.
        for name in PRODUCTION_ZONES:
            primary = self.zones["prod-primary-01"][name]
            current = self.client.api(self.zone_path("prod-primary-01", primary))
            path = self.zone_path(secondary, self.zones[secondary][name])
            deadline = time.monotonic() + 20
            while True:
                replica = self.client.api(path)
                if replica["serial"] == current["serial"] and replica["rrsets"]:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Secondary transfer did not finish: {name}")
                time.sleep(0.5)
        print("All five secondary zones synchronized.")

    def run(self, cloudflare=None):
        self.directory()
        powerdns = "powerdns" in self.config["dns_providers"]
        if powerdns:
            self.connections()
            self.dns()
        self.access()
        self.credentials()
        if powerdns:
            self.replicas()
        if cloudflare:
            self.seed_cloudflare(cloudflare)
        environment = self.environments["Production"]["id"]
        print(f"Demo ready: {self.client.origin}/environments/{environment}/zones")
        if powerdns:
            print(f"Added {self.added_rrsets} missing RRsets; existing record values were preserved.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--register", nargs=2, metavar=("PID", "DIRECTORY"),
                      help=argparse.SUPPRESS)
    mode.add_argument("--unregister", metavar="DIRECTORY", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.register:
        register_session(int(args.register[0]), args.register[1])
    elif args.unregister:
        unregister_session(args.unregister)
    else:
        config = load_session()
        providers = config["dns_providers"]
        errors = seed_configuration_errors(providers)
        if errors:
            raise RuntimeError(". ".join(errors.values()))
        cloudflare = cloudflare_settings() if "cloudflare" in providers else None
        client = Client(config)
        client.authenticate(config)
        Demo(client, config).run(cloudflare)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        # Authentication responses and request bodies can contain credentials.
        # Only our bounded error messages or exception class reach the terminal.
        message = str(error) if isinstance(error, (APIError, RuntimeError)) else type(error).__name__
        print("Demo seed failed: " + message, file=sys.stderr)
        sys.exit(1)
