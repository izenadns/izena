"""Seed DNS connections, zones and records through the development API."""

import datetime
import os
import re
import secrets
import time
import urllib.parse

from seed_client import APIError, catalog, cursor_items, ensure_environment


FORWARD_ZONES = [
    "northstar.example.", "platform.example.", "customer.example.",
    "edge.example.",
]
REVERSE_ZONE = "2.0.192.in-addr.arpa."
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

def cloudflare_settings():
    token = os.environ["IZENA_CLOUDFLARE_API_TOKEN"].strip()
    account = os.environ["IZENA_CLOUDFLARE_ACCOUNT_ID"].strip().lower()
    zone = os.environ["IZENA_CLOUDFLARE_ZONE"].strip().lower().removesuffix(".")
    if not re.fullmatch(r"[0-9a-f]{32}", account):
        raise RuntimeError("IZENA_CLOUDFLARE_ACCOUNT_ID must be a 32-character hexadecimal ID")
    if not zone:
        raise RuntimeError("IZENA_CLOUDFLARE_ZONE must name the fixture zone")
    return account, zone, token


class DNSFixtures:
    def __init__(self, client, config, environments):
        self.client = client
        self.config = config
        self.environments = environments
        self.servers = {}
        self.zones = {}
        self.added_rrsets = 0

    def grants(self):
        if not self.servers:
            return

        def targets(server, *zones):
            parent = {"kind": "dns.server", "id": self.servers[server]["id"]}
            return [{"parent": parent, "item_id": zone} for zone in zones]

        yield "Production", "group", "Application Developers", "operator", targets(
            "prod-auth-01", "platform.example.", "customer.example.")
        yield "Production", "group", "Customer Support", "viewer", targets(
            "prod-auth-01", "northstar.example.", "customer.example.")
        yield "Production", "user", "morgan.hale", "viewer", targets("prod-auth-01", "edge.example.")
        yield "Production", "service_account", "application-sync", "operator", targets(
            "prod-auth-01", "northstar.example.", "platform.example.")
        yield "Staging", "group", "Customer Support", "viewer", targets("staging-auth-01", STAGING_ZONES[0])
        yield "Staging", "service_account", "legacy-importer", "operator", targets(
            "staging-auth-01", "legacy.dev.example.")
        yield "Staging", "service_account", "application-sync", "operator", targets(
            "staging-auth-01", "preview.northstar.example.")

    def workflows(self):
        if self.servers:
            yield "deployment-pipeline", "Demo staging deployment", lambda token: self.automation(
                token, "staging-auth-01", STAGING_ZONES[0], "rollout", ['"rollout=ready"', '"rollout=complete"'])
            yield "application-sync", "Demo production publisher", lambda token: self.automation(
                token, "prod-auth-01", "northstar.example.", "deployment", ['"release=2026.11.0"', '"release=2026.11.1"'])

    def finish(self, cloudflare):
        if self.servers:
            self.replicas()
        if cloudflare:
            self.seed_cloudflare(cloudflare)
        if self.servers:
            print(f"Added {self.added_rrsets} missing RRsets; existing record values were preserved.")
            print("To test Staging failover, stop pdns or pdns-peer in the dev console.")

    def powerdns_connection(self, url):
        return {
            "provider": "powerdns-authoritative",
            "settings": {"base_url": url, "server_id": "localhost"},
            "secrets": {"api_key": self.config["pdns_api_key"]},
        }

    def connection(self, environment, name, url):
        path = f"/environments/{self.environments[environment]['id']}/servers"
        server = catalog(self.client, path, "name").get(name)
        if server is None:
            server = self.client.api(path, "POST", {
                "name": name,
                "connection": self.powerdns_connection(url),
            })
        if server.get("endpoints"):
            members = self.client.api(f"{path}/{server['id']}/relationships")["members"]
            urls = {m["settings"].get("base_url", "").rstrip("/") for m in members}
            if name != "staging-auth-01" or urls != {url, self.config["pdns_peer_url"]}:
                raise RuntimeError(f"Unexpected demo endpoints for {name}")
        elif server["settings"].get("base_url", "").rstrip("/") != url.rstrip("/"):
            raise RuntimeError(f"Existing demo connection points elsewhere: {name}")
        return server

    def connections(self):
        for environment, name, url in [
            ("Production", "prod-auth-01", self.config["pdns_primary_url"]),
            ("Production", "prod-auth-02", self.config["pdns_secondary_url"]),
            ("Production", "prod-auth-03", self.config["pdns_edge_url"]),
            ("Staging", "staging-auth-01", self.config["pdns_url"]),
            ("Sandbox", "standby-offline-demo", "http://127.0.0.1:65530"),
        ]:
            server = self.servers[name] = self.connection(environment, name, url)
            path = self.server_path(name)
            if name == "staging-auth-01" and not server.get("endpoints"):
                view = self.client.api(path + "/relationships")
                self.client.api(path + "/members", "POST", {
                    "revision": view["revision"], "confirm_storage": True,
                    "name": "staging-auth-02",
                    "connection": self.powerdns_connection(self.config["pdns_peer_url"]),
                })
                self.servers[name] = self.client.api(path)
            check = self.client.api(path + "/test", "POST")
            expected = "failed" if name == "standby-offline-demo" else "passed"
            if check["status"] != expected:
                raise RuntimeError(f"Unexpected connection status for {name}")
        print("PowerDNS connections and offline standby ready.")

    def server_path(self, name):
        server = self.servers[name]
        return f"/environments/{server['environment_id']}/servers/{server['id']}"

    def zone_path(self, server, zone):
        return self.server_path(server) + "/zones/" + urllib.parse.quote(zone["id"], safe="")

    def ensure_zone(self, server, name, kind, nameservers):
        if server not in self.zones:
            self.zones[server] = {
                z["name"]: self.client.api(self.zone_path(server, z))
                for z in cursor_items(self.client, self.server_path(server) + "/zones")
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
        }, headers={"Izena-Expected-Version": "create." + zone["zone_context"]})
        zone["rrsets"].append(rrset)
        self.added_rrsets += 1

    def seed_cloudflare(self, settings):
        account, domain, token = settings
        api = self.client.api
        environment_id = ensure_environment(self.client, self.environments, "Cloudflare Fixtures")["id"]
        servers_path = f"/environments/{environment_id}/servers"
        name = "cloudflare-demo"
        server = catalog(self.client, servers_path, "name").get(name)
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
            return next((zone for zone in cursor_items(self.client, zones_path)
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
                    headers={"Izena-Expected-Version": "create." + snapshot["zone_context"]})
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
            }, headers={"Izena-Expected-Version": rrset["resource_version"]})

    def secure(self, server, zone):
        path = self.zone_path(server, zone)
        if not self.client.api(path + "/dnssec")["enabled"]:
            self.client.api(path + "/dnssec", "PUT", {"enabled": True}, headers={"Izena-Expected-Version": zone["zone_context"]})
            action = path + "/actions/rectify"
            if endpoints := self.servers[server].get("endpoints"):
                action += "?endpoint_id=" + endpoints[0]["id"]
            self.client.api(action, "POST", headers={"Izena-Expected-Version": zone["zone_context"]})

    def dns(self):
        primary = "prod-auth-01"
        nameservers = ["ns1.northstar.example.", "ns2.northstar.example."]
        for name in FORWARD_ZONES:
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
        reverse_host = "prod-auth-02"
        reverse = self.ensure_zone(reverse_host, REVERSE_ZONE, "primary", nameservers[::-1])
        self.soa(reverse_host, reverse, nameservers[1])
        for number, host in [(10, "northstar.example."), (20, "api.northstar.example."),
                             (25, "mail.northstar.example."), (53, "ns1.northstar.example.")]:
            self.record(reverse_host, reverse, str(number), "PTR", [host], 3600)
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

    def automation(self, token, server, zone, owner, values):
        if any(r["name"] == owner + "." + zone and r["type"] == "TXT"
               for r in self.zones[server][zone]["rrsets"]):
            return
        path = self.zone_path(server, self.zones[server][zone])
        expected = "create." + self.zones[server][zone]["zone_context"]
        for value in values:
            body = {"name": owner + "." + zone, "type": "TXT", "ttl": 60,
                    "records": [{"content": value}], "comments": []}
            saved = self.client.api(path + "/rrsets", "PUT", body, token=token, headers={"Izena-Expected-Version": expected})
            expected = saved["resource_version"]

    def replicas(self):
        first, second, edge = "prod-auth-01", "prod-auth-02", "prod-auth-03"
        addresses = {
            first: self.config["pdns_primary_ip"] + ":5353",
            second: self.config["pdns_secondary_ip"] + ":5353",
        }
        for server, address in addresses.items():
            path = self.server_path(server)
            view = self.client.api(path + "/relationships")
            if address not in view["listeners"]:
                self.client.api(path + "/transfer-listeners", "PUT", {
                    "revision": view["revision"], "listeners": [*view["listeners"], address],
                })

        # Complete each hop before a receiver supplies the next transfer.
        transfers = [(name, first, second) for name in FORWARD_ZONES]
        transfers.extend([
            (REVERSE_ZONE, second, first),
            ("edge.example.", first, edge),
            ("customer.example.", second, edge),
        ])
        expected = set()
        for name, supplier, receiver in transfers:
            zone = self.ensure_zone(receiver, name, "secondary", [addresses[supplier]])
            path = self.zone_path(receiver, zone)
            self.client.api(path + "/actions/axfr", "POST", headers={"Izena-Expected-Version": zone["zone_context"]})
            current = self.client.api(self.zone_path(supplier, self.zones[supplier][name]))
            deadline = time.monotonic() + 20
            while True:
                replica = self.client.api(path)
                if replica["serial"] == current["serial"] and replica["rrsets"]:
                    expected.add((self.servers[supplier]["id"], current["id"],
                                  self.servers[receiver]["id"], replica["id"]))
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Transfer of {name} to {receiver} did not finish")
                time.sleep(0.5)

        print("Waiting for the Production zone directory...")
        directory = f"/environments/{self.environments['Production']['id']}/zones"
        self.client.api(directory + "/refresh", "POST")
        deadline = time.monotonic() + 60
        while True:
            grouped = {
                (source["server_id"], source["zone_id"], copy["server_id"], copy["zone"]["id"])
                for row in cursor_items(self.client, directory) if not row["unresolved"]
                for copy in row["copies"] for source in copy.get("suppliers", [])
            }
            if expected <= grouped:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("Production zone copies did not group after transfer")
            time.sleep(2)
        print("Production zones grouped, including reverse transfer and customer.example. relay.")
