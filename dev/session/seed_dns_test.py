import contextlib
import io
import os
import unittest
from unittest.mock import Mock, call, patch

from seed_client import APIError
from seed_dns import DNSFixtures, cloudflare_settings


ACCOUNT = "a" * 32
DOMAIN = "example.test"
OWNER = "izena-demo-pool.example.test."
SERVERS = "/environments/cloudflare-fixtures/servers"
SERVER = SERVERS + "/server"
ZONES = SERVER + "/zones"
ZONE = ZONES + "/zone"


class CloudflareFixtureAPI:
    def __init__(self):
        self.server = None
        self.candidates = {}
        self.zone = None
        self.records = []
        self.calls = []
        self.concurrent_create = False
        self.concurrent_record_create = False
        self.two_zone_pages = False

    def page(self, path):
        if path != SERVERS:
            raise AssertionError(path)
        return [self.server] if self.server else []

    def api(self, path, method="GET", body=None, *, expected=None):
        self.calls.append((method, path))
        match method, path:
            case "POST", "/environments":
                return {"id": "cloudflare-fixtures", **body}
            case "POST", path if path == SERVERS:
                name = body["name"]
                connection = body["connection"]
                status = self.test_status(connection)
                if name == "cloudflare-demo":
                    self.server = {"id": "server", "name": name, "last_test_status": status, **connection}
                    return self.server
                self.candidates[name] = connection
                return {"id": name, "name": name, "last_test_status": status}
            case "PATCH", path if path == SERVER:
                self.server["secrets"] = body["connection"]["secrets"]
            case "DELETE", path if path == SERVER:
                self.server = None
            case "DELETE", path if path.startswith(SERVERS + "/"):
                del self.candidates[path.rsplit("/", 1)[1]]
            case "GET", path if path == ZONES:
                if self.two_zone_pages:
                    return {"items": [], "next_cursor": "page+2"}
                return {"items": [self.zone] if self.zone else []}
            case "GET", path if path == ZONES + "?cursor=page%2B2" and self.two_zone_pages:
                return {"items": [self.zone]}
            case "POST", path if path == ZONES:
                self.zone = {"id": "zone", **body}
                if self.concurrent_create:
                    raise APIError(method, path, 409)
                return self.zone
            case "GET", path if path == ZONE:
                return {"zone_context": "context", "records": self.records, "capabilities": {"write_records": True}}
            case "POST", path if path == ZONE + "/records":
                assert expected == "create.context"
                assert set(body) == {"name", "type", "ttl", "content", "comments", "options"}
                self.records.append(body)
                if self.concurrent_record_create:
                    self.concurrent_record_create = False
                    raise APIError(method, path, 409)
            case _:
                raise AssertionError((method, path))

    @staticmethod
    def test_status(connection):
        return "failed" if connection["secrets"]["token"] == "invalid-fixture-token" else "passed"


class CloudflareSeedTests(unittest.TestCase):
    def setUp(self):
        self.api = CloudflareFixtureAPI()
        self.demo = DNSFixtures(self.api, {}, {})

    def seed(self, token="fixture-token"):
        with contextlib.redirect_stdout(io.StringIO()):
            self.demo.seed_cloudflare((ACCOUNT, DOMAIN, token))

    def test_normalizes_cloudflare_account_and_zone(self):
        with patch.dict(os.environ, {
            "IZENA_CLOUDFLARE_API_TOKEN": "fixture-token",
            "IZENA_CLOUDFLARE_ACCOUNT_ID": ACCOUNT.upper(),
            "IZENA_CLOUDFLARE_ZONE": DOMAIN.upper() + ".",
        }, clear=True):
            self.assertEqual(cloudflare_settings(), (ACCOUNT, DOMAIN, "fixture-token"))

    def test_reuses_existing_zone_records_and_refreshes_the_token(self):
        self.api.concurrent_create = True
        self.api.concurrent_record_create = True
        self.api.records.append({"name": OWNER, "type": "A", "content": "192.0.2.11"})
        self.api.records.append({"name": "unrelated.example.test.", "type": "A", "content": "192.0.2.12"})
        self.seed()
        self.seed("replacement-token")
        self.assertEqual(self.api.calls.count(("POST", "/environments")), 1)
        self.assertEqual(self.api.calls.count(("POST", ZONES)), 1)
        self.assertEqual(self.api.calls.count(("POST", ZONE + "/records")), 2)
        self.assertEqual({record["content"] for record in self.api.records}, {
            "192.0.2.10", "192.0.2.11", "192.0.2.12", "2001:db8::10",
        })
        self.assertEqual(self.api.server["secrets"], {"token": "replacement-token"})
        self.assertEqual(self.api.candidates, {})

    def test_failed_replacement_keeps_the_working_connection(self):
        self.seed()
        self.api.calls.clear()
        with self.assertRaisesRegex(RuntimeError, "connection test failed"):
            self.seed("invalid-fixture-token")
        self.assertEqual(self.api.server["secrets"], {"token": "fixture-token"})
        self.assertEqual(self.api.candidates, {})
        self.assertNotIn(("PATCH", SERVER), self.api.calls)
        self.assertNotIn(("POST", ZONE + "/records"), self.api.calls)

    def test_reuses_zone_from_later_inventory_page(self):
        self.api.zone = {"id": "zone", "name": DOMAIN, "kind": "full"}
        self.api.two_zone_pages = True
        self.seed()
        self.assertIn(("GET", ZONES + "?cursor=page%2B2"), self.api.calls)
        self.assertNotIn(("POST", ZONES), self.api.calls)

    def test_failed_first_seed_does_not_keep_a_broken_connection(self):
        with self.assertRaisesRegex(RuntimeError, "connection test failed"):
            self.seed("invalid-fixture-token")
        self.assertIsNone(self.api.server)
        self.assertIsNone(self.api.zone)

    def test_refuses_conflicting_record_before_writing_any_dns_fixtures(self):
        self.api.zone = {"id": "zone", "name": DOMAIN, "kind": "full"}
        self.api.records.append({"name": OWNER, "type": "CNAME", "content": "elsewhere.example.test."})
        with self.assertRaisesRegex(RuntimeError, "reserved Cloudflare demo owner"):
            self.seed()
        self.assertNotIn(("POST", ZONE + "/records"), self.api.calls)

    def test_rejects_an_existing_connection_to_a_different_account(self):
        self.demo.environments["Cloudflare Fixtures"] = {"id": "cloudflare-fixtures"}
        self.api.server = {"name": "cloudflare-demo", "id": "server", "provider": "cloudflare",
                           "settings": {"account_id": "b" * 32}}
        with self.assertRaisesRegex(RuntimeError, "another provider or account"):
            self.seed()
        self.assertEqual(self.api.calls, [])


class PowerDNSSeedTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.demo = DNSFixtures(self.api, {}, {})
        self.demo.servers["primary"] = {"environment_id": "prod", "id": "server"}
        self.zone = {"zone_context": "context", "id": DOMAIN + ".", "name": DOMAIN + ".", "rrsets": []}
        self.demo.zones["primary"] = {self.zone["name"]: self.zone}
        self.target = "/environments/prod/servers/server/zones/example.test./rrsets"

    def test_shared_dnssec_rectifies_one_explicit_endpoint(self):
        self.demo.servers["primary"]["endpoints"] = [{"id": "first"}, {"id": "second"}]
        self.api.api.return_value = {"enabled": False}
        self.demo.secure("primary", self.zone)
        path = "/environments/prod/servers/server/zones/example.test."
        self.assertEqual(self.api.api.call_args_list, [
            call(path + "/dnssec"),
            call(path + "/dnssec", "PUT", {"enabled": True}, expected="context"),
            call(path + "/actions/rectify?endpoint_id=first", "POST", expected="context"),
        ])

    def test_replaces_default_soa_using_writable_record_fields(self):
        self.zone["rrsets"].append({
            "type": "SOA", "ttl": 3600, "resource_version": "soa-version",
            "records": [{
                "content": "a.misconfigured.dns.server.invalid. hostmaster.invalid. 1 2 3 4 5",
                "disabled": False,
            }],
        })

        self.demo.soa("primary", self.zone, "ns1.example.test.")

        self.api.api.assert_called_once_with(self.target, "PUT", {
            "name": self.zone["name"], "type": "SOA", "ttl": 3600,
            "records": [{"content": "ns1.example.test. hostmaster.northstar.example. 1 2 3 4 5"}],
            "comments": [],
        }, expected="soa-version")

    def test_seeds_automation_records_using_the_service_account(self):
        self.api.api.return_value = {"resource_version": "version"}
        self.demo.automation("fixture-token", "primary", self.zone["name"], "deployment", ['"ready"'])

        self.api.api.assert_called_once_with(self.target, "PUT", {
            "name": "deployment.example.test.", "type": "TXT", "ttl": 60,
            "records": [{"content": '"ready"'}], "comments": [],
        }, token="fixture-token", expected="create.context")
