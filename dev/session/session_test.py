import contextlib
import io
import os
import unittest
from unittest.mock import Mock, call, patch

from configure import (
    check_replica_ports,
    configure,
    configured_database,
    configured_replicas,
    configured_telemetry,
    curses,
    local_login_enabled,
)
from providers import parse_provider_selection, seed_configuration_errors
from seed import ACCOUNTS, GROUPS, APIError, Demo, cloudflare_settings, main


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
        self.demo = Demo(self.api, {})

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
        self.demo = Demo(self.api, {})
        self.demo.servers["primary"] = {"environment_id": "prod", "id": "server"}
        self.zone = {"zone_context": "context", "id": DOMAIN + ".", "name": DOMAIN + ".", "rrsets": []}
        self.demo.zones["primary"] = {self.zone["name"]: self.zone}
        self.target = "/environments/prod/servers/server/zones/example.test./rrsets"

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


class DevSeedSelectionTests(unittest.TestCase):
    def test_seed_uses_the_running_session_and_only_issues_missing_credentials(self):
        config = {"identity_fixtures": False, "local_login": False, "dns_providers": []}
        client = Mock()
        catalog = {
            "/users": [],
            "/groups": [{"name": name, "id": name, "member_ids": []} for name, _, _ in GROUPS],
            "/service-accounts": [
                {"id": name, "name": name, "status": "active" if name == "deployment-pipeline" else "disabled"}
                for name, _ in ACCOUNTS
            ],
        }
        catalog["/environments"] = [{"name": name, "id": name} for name in ("Production", "Staging", "Sandbox")]
        client.page.side_effect = catalog.__getitem__
        credentials = Mock(side_effect=[[{"name": "GitHub Actions staging"}], {"id": "previous"}, None])
        client.api.side_effect = lambda path, *args: [] if path.endswith("/grants") else credentials(path, *args)
        with patch("sys.argv", ["seed.py"]), patch("seed.load_session", return_value=config), \
                patch("seed.Client", return_value=client), \
                patch("seed.cloudflare_settings", side_effect=AssertionError("Unexpected credentials lookup")), \
                contextlib.redirect_stdout(io.StringIO()):
            main()

        client.authenticate.assert_called_once_with(config)
        path = "/service-accounts/deployment-pipeline/tokens"
        self.assertEqual(credentials.call_args_list, [
            call(path),
            call(path, "POST", {"name": "Previous runner"}),
            call(path + "/previous/disable", "POST"),
        ])

    def test_reseed_creates_only_missing_mappings_for_available_sources(self):
        client = Mock()
        users = [
            ("Elliot Reed", "elliot.reed@demo.example.test", "local"),
            ("Elowen Pike", "elowen.pike@example.test", "oidc"),
            ("Maren Ashcroft", "maren.ashcroft@example.test", "ldap"),
        ]
        catalog = {
            "/environments": [{"name": name} for name in ["Production", "Staging", "Sandbox"]],
            "/users": [{
                "id": "Elowen Pike", "email": "elowen.pike@example.test",
                "identity_provider": "oidc", "status": "active",
            }],
            "/groups": [{
                "id": "existing",
                "name": "Renamed engineering group",
                "directory_source": {"provider": "oidc", "group": "engineering"},
            }, {
                "id": "mixed", "name": "Team", "member_ids": ["manual"],
            }],
            "/service-accounts": [],
        }
        client.page.side_effect = catalog.__getitem__
        client.api.side_effect = [
            {"directory_providers": ["oidc"]},
            {},
            {"id": "support"},
            [{"principal_kind": "user", "principal_id": "Elowen Pike"}],
        ]
        groups = [("Team", "", ["elliot.reed", "elowen.pike", "maren.ashcroft"])]
        with patch.multiple("seed", USERS=users, GROUPS=groups, ACCOUNTS=[]), \
                contextlib.redirect_stdout(io.StringIO()):
            Demo(client, {"identity_fixtures": True, "local_login": False}).directory()

        self.assertEqual(client.api.call_args_list, [
            call("/groups?limit=1"),
            call("/groups/mixed/members", "PUT", {"user_ids": ["Elowen Pike", "manual"]}),
            call("/groups", "POST", {
                "name": "OIDC Support",
                "directory_source": {"provider": "oidc", "group": "support"},
            }),
            call("/system/administrators"),
        ])

    def test_requires_token_only_when_cloudflare_is_selected(self):
        with patch("sys.argv", ["seed.py"]), \
                patch("seed.load_session", return_value={"dns_providers": ["cloudflare"]}), \
                patch.dict(os.environ, {}, clear=True), patch("seed.Client") as client:
            with self.assertRaisesRegex(RuntimeError, "requires IZENA_CLOUDFLARE_API_TOKEN"):
                main()
        client.assert_not_called()

    def test_reports_the_missing_variables_before_authenticating(self):
        with patch("sys.argv", ["seed.py"]), \
                patch("seed.load_session", return_value={"dns_providers": ["cloudflare"]}), \
                patch.dict(os.environ, {"IZENA_CLOUDFLARE_API_TOKEN": "fixture-token"}, clear=True), \
                patch("seed.Client") as client:
            with self.assertRaisesRegex(RuntimeError, "requires IZENA_CLOUDFLARE_ACCOUNT_ID, IZENA_CLOUDFLARE_ZONE"):
                main()
        client.assert_not_called()


class MenuScreen:
    def __init__(self, keys):
        self.keys = iter(keys)
        self.frame = {}
        self.frames = []

    def erase(self):
        self.frame = {}

    def getmaxyx(self):
        return 24, 80

    def addnstr(self, row, column, text, width, attr=0):
        self.frame[row] = text[:width]

    def refresh(self):
        self.frames.append(" ".join(" ".join(self.frame.values()).split()))

    def getch(self):
        return next(self.keys)


class SessionConfigurationTests(unittest.TestCase):
    def test_local_login_distinguishes_default_and_disabled_passwords(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(local_login_enabled())
            for order, enabled in (("", False), ("ldap", False), ("ldap, local", True)):
                os.environ["IZENA_AUTH_METHOD_ORDER"] = order
                self.assertEqual(local_login_enabled(), enabled, order)

    def test_replica_count_and_port_validation(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            self.assertEqual(configured_replicas("sqlite"), 1)
            self.assertEqual(check_replica_ports(1, "postgresql", [], ""), [8080, 5173, 55432, 26001, 27001, 0, 0])
            with patch.dict(os.environ, {"OTEL_METRICS_EXPORTER": "otlp, prometheus"}):
                with self.assertRaisesRegex(ValueError, "Prometheus listener"):
                    check_replica_ports(2, "postgresql", [], "")
                check_replica_ports(2, "postgresql", [], "lgtm")
                os.environ["OTEL_SDK_DISABLED"] = "true"
                check_replica_ports(2, "postgresql", [], "")
            os.environ["REPLICAS"] = "3"
            self.assertEqual(configured_replicas("postgresql"), 3)
            with self.assertRaisesRegex(ValueError, "PostgreSQL"):
                configured_replicas("sqlite")
            for value in ("0", "-2", "2.5", "x", "65536"):
                os.environ["REPLICAS"] = value
                with self.assertRaisesRegex(ValueError, "REPLICAS"):
                    configured_replicas("postgresql")
            os.environ["IZENA_HTTP_PORT"] = "65534"
            check_replica_ports(2, "postgresql", [], "")
            with self.assertRaisesRegex(ValueError, "last available"):
                check_replica_ports(3, "postgresql", [], "")
            os.environ["IZENA_WEB_PORT"] = "65535"
            with self.assertRaisesRegex(ValueError, "IZENA_WEB_PORT"):
                check_replica_ports(2, "postgresql", [], "")

    def test_replica_ports_include_only_selected_dns_fixtures(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            os.environ["IZENA_HTTP_PORT"] = "58080"
            check_replica_ports(2, "postgresql", [], "")
            with self.assertRaisesRegex(ValueError, "IZENA_PDNS_HOST_PORT"):
                check_replica_ports(2, "postgresql", ["powerdns"], "")

            os.environ["IZENA_HTTP_PORT"] = "8080"
            os.environ["IZENA_PDNS_EDGE_HOST_PORT"] = "26001"
            with self.assertRaisesRegex(ValueError, "IZENA_PDNS_EDGE_HOST_PORT"):
                check_replica_ports(1, "sqlite", ["powerdns"], "")

    def test_replica_ports_include_only_enabled_fixtures(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            for value in ("0", "99999", "8081", "localhost:8080", ""):
                os.environ["IZENA_WEB_PORT"] = value
                with self.assertRaisesRegex(ValueError, "IZENA_WEB_PORT"):
                    check_replica_ports(2, "postgresql", [], "")
            os.environ["IZENA_WEB_PORT"] = "05175"
            self.assertEqual(check_replica_ports(2, "postgresql", [], "")[1], 5175)
            os.environ["IZENA_WEB_PORT"] = "9464"
            os.environ["IZENA_OTLP_HOST_PORT"] = "8081"
            check_replica_ports(2, "postgresql", [], "")
            with self.assertRaisesRegex(ValueError, "IZENA_OTLP_HOST_PORT"):
                check_replica_ports(2, "postgresql", [], "lgtm")

    def test_identity_ports_respect_configured_providers_and_external_database(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            os.environ["IZENA_OIDC_HOST_PORT"] = "8081"
            with self.assertRaisesRegex(ValueError, "IZENA_OIDC_HOST_PORT"):
                check_replica_ports(2, "postgresql", [], "")
            os.environ["IZENA_OIDC_HOST_PORT"] = "27001"
            with self.assertRaisesRegex(ValueError, "IZENA_LDAP_HOST_PORT"):
                check_replica_ports(2, "postgresql", [], "")
            os.environ["IZENA_LDAP_HOST_PORT"] = "27002"
            self.assertEqual(check_replica_ports(2, "postgresql", [], "lgtm"), [8080, 5173, 55432, 27001, 27002, 23000, 24318])
            os.environ["IZENA_OIDC_HOST_PORT"] = "8081"
            os.environ["IZENA_IDENTITY_PROVIDERS_FILE"] = "/run/izena/providers"
            self.assertEqual(check_replica_ports(2, "postgresql", [], ""), [8080, 5173, 55432, 0, 0, 0, 0])
            del os.environ["IZENA_IDENTITY_PROVIDERS_FILE"]
            os.environ["IZENA_DATABASE_URL"] = "postgres://app@localhost/dev"
            self.assertEqual(check_replica_ports(2, "postgresql", [], ""), [8080, 5173, 0, 0, 0, 0, 0])

    def test_configured_database_skips_the_local_listener(self):
        with patch.dict(os.environ, {"IZENA_POSTGRES_HOST_PORT": "8081"}, clear=True), patch("configure.socket.socket"):
            with self.assertRaisesRegex(ValueError, "IZENA_POSTGRES_HOST_PORT"):
                check_replica_ports(2, "postgresql", [], "")
            os.environ["IZENA_DATABASE_URL"] = "postgres://app@localhost/dev"
            self.assertEqual(check_replica_ports(2, "postgresql", [], "lgtm"), [8080, 5173, 0, 0, 0, 23000, 24318])
            os.environ["IZENA_DATABASE_URL"] = "file:///tmp/development"
            self.assertEqual(check_replica_ports(1, "sqlite", [], ""), [8080, 5173, 0, 0, 0, 0, 0])
            del os.environ["IZENA_DATABASE_URL"]
            self.assertEqual(check_replica_ports(1, "sqlite", [], ""), [8080, 5173, 0, 26001, 27001, 0, 0])

    def test_busy_port_rejected_before_startup(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket") as sock:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError("in use")
            with self.assertRaisesRegex(ValueError, "Cannot bind development port 8080"):
                check_replica_ports(1, "postgresql", [], "")

    def test_supplied_database_url_and_persistent_key(self):
        for engine, url in (("sqlite", "file:///tmp/dev-db"), ("postgresql", "postgresql://localhost/app")):
            with self.subTest(engine=engine), patch.dict(os.environ, {"IZENA_DATABASE_URL": url}, clear=True):
                with self.assertRaisesRegex(ValueError, "IZENA_ENCRYPTION_KEY_FILE"):
                    configured_database()
                os.environ["IZENA_ENCRYPTION_KEY_FILE"] = "/example/key"
                self.assertEqual(configured_database(), engine)
        with patch.dict(os.environ, {"IZENA_DATABASE_URL": "https://example.test/app"}, clear=True):
            with self.assertRaisesRegex(ValueError, "IZENA_DATABASE_URL"):
                configured_database()
        with patch.dict(os.environ, {
            "IZENA_DATABASE_URL": "postgresql://localhost/app",
            "DB_ENGINE": "sqlite",
        }, clear=True):
            with self.assertRaisesRegex(ValueError, "select different backends"):
                configured_database()

    def test_telemetry_selects_only_the_lgtm_fixture(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(configured_telemetry(), "")
        with patch.dict(os.environ, {"TELEMETRY": "lgtm"}, clear=True):
            self.assertEqual(configured_telemetry(), "lgtm")
        with patch.dict(os.environ, {"TELEMETRY": "jaeger"}, clear=True):
            with self.assertRaisesRegex(ValueError, "TELEMETRY must be lgtm or empty"):
                configured_telemetry()

    def test_provider_settings_share_a_single_selection(self):
        providers = parse_provider_selection("cloudflare,powerdns,cloudflare")
        self.assertEqual(providers, ["cloudflare", "powerdns"])
        with patch.dict(os.environ, {"IZENA_CLOUDFLARE_API_TOKEN": "fixture-token"}, clear=True):
            self.assertEqual(seed_configuration_errors(providers), {
                "cloudflare": "Cloudflare seeding requires IZENA_CLOUDFLARE_ACCOUNT_ID, IZENA_CLOUDFLARE_ZONE",
            })


@unittest.skipIf(curses is None, "interactive picker needs curses")
class SessionPickerTests(unittest.TestCase):
    def open_menu(self, keys, telemetry="", telemetry_configured=False, replicas=1, replicas_configured=False):
        screen = MenuScreen([*keys, 10])
        with patch("configure.curses.curs_set"), patch("configure.curses.set_escdelay", create=True):
            result = configure(
                screen, "postgresql", False, "", ["4.9.1"], {}, telemetry, telemetry_configured, replicas, replicas_configured,
            )
        return result, screen.frames

    def test_menu_groups_telemetry_with_the_database(self):
        result, frames = self.open_menu([curses.KEY_DOWN, curses.KEY_RIGHT, curses.KEY_DOWN, curses.KEY_DOWN, ord(" ")])

        self.assertEqual(result, ("postgresql", ["powerdns"], "4.9.1", "lgtm", 1))
        self.assertIn("Database < PostgreSQL > Telemetry < Off > Replicas < 1 >", frames[0])
        self.assertIn("Telemetry < Grafana LGTM >", frames[-1])

    def test_compact_picker_keeps_the_focused_field_visible(self):
        with patch.object(MenuScreen, "getmaxyx", return_value=(5, 80)):
            _, frames = self.open_menu([curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT])
        self.assertIn("Database", frames[0])
        self.assertIn("Replicas < 2 >", frames[-1])
        self.assertIn("Esc cancel", frames[-1])

    def test_switching_to_sqlite_restores_one_replica(self):
        keys = [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT]
        result, _ = self.open_menu(keys)
        self.assertEqual(result[4], 2)
        result, _ = self.open_menu(keys + [curses.KEY_UP, curses.KEY_UP, curses.KEY_RIGHT])
        self.assertEqual((result[0], result[4]), ("sqlite", 1))

    def test_space_leaves_the_telemetry_switch_unchanged(self):
        result, frames = self.open_menu([curses.KEY_DOWN, ord(" ")])

        self.assertEqual(result[3], "")
        self.assertIn("Telemetry < Off >", frames[-1])

    def test_configured_telemetry_does_not_change(self):
        result, frames = self.open_menu([curses.KEY_DOWN, curses.KEY_LEFT], "lgtm", True)

        self.assertEqual(result[3], "lgtm")
        self.assertIn("Grafana LGTM (configured)", frames[-1])

    def test_up_from_the_database_skips_the_section_headings(self):
        result, _ = self.open_menu([curses.KEY_UP, ord(" ")])
        self.assertEqual(result[1], ["cloudflare"])

    def test_picker_respects_configured_replicas_and_cancel(self):
        result, _ = self.open_menu(
            [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT], replicas=2, replicas_configured=True,
        )
        self.assertEqual(result[4], 2)
        result, _ = self.open_menu([27])
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
