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
from seed import ACCOUNTS, GROUPS, Demo, main
from seed_client import cursor_items


class DevSeedSelectionTests(unittest.TestCase):
    def test_seed_uses_the_running_session_and_only_issues_missing_credentials(self):
        config = {"identity_fixtures": False, "local_login": False}
        client = Mock()
        catalog = {
            "/users": [],
            "/groups": [{"name": name, "id": name, "member_ids": []} for name, _, _ in GROUPS],
            "/service-accounts": [
                {"id": name, "name": name, "status": "active" if name == "deployment-pipeline" else "disabled"}
                for name, _ in ACCOUNTS
            ],
        }
        catalog["/environments"] = [{"name": name, "id": name} for name in ("Production", "Staging")]
        client.page.side_effect = catalog.__getitem__
        credentials = Mock(side_effect=[[{"name": "GitHub Actions staging", "status": "active"}], {"id": "previous"}, None])
        grants = {name: [] for name in ("Production", "Staging", "Sandbox")}

        def request(path, *args):
            if path == "/environments":
                self.assertEqual(args, ("POST", {"name": "Sandbox"}))
                created = {"name": "Sandbox", "id": "Sandbox"}
                catalog[path].append(created)
                return created
            if not path.endswith("/grants"):
                return credentials(path, *args)
            entries = grants[path.split("/")[2]]
            if not args:
                return entries
            method, body = args
            self.assertEqual(method, "POST")
            entries.append(body)

        client.api.side_effect = request
        with patch.dict(os.environ, {}, clear=True), patch("sys.argv", ["seed.py"]), patch("seed.load_session", return_value=config), \
                patch("seed.Client", return_value=client), \
                contextlib.redirect_stdout(io.StringIO()):
            main()

        client.authenticate.assert_called_once_with(config)
        self.assertEqual([len(entries) for entries in grants.values()], [3, 5, 3])
        self.assertTrue(all(entry["principal_kind"] != "user"
                            for entries in grants.values() for entry in entries))
        self.assertIn({"principal_kind": "service_account", "principal_id": "monitoring",
                       "role": "viewer", "scope": "environment"}, grants["Production"])
        with contextlib.redirect_stdout(io.StringIO()):
            demo = Demo(client, config)
            demo.directory()
            demo.access()
        self.assertEqual([len(entries) for entries in grants.values()], [3, 5, 3])
        self.assertEqual(len(catalog["/environments"]), 3)
        path = "/service-accounts/deployment-pipeline/tokens"
        self.assertEqual(credentials.call_args_list, [
            call(path),
            call(path, "POST", {"name": "Previous runner"}),
            call(path + "/previous/disable", "POST"),
        ])
        credentials.reset_mock()
        credentials.side_effect = [[{"name": "GitHub Actions staging", "status": "active"},
                                    {"name": "Previous runner", "status": "active"}]]
        with self.assertRaisesRegex(RuntimeError, "Previous runner.*disabled"):
            demo.credentials()
        credentials.assert_called_once_with(path)

    def test_cursor_pagination_follows_empty_pages_and_stops_on_repetition(self):
        client = Mock()
        first = {"items": [], "next_cursor": "page+2"}
        client.api.side_effect = [first, {"items": [1], "next_cursor": None}]
        self.assertEqual(list(cursor_items(client, "/items")), [1])
        self.assertEqual(client.api.call_args_list, [call("/items"), call("/items?cursor=page%2B2")])
        client.api.side_effect = [first, first]
        with self.assertRaisesRegex(RuntimeError, "repeated"):
            list(cursor_items(client, "/items"))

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
                "id": "Elowen Pike", "email": "Elowen.Pike@example.test",
                "identity_provider": "oidc", "status": "active",
            }, {
                "id": "local", "email": "elowen.pike@example.test",
                "identity_provider": "local", "status": "active",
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


def open_menu(keys, telemetry="", telemetry_configured=False, replicas=1, replicas_configured=False, fixtures=None):
    screen = MenuScreen([*keys, 10])
    with patch("configure.curses.curs_set"), patch("configure.curses.set_escdelay", create=True):
        result = configure(screen, "postgresql", False, telemetry, telemetry_configured,
                           replicas, replicas_configured, fixtures)
    return result, screen.frames

class SessionConfigurationTests(unittest.TestCase):
    def test_local_login_distinguishes_default_and_disabled_passwords(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(local_login_enabled())
            for order, enabled in (("", False), ("ldap", False), ("ldap, local", True)):
                os.environ["IZENA_AUTH_METHOD_ORDER"] = order
                self.assertEqual(local_login_enabled(), enabled, order)

    def test_replica_count_and_port_validation(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            self.assertEqual(configured_replicas("postgresql"), 1)
            self.assertEqual(check_replica_ports(1, "postgresql", [], ""), [8080, 5173, 55432, 26001, 27001, 0, 0])
            with patch.dict(os.environ, {"OTEL_METRICS_EXPORTER": "otlp, prometheus"}):
                with self.assertRaisesRegex(ValueError, "Prometheus listener"):
                    check_replica_ports(2, "postgresql", [], "")
                check_replica_ports(2, "postgresql", [], "lgtm")
                os.environ["OTEL_SDK_DISABLED"] = "true"
                check_replica_ports(2, "postgresql", [], "")
            os.environ["REPLICAS"] = "3"
            self.assertEqual(configured_replicas("postgresql"), 3)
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

    def test_busy_port_rejected_before_startup(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket") as sock:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError("in use")
            with self.assertRaisesRegex(ValueError, "Cannot bind development port 8080"):
                check_replica_ports(1, "postgresql", [], "")

    def test_supplied_database_url_and_persistent_key(self):
        with patch.dict(os.environ, {"IZENA_DATABASE_URL": "postgresql://localhost/app"}, clear=True):
            with self.assertRaisesRegex(ValueError, "IZENA_ENCRYPTION_KEY_FILE"):
                configured_database()
            os.environ["IZENA_ENCRYPTION_KEY_FILE"] = "/example/key"
            self.assertEqual(configured_database(), "postgresql")
        with patch.dict(os.environ, {"IZENA_DATABASE_URL": "https://example.test/app"}, clear=True):
            with self.assertRaisesRegex(ValueError, "IZENA_DATABASE_URL"):
                configured_database()

    def test_telemetry_selects_only_the_lgtm_fixture(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(configured_telemetry(), "")
        with patch.dict(os.environ, {"TELEMETRY": "lgtm"}, clear=True):
            self.assertEqual(configured_telemetry(), "lgtm")
        with patch.dict(os.environ, {"TELEMETRY": "jaeger"}, clear=True):
            with self.assertRaisesRegex(ValueError, "TELEMETRY must be lgtm or empty"):
                configured_telemetry()


@unittest.skipIf(curses is None, "interactive picker needs curses")
class SessionPickerTests(unittest.TestCase):
    def test_menu_groups_telemetry_with_the_database(self):
        result, frames = open_menu([curses.KEY_DOWN, curses.KEY_RIGHT, curses.KEY_DOWN, curses.KEY_RIGHT])
        self.assertEqual(result, ("postgresql", "lgtm", 2))
        self.assertIn("Database", frames[0])
        self.assertIn("PostgreSQL", frames[0])
        self.assertIn("Telemetry < Off > Replicas < 1 >", frames[0])
        self.assertIn("Telemetry < Grafana LGTM >", frames[-1])

    def test_compact_picker_keeps_the_focused_field_visible(self):
        with patch.object(MenuScreen, "getmaxyx", return_value=(5, 80)):
            result, frames = open_menu([curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT])
        self.assertEqual(result, ("postgresql", "", 2))
        self.assertIn("Database", frames[0])
        self.assertIn("Replicas < 2 >", frames[-1])
        self.assertIn("Esc cancel", frames[-1])

    def test_space_leaves_the_telemetry_switch_unchanged(self):
        result, frames = open_menu([curses.KEY_DOWN, ord(" ")])

        self.assertEqual(result[1], "")
        self.assertIn("Telemetry < Off >", frames[-1])

    def test_configured_telemetry_does_not_change(self):
        result, frames = open_menu([curses.KEY_DOWN, curses.KEY_LEFT], "lgtm", True)

        self.assertEqual(result[1], "lgtm")
        self.assertIn("Grafana LGTM (configured)", frames[-1])

    def test_picker_respects_configured_replicas_and_cancel(self):
        result, _ = open_menu(
            [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT], replicas=2, replicas_configured=True,
        )
        self.assertEqual(result[2], 2)
        result, _ = open_menu([27])
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
