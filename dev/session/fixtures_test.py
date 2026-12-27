import os
import unittest
from unittest.mock import patch

from configure import check_replica_ports, configured_database, configured_replicas, curses
from providers import Selection, parse_provider_selection, seed_configuration_errors
from seed import main
from session_test import open_menu


class FixtureTests(unittest.TestCase):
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


    def test_replica_ports_include_only_selected_dns_fixtures(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            os.environ["IZENA_HTTP_PORT"] = "58080"
            check_replica_ports(2, "postgresql", [], "")
            with self.assertRaisesRegex(ValueError, "IZENA_PDNS_HOST_PORT"):
                check_replica_ports(2, "postgresql", ["powerdns"], "")
            os.environ["IZENA_HTTP_PORT"] = "58084"
            with self.assertRaisesRegex(ValueError, "IZENA_PDNS_PEER_HOST_PORT"):
                check_replica_ports(2, "postgresql", ["powerdns"], "")

            os.environ["IZENA_HTTP_PORT"] = "8080"
            os.environ["IZENA_PDNS_EDGE_HOST_PORT"] = "26001"
            with self.assertRaisesRegex(ValueError, "IZENA_PDNS_EDGE_HOST_PORT"):
                check_replica_ports(1, "sqlite", ["powerdns"], "")

    def test_provider_settings_share_a_single_selection(self):
        providers = parse_provider_selection("cloudflare,powerdns,cloudflare")
        self.assertEqual(providers, ["cloudflare", "powerdns"])
        with patch.dict(os.environ, {"IZENA_CLOUDFLARE_API_TOKEN": "fixture-token"}, clear=True):
            self.assertEqual(seed_configuration_errors(providers), {
                "cloudflare": "Cloudflare seeding requires IZENA_CLOUDFLARE_ACCOUNT_ID, IZENA_CLOUDFLARE_ZONE",
            })

    def test_embedded_database_is_single_instance_and_needs_no_listener(self):
        with patch.dict(os.environ, {}, clear=True), patch("configure.socket.socket"):
            self.assertEqual(configured_replicas("sqlite"), 1)
            os.environ["REPLICAS"] = "2"
            with self.assertRaisesRegex(ValueError, "PostgreSQL"):
                configured_replicas("sqlite")
            os.environ["IZENA_DATABASE_URL"] = "file:///tmp/development"
            self.assertEqual(check_replica_ports(1, "sqlite", [], ""), [8080, 5173, 0, 0, 0, 0, 0])
            del os.environ["IZENA_DATABASE_URL"]
            self.assertEqual(check_replica_ports(1, "sqlite", [], ""), [8080, 5173, 0, 26001, 27001, 0, 0])

    def test_local_file_database_requires_its_key_and_matching_engine(self):
        with patch.dict(os.environ, {"IZENA_DATABASE_URL": "file:///tmp/dev-db"}, clear=True):
            with self.assertRaisesRegex(ValueError, "IZENA_ENCRYPTION_KEY_FILE"):
                configured_database()
            os.environ["IZENA_ENCRYPTION_KEY_FILE"] = "/example/key"
            self.assertEqual(configured_database(), "sqlite")
        with patch.dict(os.environ, {
            "IZENA_DATABASE_URL": "postgresql://localhost/app",
            "DB_ENGINE": "sqlite",
        }, clear=True):
            with self.assertRaisesRegex(ValueError, "select different backends"):
                configured_database()


@unittest.skipIf(curses is None, "interactive picker needs curses")
class FixturePickerTests(unittest.TestCase):
    def test_switching_to_sqlite_restores_one_replica(self):
        keys = [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT]
        result, _ = open_menu(keys + [curses.KEY_UP, curses.KEY_UP, curses.KEY_RIGHT])
        self.assertEqual((result[0], result[2]), ("sqlite", 1))

    def test_picker_skips_headings_and_toggles_providers(self):
        with patch.dict(os.environ, {"PDNS_VERSION": "4.9.1"}, clear=True):
            fixtures = Selection(True)
        _, frames = open_menu([curses.KEY_UP, ord(" "), curses.KEY_UP, ord(" ")], fixtures=fixtures)
        self.assertEqual(fixtures.launcher_fields(), ("cloudflare,powerdns", "4.9.1"))
        self.assertIn("Version 4.9.1 (configured)", frames[-1])
