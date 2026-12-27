#!/usr/bin/env python3
"""Optionally populate a running, disposable make dev session via its public API."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import urllib.parse

from product import FIXTURES
from seed_client import APIError, Client, catalog, ensure_environment

ROOT = Path(__file__).resolve().parents[2]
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
    ("Platform Operations", "Platform owners and on-call operations.",
     ["avery.blythe", "maren.ashcroft", "casey.rivera"]),
    ("Application Developers", "Teams managing development infrastructure.",
     ["bruno.keene", "nolan.quill", "dana.sato"]),
    ("Security Review", "Infrastructure and audit reviewers.",
     ["elowen.pike", "opal.rourke"]),
    ("Customer Support", "Support for customer-facing services.",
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
    ("deployment-pipeline", "Staging deployments."),
    ("application-sync", "Production application synchronization."),
    ("monitoring", "Read-only inventory and availability monitoring."),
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
    config = {
        "pid": pid,
        "directory": str(Path(directory).resolve()),
        "public_url": os.environ["IZENA_PUBLIC_URL"],
        "bootstrap_service_account_secret_file": os.environ["IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE"],
        "local_login": os.environ["IZENA_DEV_LOCAL_LOGIN"] == "true",
        "identity_fixtures": int(os.environ["IZENA_OIDC_HOST_PORT"]) > 0,
        "password_min_length": int(os.environ.get("IZENA_PASSWORD_MIN_LENGTH", "12")),
        "password_max_length": int(os.environ.get("IZENA_PASSWORD_MAX_LENGTH", "72")),
    }
    if FIXTURES:
        config.update(FIXTURES.registration())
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
    if FIXTURES:
        endpoints.extend(FIXTURES.local_endpoints(config))
    for name in endpoints:
        url = urllib.parse.urlsplit(config.get(name, ""))
        if (url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1"}
                or url.username or url.password or url.query or url.fragment
                or url.path not in {"", "/"}):
            raise RuntimeError("Missing or invalid local fixture endpoint. Restart make dev before seeding.")
    return config


class Demo:
    def __init__(self, client, config):
        self.client = client
        self.config = config
        self.environments = {}
        self.users = {}
        self.groups = {}
        self.accounts = {}
        self.new_accounts = set()

    def directory(self):
        api = self.client.api
        self.environments = catalog(self.client, "/environments", "name")
        for name in ["Production", "Staging", "Sandbox"]:
            ensure_environment(self.client, self.environments, name)
        # Only the disposable connectors use these demo identities and group claims.
        directory_providers = set()
        if self.config["identity_fixtures"]:
            directory_providers.update(api("/groups?limit=1").get("directory_providers", []))
        providers = directory_providers | ({"local"} if self.config["local_login"] else set())
        existing = self.client.page("/users")
        users = {}
        for name, email, provider in USERS:
            if provider not in providers:
                continue
            matches = [user for user in existing if user["identity_provider"] == provider
                       and user["email"].strip().lower() == email.strip().lower()]
            if len(matches) > 1:
                raise RuntimeError(f"Multiple {provider} users match demo identity {email}")
            if matches:
                user = matches[0]
            else:
                body = {"display_name": name, "email": email, "identity_provider": provider}
                if provider == "local":
                    body["password"] = self.client.new_password()
                user = api("/users", "POST", body)
            users[email.split("@")[0]] = user
        elliot = users.get("elliot.reed")
        if elliot and elliot["status"] != "disabled":
            api(f"/users/{elliot['id']}/disable", "POST")
        groups = catalog(self.client, "/groups", "name")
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
        self.accounts = catalog(self.client, "/service-accounts", "name")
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

    def access(self, selected=()):
        api = self.client.api
        grants = {
            "Production": [
                ("group", "Platform Operations", "owner", ()),
                ("group", "Security Review", "viewer", ()),
                ("user", "avery.blythe", "owner", ()),
                ("user", "bruno.keene", "viewer", ()),
                ("user", "elowen.pike", "admin", ()),
                ("service_account", "monitoring", "viewer", ()),
            ],
            "Staging": [
                ("group", "Platform Operations", "admin", ()),
                ("group", "Application Developers", "operator", ()),
                ("group", "Security Review", "viewer", ()),
                ("user", "avery.blythe", "owner", ()),
                ("user", "casey.rivera", "admin", ()),
                ("service_account", "deployment-pipeline", "admin", ()),
                ("service_account", "monitoring", "viewer", ()),
            ],
            "Sandbox": [
                ("group", "Platform Operations", "owner", ()),
                ("group", "Application Developers", "operator", ()),
                ("group", "Security Review", "viewer", ()),
            ],
        }
        for environment, kind, name, role, targets in selected:
            if not targets:
                raise RuntimeError("Missing selected demo grant targets")
            grants[environment].append((kind, name, role, targets))
        directories = {"user": self.users, "group": self.groups,
                       "service_account": self.accounts}
        for environment, entries in grants.items():
            path = f"/environments/{self.environments[environment]['id']}/grants"
            existing = {(g["principal_kind"], g["principal_id"], g["role"])
                        for g in api(path)}
            for kind, name, role, targets in entries:
                if kind == "user" and name not in self.users:
                    continue
                principal = directories[kind][name]["id"]
                if (kind, principal, role) not in existing:
                    body = {"principal_kind": kind, "principal_id": principal,
                            "role": role, "scope": "selected_items" if targets else "environment"}
                    if targets:
                        body["targets"] = targets
                    api(path, "POST", body)
        print("Demo access grants ready.")

    def credentials(self, automation=()):
        api = self.client.api
        token_specs = {
            "deployment-pipeline": [("GitHub Actions staging", False),
                                    ("Previous runner", True)],
            "application-sync": [("Production application sync", False)],
            "monitoring": [("Inventory collector", False),
                           ("Paused availability check", True), ("Demo inventory collector", False)],
            "legacy-importer": [("Legacy migration job", True)],
        }
        on_issue = {}
        for name, label, action in automation:
            token_specs[name].append((label, False))
            on_issue[name, label] = action
        for name, specifications in token_specs.items():
            account = self.accounts[name]
            if account["status"] == "disabled":
                continue
            path = f"/service-accounts/{account['id']}/tokens"
            existing = api(path)
            for label, disabled in specifications:
                matches = [token for token in existing if token["name"] == label]
                if matches:
                    expected = "disabled" if disabled else "active"
                    if any(token["status"] != expected for token in matches):
                        raise RuntimeError(f"Expected {name} token '{label}' to be {expected}. Check it before reseeding.")
                    continue
                issued = api(path, "POST", {"name": label})
                if (name, label) in on_issue:
                    on_issue[name, label](issued["token"])
                if disabled:
                    api(path + "/" + issued["id"] + "/disable", "POST")
            if name == "deployment-pipeline" and name in self.new_accounts:
                retired = api(path, "POST", {"name": "Retired runner"})
                api(path + "/" + retired["id"], "DELETE")
        legacy = self.accounts["legacy-importer"]
        if legacy["status"] != "disabled":
            api(f"/service-accounts/{legacy['id']}/disable", "POST")
        print("Active and disabled credentials ready; secrets are not printed or retained.")

    def run(self, settings):
        self.directory()
        resources = FIXTURES.seed_resources(self) if FIXTURES else None
        self.access(resources.grants() if resources else ())
        self.credentials(resources.workflows() if resources else ())
        if resources:
            resources.finish(settings)
        environment = self.environments["Production"]["id"]
        page = FIXTURES.LANDING_PAGE if FIXTURES else ""
        print(f"Demo ready: {self.client.origin}/environments/{environment}/{page}")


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
        settings = FIXTURES.seed_settings(config) if FIXTURES else None
        client = Client(config)
        client.authenticate(config)
        Demo(client, config).run(settings)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        # Authentication responses and request bodies can contain credentials.
        # Only our bounded error messages or exception class reach the terminal.
        message = str(error) if isinstance(error, (APIError, RuntimeError)) else type(error).__name__
        print("Demo seed failed: " + message, file=sys.stderr)
        sys.exit(1)
