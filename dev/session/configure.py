"""Resolve development session settings and present the picker on a terminal."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import textwrap

from providers import PROVIDERS, parse_provider_selection, seed_configuration_errors

try:
    import curses
except ImportError:
    curses = None


DATABASES = {"postgresql": "PostgreSQL", "sqlite": "SQLite"}
TELEMETRY = {"lgtm": "Grafana LGTM"}


def configured_database():
    url = os.environ.get("IZENA_DATABASE_URL", "")
    url_engine = ""
    if url.startswith(("postgres://", "postgresql://")):
        url_engine = "postgresql"
    elif url.startswith("file:///"):
        url_engine = "sqlite"
    elif url:
        raise ValueError("IZENA_DATABASE_URL must be a PostgreSQL URL or local file URL")

    engine = os.environ.get("DB_ENGINE") or url_engine
    if engine and engine not in DATABASES:
        raise ValueError("DB_ENGINE must be postgresql or sqlite")
    if url_engine and engine != url_engine:
        raise ValueError("DB_ENGINE and IZENA_DATABASE_URL select different backends")
    if url_engine and not os.environ.get("IZENA_ENCRYPTION_KEY_FILE"):
        raise ValueError("Set IZENA_ENCRYPTION_KEY_FILE to the persistent key for the supplied database")
    return engine


def configured_replicas(database):
    value = os.environ.get("REPLICAS") or "1"
    if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 65535:
        raise ValueError("REPLICAS must be a positive integer in the available port range")
    count = int(value)
    if database == "sqlite" and count != 1:
        raise ValueError("Multiple Izena replicas require PostgreSQL")
    return count


def check_replica_ports(count, database, providers, telemetry):
    metrics = os.environ.get("OTEL_METRICS_EXPORTER", "").lower().split(",")
    disabled = os.environ.get("OTEL_SDK_DISABLED", "").strip().lower() == "true"
    if count > 1 and telemetry != "lgtm" and not disabled and any(m.strip() == "prometheus" for m in metrics):
        raise ValueError("Multiple REPLICAS cannot share a Prometheus listener. Use TELEMETRY=lgtm or remove prometheus from OTEL_METRICS_EXPORTER.")
    supplied = os.environ.get("IZENA_DATABASE_URL")
    local_postgres = not supplied and database == "postgresql"
    # Disposable provider identities must never enter a supplied database.
    local_providers = not supplied and not os.environ.get("IZENA_IDENTITY_PROVIDERS_FILE")
    # Disabled fixtures keep their position in the launcher's port list.
    settings = [
        ("IZENA_HTTP_PORT", 8080, count),
        ("IZENA_WEB_PORT", 5173, 1),
        ("IZENA_POSTGRES_HOST_PORT", 55432, int(local_postgres)),
        ("IZENA_OIDC_HOST_PORT", 26001, int(local_providers)),
        ("IZENA_LDAP_HOST_PORT", 27001, int(local_providers)),
        ("IZENA_GRAFANA_HOST_PORT", 23000, int(telemetry == "lgtm")),
        ("IZENA_OTLP_HOST_PORT", 24318, int(telemetry == "lgtm")),
    ]
    for provider in providers:
        settings.extend((f"IZENA_{name}", port, 1) for name, port in PROVIDERS[provider].ports)
    ports = []
    reserved = {}
    for key, default, size in settings:
        if not size:
            ports.append(0)
            continue
        value = os.environ.get(key, str(default))
        if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 65535:
            raise ValueError(f"{key} must be a port between 1 and 65535")
        first = int(value)
        if first + size - 1 > 65535:
            raise ValueError(f"REPLICAS would exceed the last available port for {key}")
        for port in range(first, first + size):
            if port in reserved:
                raise ValueError(f"{key} conflicts with {reserved[port]} at port {port}")
            reserved[port] = key
        ports.append(first)

    # An unrelated process must not satisfy a replica's readiness probe.
    for port in reserved:
        with socket.socket() as check:
            check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                check.bind(("127.0.0.1", port))
            except OSError as error:
                raise ValueError(f"Cannot bind development port {port}: {error}") from None
    return ports


def local_login_enabled():
    methods = os.environ.get("IZENA_AUTH_METHOD_ORDER", "local,ldap")
    return any(method.strip() == "local" for method in methods.split(","))


def configured_telemetry():
    telemetry = os.environ.get("TELEMETRY", "")
    if telemetry and telemetry not in TELEMETRY:
        raise ValueError("TELEMETRY must be lgtm or empty")
    return telemetry


def wants_picker():
    return (
        "DNS_PROVIDERS" not in os.environ
        and os.environ.get("DEV_TUI", "true") == "true"
        and os.environ.get("TERM", "dumb") not in ("", "dumb")
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    )


def change_choice(options, value, step):
    return options[(options.index(value) + step) % len(options)]


def choice_label(label, value, configured):
    return f"{label}  {value} (configured)" if configured else f"{label}  < {value} >"


def movable(kind):
    return kind not in ("heading", "blank")


def move_focus(fields, focused, step):
    index = focused
    for _ in fields:
        index = (index + step) % len(fields)
        if movable(fields[index][0]):
            return index
    return focused


def menu_fields(
    database, database_configured, selected, version, version_override, seed_errors, telemetry, telemetry_configured,
    replicas, replicas_configured,
):
    fields = [
        ("heading", "Infrastructure"),
        ("database", choice_label("Database", DATABASES[database], database_configured)),
        ("telemetry", choice_label("Telemetry", "Off" if not telemetry else TELEMETRY[telemetry], telemetry_configured)),
        ("replicas", choice_label("Replicas", replicas, replicas_configured or database == "sqlite")),
        ("blank", ""),
        ("heading", "DNS providers"),
    ]
    warnings = []
    for provider, fixture in PROVIDERS.items():
        enabled = provider in selected
        box = "[x]" if enabled else "[ ]"
        warning = seed_errors.get(provider) if enabled else None
        status = "  ! Missing seed settings" if warning else ""
        fields.append((provider, f"{box} {fixture.name}{status}"))
        if warning:
            warnings.append(warning)
        if provider == "powerdns" and enabled:
            fields.append(("powerdns_version", choice_label("    Version", version, version_override)))
    return fields, warnings


def draw(screen, fields, focused, warnings):
    screen.erase()
    rows, columns = screen.getmaxyx()
    width = columns - 1
    top = 3
    if rows > top + 1 and width > 0:
        screen.addnstr(0, 0, "Configure development environment", width, curses.A_BOLD)
        screen.addnstr(1, 0, "Up/Down move  Left/Right change  Space toggle", width)
        warnings = [line for warning in warnings for line in textwrap.wrap(warning, width)][:rows - top - 2]
        visible = rows - top - 1 - len(warnings)
        first = max(0, min(focused - visible // 2, len(fields) - visible))
        for index, (kind, label) in enumerate(fields[first:first + visible], first):
            if kind == "blank":
                continue
            if kind == "heading":
                text, style = label, curses.A_BOLD
            else:
                text, style = f" {label} ", curses.A_REVERSE if index == focused else curses.A_NORMAL
            screen.addnstr(top + index - first, 0, text, width, style)
        for row, warning in enumerate(warnings, rows - 1 - len(warnings)):
            screen.addnstr(row, 0, warning, width, curses.A_BOLD)
        screen.addnstr(rows - 1, 0, "Enter start  Esc cancel", width)
    screen.refresh()


def configure(
    screen, database, database_configured, version_override, versions, seed_errors, telemetry, telemetry_configured,
    replicas=1, replicas_configured=False,
):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    if hasattr(curses, "set_escdelay"):
        curses.set_escdelay(100)
    version = version_override or versions[0]
    focused = None
    selected = set()

    while True:
        fields, warnings = menu_fields(
            database, database_configured, selected, version, version_override, seed_errors, telemetry, telemetry_configured,
            replicas, replicas_configured,
        )
        if focused is None:
            focused = next(index for index, field in enumerate(fields) if movable(field[0]))
        draw(screen, fields, focused, warnings)

        key = screen.getch()
        field, _ = fields[focused]
        if key == curses.KEY_UP:
            focused = move_focus(fields, focused, -1)
        elif key == curses.KEY_DOWN:
            focused = move_focus(fields, focused, 1)
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT):
            step = 1 if key == curses.KEY_RIGHT else -1
            if field == "database" and not database_configured:
                database = change_choice(tuple(DATABASES), database, step)
                if database == "sqlite":
                    replicas = 1
            elif field == "telemetry" and not telemetry_configured:
                telemetry = change_choice(("", *TELEMETRY), telemetry, step)
            elif field == "replicas" and not replicas_configured and database == "postgresql":
                replicas = max(1, replicas + step)
            elif field == "powerdns_version" and not version_override:
                version = change_choice(versions, version, step)
        elif key == ord(" ") and field in PROVIDERS:
            selected.symmetric_difference_update((field,))
        elif key in (10, 13, curses.KEY_ENTER):
            return database, [provider for provider in PROVIDERS if provider in selected], version, telemetry, replicas
        elif key in (4, 27):
            return None


def main():
    try:
        database_override = configured_database()
        database = database_override or "postgresql"
        replicas = configured_replicas(database)
        version = os.environ.get("PDNS_VERSION", "")
        telemetry = configured_telemetry()
        if wants_picker():
            selection = interactive_selection(database, bool(database_override) or replicas > 1, version, telemetry, replicas)
            if selection is None:
                return 130
            database, providers, version, telemetry, replicas = selection
        else:
            providers = parse_provider_selection(os.environ.get("DNS_PROVIDERS", ""))
        ports = check_replica_ports(replicas, database, providers, telemetry)
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError) as error:
        print(error, file=sys.stderr)
        return 2

    for warning in seed_configuration_errors(providers).values():
        print(f"Warning: {warning}", file=sys.stderr)
    # The launcher uses stdout for the screen and fd 4 for the selection.
    with os.fdopen(4, "w", encoding="utf-8") as output:
        print(
            database, ",".join(providers), version, telemetry, replicas,
            str(local_login_enabled()).lower(), *ports, sep=":", file=output,
        )
    return 0


def interactive_selection(database, database_configured, version, telemetry, replicas):
    error_message = "Could not open the development configurator. Set DEV_TUI=false."
    if curses is None:
        raise RuntimeError(error_message)
    image_script = Path(__file__).resolve().parents[1] / "pdns-image.sh"
    versions = subprocess.check_output([image_script, "--versions"], text=True).split()
    try:
        return curses.wrapper(configure, database, database_configured, version, versions,
                              seed_configuration_errors(PROVIDERS), telemetry, bool(telemetry),
                              replicas, bool(os.environ.get("REPLICAS")))
    except curses.error as error:
        raise RuntimeError(error_message) from error


if __name__ == "__main__":
    sys.exit(main())
