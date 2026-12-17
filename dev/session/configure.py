"""Resolve development session settings and present the picker on a terminal."""

import os
from pathlib import Path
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
    first = int(os.environ.get("IZENA_HTTP_PORT", "8080"))
    if first + count - 1 > 65535:
        raise ValueError("REPLICAS would exceed the last available API port")
    ports = {"WEB_PORT": 5173, "OIDC_HOST_PORT": 26001, "LDAP_HOST_PORT": 27001}
    if database == "postgresql" and not os.environ.get("IZENA_DATABASE_URL"):
        ports["POSTGRES_HOST_PORT"] = 55432
    for provider in providers:
        ports.update(PROVIDERS[provider].ports)
    if telemetry == "lgtm":
        ports.update(GRAFANA_HOST_PORT=23000, OTLP_HOST_PORT=24318)
    for name, default in ports.items():
        key = f"IZENA_{name}"
        if first <= int(os.environ.get(key) or default) < first + count:
            raise ValueError(f"{key} conflicts with an API replica")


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
        check_replica_ports(replicas, database, providers, telemetry)
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError) as error:
        print(error, file=sys.stderr)
        return 2

    for warning in seed_configuration_errors(providers).values():
        print(f"Warning: {warning}", file=sys.stderr)
    # The launcher uses stdout for the screen and fd 4 for the selection.
    with os.fdopen(4, "w", encoding="utf-8") as output:
        print(":".join((database, ",".join(providers), version, telemetry, str(replicas))), file=output)
    return 0


def interactive_selection(database, database_configured, version, telemetry, replicas):
    error_message = "Could not open the development configurator. Set DNS_PROVIDERS directly."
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
