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
):
    fields = [
        ("heading", "Infrastructure"),
        ("database", choice_label("Database", DATABASES[database], database_configured)),
        ("telemetry", choice_label("Telemetry", "Off" if not telemetry else TELEMETRY[telemetry], telemetry_configured)),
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
            elif field == "telemetry" and not telemetry_configured:
                telemetry = change_choice(("", *TELEMETRY), telemetry, step)
            elif field == "powerdns_version" and not version_override:
                version = change_choice(versions, version, step)
        elif key == ord(" ") and field in PROVIDERS:
            selected.symmetric_difference_update((field,))
        elif key in (10, 13, curses.KEY_ENTER):
            return database, [provider for provider in PROVIDERS if provider in selected], version, telemetry
        elif key in (4, 27):
            return None


def main():
    try:
        database_override = configured_database()
        database = database_override or "postgresql"
        version = os.environ.get("PDNS_VERSION", "")
        telemetry = configured_telemetry()
        if wants_picker():
            selection = interactive_selection(database, bool(database_override), version, telemetry, bool(telemetry))
            if selection is None:
                return 130
            database, providers, version, telemetry = selection
        else:
            providers = parse_provider_selection(os.environ.get("DNS_PROVIDERS", ""))
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError) as error:
        print(error, file=sys.stderr)
        return 2

    for warning in seed_configuration_errors(providers).values():
        print(f"Warning: {warning}", file=sys.stderr)
    # The launcher uses stdout for the screen and fd 4 for the selection.
    with os.fdopen(4, "w", encoding="utf-8") as output:
        print(":".join((database, ",".join(providers), version, telemetry)), file=output)
    return 0


def interactive_selection(database, database_configured, version, telemetry, telemetry_configured):
    error_message = "Could not open the development configurator. Set DNS_PROVIDERS directly."
    if curses is None:
        raise RuntimeError(error_message)
    image_script = Path(__file__).resolve().parents[1] / "pdns-image.sh"
    versions = subprocess.check_output([image_script, "--versions"], text=True).split()
    try:
        return curses.wrapper(configure, database, database_configured, version, versions,
                              seed_configuration_errors(PROVIDERS), telemetry, telemetry_configured)
    except curses.error as error:
        raise RuntimeError(error_message) from error


if __name__ == "__main__":
    sys.exit(main())
