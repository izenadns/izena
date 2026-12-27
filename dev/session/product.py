"""Development backends and optional application fixtures."""

import sys
from pathlib import Path

import providers as FIXTURES


def sqlite_url(directory, role):
    name = {"main": "database", "bootstrap": "database-bootstrap"}[role]
    return (Path(directory) / name).resolve().as_uri()


DATABASES = {
    "postgresql": ("PostgreSQL", ("postgres://", "postgresql://"), None),
    "sqlite": ("SQLite", ("file:///",), sqlite_url),
}

if __name__ == "__main__":
    engine, directory, role = sys.argv[1:]
    if engine not in DATABASES or DATABASES[engine][2] is None:
        sys.exit("DB_ENGINE must be " + " or ".join(DATABASES))
    print(DATABASES[engine][2](directory, role))
