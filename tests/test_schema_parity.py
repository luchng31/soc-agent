"""Guard against SQLite/PostgreSQL schema drift.

Both backends bootstrap from hand-maintained SQL files. This test parses
every CREATE TABLE statement on both sides and requires identical table
and column name sets, so a column added on one side only fails CI.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
SQLITE_DIR = BASE_DIR / "db" / "sqlite"
POSTGRES_FILE = BASE_DIR / "db" / "postgres" / "001_init.sql"

_CONSTRAINT_STARTERS = {
    "primary",
    "foreign",
    "unique",
    "check",
    "constraint",
    "key",
    "index",
    "exclude",
}


def _tables_from_sql(sql: str) -> dict[str, set[str]]:
    tables: dict[str, set[str]] = {}
    for statement in sql.split(";"):
        match = re.search(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?(\w+)[\"`]?\s*\(",
            statement,
            re.IGNORECASE,
        )
        if not match:
            continue
        body = statement[match.end() :]
        end = body.rfind(")")
        if end < 0:
            continue
        columns: set[str] = set()
        depth = 0
        for line in body[:end].splitlines():
            at_top_level = depth == 0
            depth += line.count("(") - line.count(")")
            if not at_top_level:
                continue
            stripped = line.strip().strip(",")
            if not stripped or stripped.startswith(")"):
                continue
            first = stripped.split()[0].strip('"`[]').lower()
            if first in _CONSTRAINT_STARTERS or first.startswith("--"):
                continue
            columns.add(first)
        tables[match.group(1).lower()] = columns
    return tables


class SchemaParityTest(unittest.TestCase):
    def test_sqlite_and_postgres_tables_and_columns_match(self) -> None:
        sqlite_sql = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted(SQLITE_DIR.glob("*.sql"))
        )
        postgres_sql = POSTGRES_FILE.read_text(encoding="utf-8")
        sqlite_tables = _tables_from_sql(sqlite_sql)
        postgres_tables = _tables_from_sql(postgres_sql)
        self.assertEqual(
            sorted(postgres_tables),
            sorted(sqlite_tables),
            "table sets differ between SQLite and PostgreSQL schemas",
        )
        for table in sorted(sqlite_tables):
            self.assertEqual(
                postgres_tables[table],
                sqlite_tables[table],
                f"column drift in table {table}: "
                f"sqlite-only={sorted(sqlite_tables[table] - postgres_tables[table])} "
                f"postgres-only={sorted(postgres_tables[table] - sqlite_tables[table])}",
            )


if __name__ == "__main__":
    unittest.main()
