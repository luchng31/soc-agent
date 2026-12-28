"""Demo-case seeding for the target stack."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from soc_agent import core
from soc_agent.scenario_runner import run_scenario

EXCYTIN_SCENARIO = core.BASE_DIR / "scenarios" / "excytin_38" / "scenario.json"


def seed_demo(db_path: Path | str) -> None:
    conn: Any = core.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) AS n FROM cases").fetchone()["n"]
    finally:
        conn.close()
    if count:
        return
    result = run_scenario(db_path, EXCYTIN_SCENARIO)
    print(
        f"seeded demo case {result['case_id']} "
        f"({result['alerts']} alerts, {result['claims']} claims)",
        file=sys.stderr,
    )
