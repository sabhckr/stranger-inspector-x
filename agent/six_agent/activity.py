"""Every operation the agent runs is printed and appended to activity.log (owner transparency)."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from six_agent.config import home


def say(text: str) -> None:
    print(f"[six-agent {time.strftime('%H:%M:%S')}] {text}", file=sys.stderr, flush=True)


def record(op: str, params: dict[str, Any], outcome: str, source: str, ms: float,
           d: Path | None = None) -> None:
    d = d or home()
    d.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "op": op, "params": params,
                       "outcome": outcome, "requested_by": source, "ms": round(ms, 1)})
    p = d / "activity.log"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(line + "\n")


def tail(n: int = 10, d: Path | None = None) -> list[dict[str, Any]]:
    p = (d or home()) / "activity.log"
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text().splitlines()[-n:] if x.strip()]
