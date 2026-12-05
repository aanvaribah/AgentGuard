"""
FEEDBACK D3-14 (acknowledge action): the administrator's decision on an incident.

Acknowledging an incident records who reviewed it, when, and a note, in
acknowledgements.jsonl next to the event log. The TUI, plain output and HTML reports
read that file: an acknowledged incident moves below the open ones, and it reopens if
it gains alerts after it was acknowledged. It changes nothing in ADOP. Stopping the
agent stays outside AgentGuard (the administrator ends the agent's host process),
because any stop action inside ADOP is outside the course's system boundary.

    python -m agent_guard.report.acks MIRROR_DIR list
    python -m agent_guard.report.acks MIRROR_DIR ack SESSION ROOT --by NAME [--note TEXT]
"""

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from agent_guard.triage.incidents import Incident, ranked

ACKS_FILE = "acknowledgements.jsonl"
EVENTS_FILE = "agentguard-events.jsonl"


@dataclass(frozen=True)
class Ack:
    session_id: str
    root: int
    alerts: int  # alerts in the incident when it was acknowledged
    by: str
    note: str
    time: str


def load(path: Path | None) -> dict[tuple[str, int], Ack]:
    """Acknowledgements by (session, root seq); the latest one for an incident wins.
    Missing file or unreadable lines are skipped."""
    out: dict[tuple[str, int], Ack] = {}
    if path is None or not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            a = Ack(**json.loads(line))
        except (json.JSONDecodeError, TypeError):
            continue
        out[(a.session_id, a.root)] = a
    return out


def status(acks: dict[tuple[str, int], Ack], sid: str, inc: Incident) -> str | None:
    """"acknowledged", "reopened" (alerts added since), or None if never acknowledged."""
    a = acks.get((sid, inc.root))
    if a is None:
        return None
    return "acknowledged" if len(inc.alerts) <= a.alerts else "reopened"


def describe(acks: dict[tuple[str, int], Ack], sid: str, inc: Incident) -> str:
    a = acks.get((sid, inc.root))
    if a is None:
        return ""
    note = f": {a.note}" if a.note else ""
    if len(inc.alerts) > a.alerts:
        return f"reopened, {len(inc.alerts) - a.alerts} new alert(s) since {a.by} acknowledged it at {a.time}{note}"
    return f"acknowledged by {a.by} at {a.time}{note}"


def open_first(found: list, acks: dict[tuple[str, int], Ack]) -> list:
    """Ranked incidents with the acknowledged ones moved to the end, order kept otherwise."""
    return sorted(found, key=lambda item: status(acks, item[0], item[1]) == "acknowledged")


def record(mirror: Path, sid: str, root: int, by: str, note: str = "") -> Ack:
    """Appends an acknowledgement for the incident rooted at `root` in session `sid`."""
    from agent_guard.report.html import load as load_run  # html imports this module

    events = mirror / EVENTS_FILE
    if not events.exists():
        raise ValueError(f"no event log at {events}")
    found = {(s, inc.root): inc for s, inc in ranked(load_run(events).snap)}
    inc = found.get((sid, root))
    if inc is None:
        roots = ", ".join(f"{s} {r}" for s, r in sorted(found)) or "none"
        raise ValueError(f"no incident rooted at seq {root} in {sid} (incidents: {roots})")
    a = Ack(sid, root, len(inc.alerts), by, note, datetime.now().astimezone().isoformat(timespec="seconds"))
    with open(mirror / ACKS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(asdict(a), ensure_ascii=False) + "\n")
    return a


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List or acknowledge AgentGuard incidents.")
    parser.add_argument("mirror", type=Path, help="AgentGuard's mirror directory")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="ranked incidents and their status")
    ack = sub.add_parser("ack", help="acknowledge an incident")
    ack.add_argument("session")
    ack.add_argument("root", type=int, help="seq of the incident's root call")
    ack.add_argument("--by", required=True, help="who reviewed it")
    ack.add_argument("--note", default="", help="decision or reason")
    args = parser.parse_args(argv)

    if args.cmd == "ack":
        try:
            a = record(args.mirror, args.session, args.root, args.by, args.note)
        except (ValueError, OSError) as e:
            print(f"Can't acknowledge: {e}", file=sys.stderr)
            return 1
        print(f"Acknowledged {a.session_id} incident rooted at seq {a.root} ({a.alerts} alerts)")
        return 0

    from agent_guard.report.html import load as load_run

    events = args.mirror / EVENTS_FILE
    if not events.exists():
        print(f"No event log at {events}", file=sys.stderr)
        return 1
    acks = load(args.mirror / ACKS_FILE)
    snap = load_run(events).snap
    for n, (sid, inc) in enumerate(open_first(ranked(snap), acks), start=1):
        impact = f"{inc.impact:.1f}" if inc.impact is not None else "n/a"
        print(f"{n:>3}. {impact:>4}  {sid}  root seq {inc.root}  {len(inc.alerts)} alert(s)  "
              f"{describe(acks, sid, inc) or 'open'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
