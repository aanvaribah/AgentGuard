"""
Entry point: python -m agent_guard (or python main.py).
"""

import argparse
import logging
import sys
import time
import signal
from pathlib import Path

from watchdog.observers import Observer

from agent_guard import demo
from agent_guard.analyst.models import ModelInfo, inspect
from agent_guard.analyst.registry import registry
from agent_guard.config import EMBED_MODEL, ConfigError, resolve
from agent_guard.ingest.watcher import AGEventHandler
from agent_guard.report.acks import ACKS_FILE
from agent_guard.report.html import write_reports
from agent_guard.report.live import LiveView
from agent_guard.report.plain import PlainView
from agent_guard.report.reporter import LibraryLogHandler, reporter

DEMO_INTERVAL = 10.0  # seconds between records in --demo

BANNER = r"""
    _                    _    ____                     _
   / \   __ _  ___ _ __ | |_ / ___|_   _  __ _ _ __ __| |
  / _ \ / _` |/ _ \ '_ \| __| |  _| | | |/ _` | '__/ _` |
 / ___ \ (_| |  __/ | | | |_| |_| | |_| | (_| | | | (_| |
/_/   \_\__, |\___|_| |_|\__|\____|\__,_|\__,_|_|  \__,_|
        |___/
"""


def print_banner(
    watch_path: Path,
    agent_root: Path,
    mirror_root: Path,
    config_file: Path | None,
    models: list[ModelInfo],
) -> None:
    print(BANNER)
    print(f"  config   : {config_file or '(none, command line only)'}")
    print(f"  watching : {watch_path}")
    print(f"  sandbox  : {agent_root}")
    print(f"  mirror   : {mirror_root}")
    print(f"  models   : {', '.join(f'{m.role} {m.label}' for m in models)}")
    print(f"  {'-' * 40}\n")


def report_models(models: list[ModelInfo]) -> None:
    for m in models:
        reporter.info(f"{m.role} model {m.name}, digest {m.digest or 'unknown'}")
    for m in models:
        if m.problem is None:
            continue
        if m.role == "analyst" and m.status in ("missing", "mismatch"):
            reporter.critical(m.problem)
        else:
            reporter.warning(m.problem)


def main() -> None:
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, signal.default_int_handler) # type: ignore
    parser = argparse.ArgumentParser(
        description="File watching and static analysis script.",
        epilog="Settings come from --config (default: configs/default.json); "
        "any flag given here overrides the config file.",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        default=None,
        help="JSON config file (default: configs/default.json, if present).",
    )
    parser.add_argument(
        "-p",
        "--path",
        type=str,
        default=None,
        help="Path to the directory you want to watch (typically adop-cyse/corpus/).",
    )
    parser.add_argument(
        "-a",
        "--agent-root",
        type=str,
        default=None,
        help="Path to the agent root (typically adop-cyse/testbed-repo/).",
    )
    parser.add_argument(
        "-s",
        "--server-cwd",
        type=str,
        default=None,
        help="Working directory of the MCP server process "
        "(defaults to parent of agent-root).",
    )
    parser.add_argument(
        "-m",
        "--mirror-root",
        type=str,
        default=None,
        help="Directory for log mirrors, AG logs, and the RAG DB (default: mirror/ in the AgentGuard directory).",
    )
    parser.add_argument("--model", default=None, help="Ollama model for the analyst.")
    parser.add_argument(
        "--plain",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Disable the TUI (--no-plain forces it on, overriding the config).",
    )
    parser.add_argument(
        "--demo",
        type=float,
        nargs="?",
        const=DEMO_INTERVAL,
        default=None,
        metavar="SECONDS",
        help="Demo mode: replay a scripted ADOP session into a temporary workspace, one record "
        f"every SECONDS (default {DEMO_INTERVAL:g}). Overrides --path, --agent-root and --server-cwd.",
    )
    args = parser.parse_args()

    interval: float | None = args.demo
    workspace = None
    if interval is not None:
        if interval <= 0:
            parser.error("--demo needs a positive number of seconds")
        try:
            workspace = demo.prepare()
            demo.load_script()
        except OSError as e:
            parser.error(f"--demo: {e}")
        args.path, args.agent_root = str(workspace.corpus), str(workspace.agent_root)
        args.server_cwd = str(workspace.server_cwd)
        args.mirror_root = args.mirror_root or str(workspace.mirror)

    try:
        cfg = resolve(
            args.config,
            {
                "corpus": args.path,
                "agent_root": args.agent_root,
                "server_cwd": args.server_cwd,
                "mirror_root": args.mirror_root,
                "model": args.model,
                "plain": args.plain,
            },
        )
    except ConfigError as e:
        parser.error(str(e))

    models = inspect({"analyst": cfg.model, "embedding": EMBED_MODEL})
    plain = cfg.plain or not sys.stdout.isatty()
    labels = " · ".join(f"{m.role} {m.label}" for m in models)
    acks_path = cfg.mirror_root / ACKS_FILE  # FEEDBACK D3-14: incident acknowledgements
    view = (
        PlainView(reporter, acks=acks_path)
        if plain
        else LiveView(
            reporter,
            watch=str(cfg.corpus),
            mirror=str(cfg.mirror_root),
            models=labels,
            acks=acks_path,
        )
    )
    if plain:
        print_banner(
            cfg.corpus, cfg.agent_root, cfg.mirror_root, cfg.config_file, models
        )

    logging.basicConfig(
        level=logging.WARNING, handlers=[LibraryLogHandler()], force=True
    )

    event_handler = AGEventHandler(
        str(cfg.agent_root),
        str(cfg.corpus),
        str(cfg.mirror_root),
        str(cfg.server_cwd) if cfg.server_cwd else None,
    )

    events_path = cfg.mirror_root / "agentguard-events.jsonl"
    try:
        fixed_fence = registry.configure(
            cfg.mirror_root / "history.sqlite3", model=cfg.model
        )
    except ValueError as e:
        parser.error(str(e))
    reporter.configure(events_path, view)
    report_models(models)  # after configure, so the digests reach the event log
    # FEEDBACK D4-3: record in the event log whether verdicts are reproducible across runs
    if fixed_fence:
        reporter.info(
            "Fence key set by AGENTGUARD_FENCE_KEY: replays get identical prompts. Keep the key secret."
        )

    observer = Observer()
    observer.schedule(event_handler, str(cfg.corpus), recursive=True)

    feeder = demo.Feeder(cfg.corpus, interval) if interval is not None else None

    with view:
        event_handler.resume()
        observer.start()
        if feeder:
            reporter.info(f"Demo: {len(feeder.records)} records, one every {feeder.interval:g}s, "
                          f"written to {cfg.corpus}")
            feeder.start()
        try:
            while observer.is_alive():
                time.sleep(1)
            reporter.critical("File observer stopped. No longer guarding.")
        except KeyboardInterrupt:
            pass
        finally:
            if feeder:
                feeder.stop.set()
            observer.stop()

    observer.join()

    # Fresh reports on every exit, rebuilt from the whole event log.
    reports = cfg.mirror_root / "reports"
    try:
        write_reports(events_path, reports)
        print(f"Reports written to {reports / 'index.html'}")
    except OSError as e:
        print(f"Can't write the reports: {e}", file=sys.stderr)
    if workspace:
        print(f"Demo files kept in {workspace.root}")


if __name__ == "__main__":
    main()
