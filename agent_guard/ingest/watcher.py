"""
Watch, mirror, tamper detection, etc.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from watchdog.events import (
    FileCreatedEvent,
    FileDeletedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileSystemEventHandler,
)

from agent_guard.core.records import LogLine
from agent_guard.detect.paths import Resolver
from agent_guard.pipeline import dispatch_finding
from agent_guard.report.reporter import reporter

LOG_SUFFIX = ".jsonl"
CHUNK = 1 << 16
NONCONFORMING = (json.JSONDecodeError, TypeError, KeyError, ValueError)

# FEEDBACK D3-28 (hash chain): every line is chained, h(n) = SHA-256(h(n-1) || line n),
# starting from GENESIS. One chain covers the lines read from each log (kept in memory,
# so an edit to any earlier line is caught while AgentGuard runs, not only the last
# line), and one covers AgentGuard's own mirror (kept next to it in <mirror>.chain, so an
# edit to the mirror is caught at the next start).
CHAIN_SUFFIX = ".chain"
GENESIS = hashlib.sha256(b"agentguard-chain-v1").hexdigest()


def link(prev: str, raw: bytes) -> str:
    """The next hash in a chain: SHA-256 of the previous hash and the raw line."""
    return hashlib.sha256(bytes.fromhex(prev) + raw).hexdigest()


def chain(data: bytes) -> tuple[list[int], list[str]]:
    """(end offset, chain hash) after each line of complete lines (FEEDBACK D3-28)."""
    ends, links, h, pos = [], [], GENESIS, 0
    while (nl := data.find(b"\n", pos)) != -1:
        h = link(h, data[pos : nl + 1])
        pos = nl + 1
        ends.append(pos)
        links.append(h)
    return ends, links


def chain_path(mirror: Path) -> Path:
    return mirror.with_name(mirror.name + CHAIN_SUFFIX)


@dataclass
class TrackedFile:
    mirror: Path
    offset: int = 0
    # FEEDBACK D3-28: chain over the source lines read so far (replaces the last-line check)
    ends: list[int] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    # FEEDBACK D3-28: head of the chain over the mirror, also written to <mirror>.chain
    mirror_head: str = GENESIS


def _end_of_last_line(f, size: int) -> int:
    """Offset just past the last newline in an open binary file of `size` bytes."""
    pos = size
    while pos > 0:
        start = max(0, pos - CHUNK)
        f.seek(start)
        i = f.read(pos - start).rfind(b"\n")
        if i != -1:
            return start + i + 1
        pos = start
    return 0


class AGEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        allowed_path: str,
        watch_root: str,
        mirror_root: str,
        server_cwd: str | None = None,
    ):
        super().__init__()
        self.allowed_path = Path(allowed_path).resolve()
        self.watch_root = Path(watch_root).resolve()
        self.mirror_root = Path(mirror_root).resolve()
        self.server_cwd = (
            Path(server_cwd).resolve() if server_cwd else self.allowed_path.parent
        )
        self.files: dict[Path, TrackedFile] = {}
        self.mirror_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.resolver = Resolver(self.allowed_path, self.server_cwd)

    @staticmethod
    def _is_log(path: str | Path) -> bool:
        return Path(path).suffix == LOG_SUFFIX

    def _track(self, fpath: Path) -> TrackedFile:
        st = self.files.get(fpath)
        if st is None:
            mirror = self.mirror_root / fpath.relative_to(self.watch_root)
            mirror.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = self.files[fpath] = TrackedFile(mirror=mirror)
        return st

    @staticmethod
    def _first_changed_line(f, st: TrackedFile) -> int | None:
        """FEEDBACK D3-28: rehashes every line read so far and returns the number of the
        first line that no longer matches its chain hash, or None if all match."""
        f.seek(0)
        data = f.read(st.offset)
        h, pos = GENESIS, 0
        for n, (end, expected) in enumerate(zip(st.ends, st.links), start=1):
            h = link(h, data[pos:end])
            if h != expected:
                return n
            pos = end
        return None

    @staticmethod
    def _rebaseline(f, st: TrackedFile, size: int) -> None:
        st.offset = _end_of_last_line(f, size)
        f.seek(0)
        st.ends, st.links = chain(f.read(st.offset))  # FEEDBACK D3-28

    @staticmethod
    def _report_tampering(fpath: Path, st: TrackedFile, how: str) -> None:
        reporter.integrity(
            fpath,
            f"{how}; last verified copy: {st.mirror}. Stop the agent and review the session.",
        )

    def read_file(self, fpath: Path) -> list[LogLine]:
        """Mirrors and returns all new complete lines."""
        st = self._track(fpath)

        with open(fpath, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            # FEEDBACK D3-28: every line already read is checked, not only the last one
            if size < st.offset:
                self._report_tampering(fpath, st, "shrank after it was read")
                self._rebaseline(f, st, size)
            elif (n := self._first_changed_line(f, st)) is not None:
                self._report_tampering(fpath, st, f"line {n} changed after it was read")
                self._rebaseline(f, st, size)
            f.seek(st.offset)
            new = f.read()

        end = new.rfind(b"\n")
        if end == -1:
            return []

        parsed = []
        with open(st.mirror, "ab") as m, open(chain_path(st.mirror), "a") as c:
            for part in new[:end].split(b"\n"):
                raw = part + b"\n"
                m.write(raw)
                # FEEDBACK D3-28: extend both chains; the mirror's is written next to it
                st.mirror_head = link(st.mirror_head, raw)
                c.write(st.mirror_head + "\n")
                st.links.append(link(st.links[-1] if st.links else GENESIS, raw))
                st.ends.append(st.offset + len(raw))
                line = part.rstrip(b"\r")
                if line:
                    try:
                        parsed.append(LogLine.from_dict(json.loads(line)))
                    except NONCONFORMING as e:
                        reporter.warning(
                            f"Non-conforming line in {fpath} at byte {st.offset}: {e} "
                            f"(starts {line[:60]!r})"
                        )
                st.offset += len(raw)
            m.flush()
            os.fsync(m.fileno())
            c.flush()
            os.fsync(c.fileno())

        return parsed

    def resume(self) -> None:
        """Call before starting the observer to verify existing logs."""
        for fpath in sorted(self.watch_root.rglob(f"*{LOG_SUFFIX}")):
            fpath = fpath.resolve()
            st = self._track(fpath)
            if st.mirror.exists():
                self._verify_against_mirror(fpath, st)
            self._process(fpath)

    def _verify_against_mirror(self, fpath: Path, st: TrackedFile) -> None:
        mirrored = st.mirror.read_bytes()
        self._verify_mirror_chain(fpath, st, mirrored)  # FEEDBACK D3-28
        with open(fpath, "rb") as src:
            current = src.read(len(mirrored))
            if current != mirrored:
                # FEEDBACK D3-28: name the first line that differs
                at = next(
                    (i for i, (a, b) in enumerate(zip(current, mirrored)) if a != b),
                    min(len(current), len(mirrored)),
                )
                line = mirrored[:at].count(b"\n") + 1
                self._report_tampering(
                    fpath,
                    st,
                    f"differs from its mirror from line {line} (modified while AgentGuard was offline)",
                )
                self._rebaseline(src, st, os.fstat(src.fileno()).st_size)
                return
        st.offset = len(mirrored)
        st.ends, st.links = chain(mirrored)

    def _verify_mirror_chain(self, fpath: Path, st: TrackedFile, mirrored: bytes) -> None:
        """FEEDBACK D3-28: checks AgentGuard's own copy against its hash chain, so an edit to
        the mirror is reported instead of silently becoming the reference. Afterwards the
        chain file matches the mirror again, so the same edit is reported once."""
        _, links = chain(mirrored)
        path = chain_path(st.mirror)
        stored = path.read_text().split() if path.exists() else None
        st.mirror_head = links[-1] if links else GENESIS
        if stored == links:
            return
        if stored is None:
            reporter.warning(
                f"No hash chain for the mirror of {fpath}; starting one from the mirror as it is."
            )
        else:
            n = next(
                (i for i, (a, b) in enumerate(zip(stored, links), start=1) if a != b),
                min(len(stored), len(links)) + 1,
            )
            reporter.integrity(
                st.mirror,
                f"AgentGuard's mirror of {fpath} does not match its hash chain from line {n}: "
                "the mirror was edited. Stop the agent and review the session.",
            )
        path.write_text("".join(h + "\n" for h in links))

    def _process(self, fpath: Path) -> None:
        try:
            flines = self.read_file(fpath)
        except FileNotFoundError:
            return

        for fline in flines:
            dispatch_finding(self.resolver, fline)

    def on_created(self, event):
        if isinstance(event, FileCreatedEvent) and self._is_log(str(event.src_path)):
            self._process(Path(str(event.src_path)).resolve())

    def on_modified(self, event):
        if isinstance(event, FileModifiedEvent) and self._is_log(str(event.src_path)):
            self._process(Path(str(event.src_path)).resolve())

    def on_moved(self, event):
        if not isinstance(event, FileMovedEvent):
            return
        src, dest = (
            Path(str(event.src_path)).resolve(),
            Path(str(event.dest_path)).resolve(),
        )
        if src in self.files:
            self._report_tampering(src, self.files.pop(src), f"was moved to {dest}")
        if self._is_log(dest):
            self._process(dest)

    def on_deleted(self, event):
        if isinstance(event, FileDeletedEvent):
            p = Path(str(event.src_path)).resolve()
            if p in self.files:
                self._report_tampering(p, self.files.pop(p), "was deleted")
