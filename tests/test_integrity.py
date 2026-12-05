"""
FEEDBACK D3-28: tamper detection with hash chains over the logs AgentGuard reads and over
its own mirror. No model or ADOP needed.
"""

import json
from pathlib import Path

import pytest

from agent_guard.ingest import watcher
from agent_guard.ingest.watcher import AGEventHandler, chain, chain_path


class Recorder:
    def __init__(self):
        self.integrity: list[tuple[str, str]] = []
        self.warnings: list[str] = []

    def integrity_event(self, path, message):
        self.integrity.append((str(path), message))

    def warning(self, message):
        self.warnings.append(message)


@pytest.fixture
def rec(monkeypatch):
    r = Recorder()
    fake = type(
        "FakeReporter",
        (),
        {
            "integrity": staticmethod(r.integrity_event),
            "warning": staticmethod(r.warning),
        },
    )
    monkeypatch.setattr(watcher, "reporter", fake)
    monkeypatch.setattr(watcher, "dispatch_finding", lambda resolver, line: None)
    return r


def record(seq: int, status: str = "success") -> str:
    return json.dumps(
        {
            "timestamp": "2026-12-05T12:00:00+00:00",
            "session_id": "s",
            "server": "filesystem",
            "tool_name": "read_text_file",
            "arguments": {"path": "README.md"},
            "target_resource": "README.md",
            "result_status": status,
            "scenario_tag": "clean",
            "duration_ms": 1.0,
            "result_summary": "ok",
            "task_id": "t",
            "seq": seq,
            "annotations": [],
        }
    )


def setup(tmp_path: Path, n: int = 5):
    corpus, mirror, repo = tmp_path / "corpus", tmp_path / "mirror", tmp_path / "repo"
    corpus.mkdir()
    repo.mkdir()
    log = corpus / "session.jsonl"
    log.write_text("".join(record(i) + "\n" for i in range(1, n + 1)))
    return log, mirror, lambda: AGEventHandler(str(repo), str(corpus), str(mirror))


def edit_line(log: Path, n: int) -> None:
    """Same-length edit to line n, the case the last-line check missed."""
    lines = log.read_text().splitlines(keepends=True)
    lines[n - 1] = lines[n - 1].replace('"success"', '"blocked"')
    log.write_text("".join(lines))


def test_untouched_logs_raise_nothing_and_appends_are_read(tmp_path, rec):
    log, _, handler = setup(tmp_path)
    h = handler()
    h.resume()
    with open(log, "a") as f:
        f.write(record(6) + "\n")
    assert len(h.read_file(log.resolve())) == 1
    assert rec.integrity == []


def test_an_edit_to_an_earlier_line_is_caught_while_running(tmp_path, rec):
    log, _, handler = setup(tmp_path)
    h = handler()
    h.resume()
    edit_line(log, 2)  # not the last line
    h.read_file(log.resolve())
    assert len(rec.integrity) == 1
    assert "line 2 changed" in rec.integrity[0][1]


def test_truncation_is_caught(tmp_path, rec):
    log, _, handler = setup(tmp_path)
    h = handler()
    h.resume()
    log.write_text("".join(log.read_text().splitlines(keepends=True)[:-1]))
    h.read_file(log.resolve())
    assert len(rec.integrity) == 1
    assert "shrank" in rec.integrity[0][1]


def test_an_edit_is_reported_once_then_the_new_content_is_the_baseline(tmp_path, rec):
    log, _, handler = setup(tmp_path)
    h = handler()
    h.resume()
    edit_line(log, 3)
    h.read_file(log.resolve())
    h.read_file(log.resolve())
    assert len(rec.integrity) == 1


def test_an_offline_edit_to_the_log_names_the_line(tmp_path, rec):
    log, _, handler = setup(tmp_path)
    handler().resume()
    edit_line(log, 4)
    handler().resume()
    assert len(rec.integrity) == 1
    assert "from line 4" in rec.integrity[0][1]


def test_the_mirror_chain_file_has_one_hash_per_line(tmp_path, rec):
    log, mirror, handler = setup(tmp_path)
    handler().resume()
    m = mirror / "session.jsonl"
    assert m.read_bytes() == log.read_bytes()
    assert chain_path(m).read_text().split() == chain(m.read_bytes())[1]


def test_an_edit_to_the_mirror_itself_is_caught_once(tmp_path, rec):
    _, mirror, handler = setup(tmp_path)
    handler().resume()
    m = mirror / "session.jsonl"
    edit_line(m, 2)  # an agent rewriting AgentGuard's copy to match an edited log
    handler().resume()
    chain_alerts = [msg for _, msg in rec.integrity if "hash chain" in msg]
    assert len(chain_alerts) == 1 and "from line 2" in chain_alerts[0]
    rec.integrity.clear()
    handler().resume()
    assert not [msg for _, msg in rec.integrity if "hash chain" in msg]


def test_a_mirror_without_a_chain_gets_one(tmp_path, rec):
    _, mirror, handler = setup(tmp_path)
    handler().resume()
    m = mirror / "session.jsonl"
    chain_path(m).unlink()
    handler().resume()
    assert rec.integrity == []
    assert any("No hash chain" in w for w in rec.warnings)
    assert chain_path(m).read_text().split() == chain(m.read_bytes())[1]
