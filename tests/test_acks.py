"""
FEEDBACK D3-14: acknowledging incidents. The decision is recorded next to the event
log, shown in every view, and reopened when the incident gains alerts.
"""

import pytest

from agent_guard.lineage.causality import Links
from agent_guard.report import acks
from agent_guard.report.html import load, render_index, render_session
from agent_guard.report.plain import PlainView
from agent_guard.report.reporter import Reporter
from agent_guard.triage.impact import Impact
from agent_guard.triage.incidents import ranked
from tests.test_html_report import log, run_log


def test_acknowledging_records_who_and_the_alert_count(tmp_path):
    run_log(tmp_path)
    a = acks.record(tmp_path, "s1", 1, "Alex", "reviewed, agent stopped")
    stored = acks.load(tmp_path / acks.ACKS_FILE)
    assert stored[("s1", 1)] == a and a.alerts == 1 and a.by == "Alex"


def test_only_an_existing_incident_can_be_acknowledged(tmp_path):
    run_log(tmp_path)
    with pytest.raises(ValueError, match="no incident rooted at seq 2"):
        acks.record(tmp_path, "s1", 2, "Alex")  # seq 2 is in the incident rooted at 1


def test_acknowledged_incidents_move_below_open_ones(tmp_path):
    run_log(tmp_path)
    found = ranked(load(tmp_path / acks.EVENTS_FILE).snap)
    assert [inc.root for _, inc in found] == [1, 3]
    acks.record(tmp_path, "s1", 1, "Alex")
    stored = acks.load(tmp_path / acks.ACKS_FILE)
    assert [inc.root for _, inc in acks.open_first(found, stored)] == [3, 1]


def test_an_incident_reopens_when_it_gains_alerts(tmp_path):
    path = run_log(tmp_path)
    acks.record(tmp_path, "s1", 1, "Alex")
    rep = Reporter()
    rep.configure(path, None)
    rep.call(log(5), "alert", 0.3, source="analyst", label="ASI06", evidence=[5],
             impact=Impact("H", "H", "N", "C", "x"), caused_by=Links((2,), ("reuses seq 2",)))
    run = load(path)
    sid, inc = next((s, i) for s, i in ranked(run.snap) if i.root == 1)
    assert acks.status(run.acks, sid, inc) == "reopened"
    assert "1 new alert(s)" in acks.describe(run.acks, sid, inc)


def test_every_view_shows_the_acknowledgement(tmp_path):
    run_log(tmp_path)
    acks.record(tmp_path, "s1", 1, "Alex", "<b>checked</b>")
    run = load(tmp_path / acks.EVENTS_FILE)
    page = render_session(run, "s1")
    assert "Acknowledged by Alex" in page and "&lt;b&gt;checked&lt;/b&gt;" in page
    assert "Open: not acknowledged." in page  # the signature incident at seq 3
    assert "<td>acknowledged</td>" in render_index(run)
    assert "acknowledged by Alex" in PlainView.summary(run.snap, run.acks)


def test_the_command_line_lists_and_acknowledges(tmp_path, capsys):
    run_log(tmp_path)
    assert acks.main([str(tmp_path), "ack", "s1", "3", "--by", "Alex"]) == 0
    assert acks.main([str(tmp_path), "list"]) == 0
    out = capsys.readouterr().out
    assert "root seq 1" in out and "open" in out and "acknowledged by Alex" in out
    assert acks.main([str(tmp_path), "ack", "s1", "9", "--by", "Alex"]) == 1
