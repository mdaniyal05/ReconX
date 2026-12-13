from reconx.core.audit_log import AuditLog


def test_record_and_read(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record(action="scan", target="192.168.56.101", outcome="completed", detail={"ports": 3})
    entries = log.read_entries()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["action"] == "scan"
    assert entry["target"] == "192.168.56.101"
    assert entry["outcome"] == "completed"
    assert entry["detail"]["ports"] == 3
    assert "timestamp" in entry
    assert "operator" in entry


def test_appends_multiple_entries(tmp_path):
    log = AuditLog(tmp_path / "nested" / "audit.jsonl")
    log.record(action="authorize", target="a", outcome="authorized")
    log.record(action="authorize", target="b", outcome="refused-out-of-scope")
    entries = log.read_entries()
    assert [entry["target"] for entry in entries] == ["a", "b"]
