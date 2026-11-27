from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from classifier.pipeline import classify_session, classify_session_record
from classifier.schemas.session import SessionRecord
from classifier.storage import cli as storage_cli
from classifier.storage.config import (
    database_url_placeholder,
    get_database_url,
    redact_database_url,
)
from classifier.storage.models import (
    AlertEventRecord,
    ClassifierRunRecord,
    DashboardReportSummary,
    DashboardUserRecord,
    IssueRecord,
    ManualLabelInput,
    ManualLabelRecord,
    MitreTechnique,
    PersonaConfigInput,
    StoredClassifierRun,
    StoredSessionEvent,
)
from classifier.storage.repository import (
    DatabaseDriverMissingError,
    DatabaseNotConfiguredError,
    IssueSyncStore,
    PersonaConfigAlreadyExistsError,
    PostgresClassifierRepository,
    _alert_password_key,
    _decrypt_alert_password,
    _encrypt_alert_password,
    classifier_run_insert_params,
    classifier_run_statements,
    manual_label_insert_params,
    classifier_signal_insert_params,
    classifier_run_list_query,
    dashboard_user_from_row,
    dashboard_user_insert_params,
    issue_from_row,
    issue_insert_params,
    issue_list_query,
    issue_upsert_statements,
    session_event_insert_params,
    session_insert_params,
    manual_label_from_row,
    manual_label_list_query,
    stored_classifier_run_from_rows,
)
from tests.test_classifier_pipeline import make_record


def test_database_url_reads_env_value(monkeypatch):
    monkeypatch.setenv("ECHIDRA_DATABASE_URL", "postgresql://user:pass@db/echidra")

    assert get_database_url() == "postgresql://user:pass@db/echidra"


def test_database_url_returns_none_for_blank_env(monkeypatch):
    monkeypatch.setenv("ECHIDRA_DATABASE_URL", " ")

    assert get_database_url() is None


def test_database_url_placeholder_detects_template_values():
    database_url = "postgresql://YOUR_USER:YOUR_PASSWORD@localhost:5432/echidra"

    assert database_url_placeholder(database_url) == "YOUR_USER"


def test_redact_database_url_hides_uri_password():
    database_url = "postgresql://echidra:p%40ss%2Fword@localhost:5432/echidra"

    assert (
        redact_database_url(database_url)
        == "postgresql://echidra:***@localhost:5432/echidra"
    )


def test_redact_database_url_hides_keyword_password():
    conninfo = "host=localhost dbname=echidra user=echidra password='p@ss word'"

    assert redact_database_url(conninfo) == (
        "host=localhost dbname=echidra user=echidra password=***"
    )


def test_repository_requires_database_url(monkeypatch):
    monkeypatch.delenv("ECHIDRA_DATABASE_URL", raising=False)

    with pytest.raises(DatabaseNotConfiguredError, match="ECHIDRA_DATABASE_URL"):
        PostgresClassifierRepository()


def _fake_persisted_salt_fetch_one(stored: dict):
    """Mimic UPSERT_ALERT_PASSWORD_SALT_SQL's ON CONFLICT ... COALESCE
    semantics: the first candidate salt persisted "wins" and every later
    call returns that same value, regardless of the new candidate passed in."""

    def fake_fetch_one(database_url, sql, params):
        if stored.get("value") is None:
            stored["value"] = params["salt"]
        return {"smtp_password_salt": stored["value"]}

    return fake_fetch_one


def test_alert_password_encryption_round_trips_plaintext(monkeypatch):
    monkeypatch.setenv("ECHIDRA_ALERT_SECRET", "test-alert-secret")
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        _fake_persisted_salt_fetch_one({}),
    )

    database_url = "postgresql://example/echidra"
    encrypted = _encrypt_alert_password(database_url, "secret-password")

    assert encrypted is not None
    assert encrypted != "secret-password"
    assert _decrypt_alert_password(database_url, encrypted) == "secret-password"


def test_saving_an_alert_password_without_a_secret_raises_its_own_error(monkeypatch):
    from classifier.storage import AlertSecretMissingError

    monkeypatch.delenv("ECHIDRA_ALERT_SECRET", raising=False)
    monkeypatch.delenv("ECHIDRA_SECRET_KEY", raising=False)

    with pytest.raises(AlertSecretMissingError):
        _encrypt_alert_password("postgresql://example/echidra", "secret-password")


def test_alert_password_salt_is_per_installation_not_hardcoded(monkeypatch):
    """Two installations (independent persisted salts) with the same
    ECHIDRA_ALERT_SECRET must derive different keys -- a fixed source-embedded
    salt would make the derived key identical across every deployment."""
    monkeypatch.setenv("ECHIDRA_ALERT_SECRET", "test-alert-secret")

    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        _fake_persisted_salt_fetch_one({}),
    )
    key_a = _alert_password_key("postgresql://install-a/echidra")

    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        _fake_persisted_salt_fetch_one({}),
    )
    key_b = _alert_password_key("postgresql://install-b/echidra")

    assert key_a != key_b


def test_alert_password_key_is_cached_and_skips_redundant_salt_lookup(monkeypatch):
    """PBKDF2 here is deliberately expensive (480k iterations) and the salt
    lookup is a DB round trip -- both must only happen once per (secret,
    database_url), not on every encrypt/decrypt call (eg. once per alert
    email dispatched)."""
    monkeypatch.setenv("ECHIDRA_ALERT_SECRET", "cache-test-secret")

    calls = {"count": 0}

    def counting_fetch_one(database_url, sql, params):
        calls["count"] += 1
        return {"smtp_password_salt": params["salt"]}

    monkeypatch.setattr("classifier.storage.repository._fetch_one", counting_fetch_one)

    database_url = "postgresql://cache-test/echidra"
    first = _alert_password_key(database_url)
    second = _alert_password_key(database_url)

    assert first == second
    assert calls["count"] == 1


def test_summarize_alert_events_counts_every_alert_per_channel(monkeypatch):
    """The Alert History cards count every stored alert (not the <=500-row
    history list), per view; a "both" alert counts for email and Slack."""
    captured = {}

    def fake_fetch_all(database_url, sql, params):
        captured["sql"] = sql
        return [
            {"channel": "email", "total": 30000, "last_24h": 40, "delivered": 29990, "failed": 10},
            {"channel": "slack", "total": 700, "last_24h": 5, "delivered": 700, "failed": 0},
            {"channel": "both", "total": 64, "last_24h": 1, "delivered": 60, "failed": 4},
        ]

    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)

    summary = PostgresClassifierRepository("postgresql://example/echidra").summarize_alert_events()

    assert summary["all"] == {"total": 30764, "last_24h": 46, "delivered": 30750, "failed": 14}
    assert summary["email"] == {"total": 30064, "last_24h": 41, "delivered": 30050, "failed": 14}
    assert summary["slack"] == {"total": 764, "last_24h": 6, "delivered": 760, "failed": 4}
    assert "LIMIT" not in captured["sql"]
    assert "GROUP BY channel" in captured["sql"]


def test_summarize_alert_events_with_no_alerts_is_all_zero(monkeypatch):
    monkeypatch.setattr("classifier.storage.repository._fetch_all", lambda database_url, sql, params: [])

    summary = PostgresClassifierRepository("postgresql://example/echidra").summarize_alert_events()

    zero = {"total": 0, "last_24h": 0, "delivered": 0, "failed": 0}
    assert summary == {"all": zero, "email": zero, "slack": zero}


def test_insert_alert_event_persists_channel(monkeypatch):
    """A Slack-channel alert event must round-trip its channel, not silently
    default back to "email" (the column default) once actually stored."""
    captured = {}

    def fake_execute_insert(database_url, sql, params):
        captured.update(params)

    monkeypatch.setattr("classifier.storage.repository._execute_insert", fake_execute_insert)

    event = AlertEventRecord(
        persona_id="generic_linux",
        risk_level="high",
        channel="slack",
        contact_email=None,
        success=True,
    )
    PostgresClassifierRepository("postgresql://example/echidra").insert_alert_event(event)

    assert captured["channel"] == "slack"
    assert captured["contact_email"] is None


def test_list_alert_events_reads_back_channel(monkeypatch):
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_all",
        lambda database_url, sql, params: [
            {
                "id": uuid4(),
                "run_id": None,
                "session_id": None,
                "persona_id": "generic_linux",
                "risk_level": "high",
                "actor_label": None,
                "channel": "slack",
                "contact_email": None,
                "sent_at": datetime.now(timezone.utc),
                "success": True,
                "error_message": None,
            }
        ],
    )

    events = PostgresClassifierRepository("postgresql://example/echidra").list_alert_events()

    assert events[0].channel == "slack"


def test_classifier_run_record_captures_searchable_summary_fields():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    run_id = uuid4()

    record = ClassifierRunRecord.from_session_summary(
        session=session,
        summary=summary,
        run_id=run_id,
    )

    assert record.id == run_id
    assert record.session_id == session.session_id
    assert record.protocol == "tcp_shell"
    assert record.persona_id == "generic_linux"
    assert record.actor_label == "commodity_bot"
    assert record.risk_level == "medium"
    assert record.intent == "credential_theft"
    assert record.session_record["session_id"] == str(session.session_id)
    assert record.summary["matched_rule_ids"] == [
        "sensitive_file_probe",
        "interactive_low_and_slow",
    ]


def test_classifier_run_insert_params_match_storage_columns():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)

    params = classifier_run_insert_params(record)

    assert params["id"] == record.id
    assert params["session_id"] == session.session_id
    assert params["risk_score"] == summary.risk_score
    assert params["risk_level"] == "medium"
    assert params["classification_status"] == summary.classification_status
    assert params["insufficient_data_reason"] == summary.insufficient_data_reason
    assert len(params) == 10


def test_session_insert_params_match_storage_columns():
    session = SessionRecord.model_validate(
        make_record(latitude=12.9716, longitude=77.5946)
    )
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)

    params = session_insert_params(record)

    assert params["id"] == session.session_id
    assert params["protocol"] == "tcp_shell"
    assert params["peer_ip"] == "127.0.0.1"
    assert params["peer_port"] == 4444
    assert params["latitude"] == 12.9716
    assert params["longitude"] == 77.5946
    assert params["persona_id"] == "generic_linux"
    assert params["end_reason"] == "disconnect"
    assert params["country"] is None  # 127.0.0.1 is private/localhost
    assert len(params) == 11


def test_session_event_insert_params_normalize_timeline_and_exposures():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)

    params = session_event_insert_params(record)

    assert params[0] == {
        "session_id": session.session_id,
        "event_index": 0,
        "event_type": "command",
        "event_value": "whoami",
        "observed_at": 101.0,
    }
    assert params[3]["event_value"] == "cat /etc/passwd"
    assert params[-1]["event_index"] == 4
    assert params[-1]["event_type"] == "decoy_file"
    assert params[-1]["event_value"] == "/etc/passwd"
    assert params[-1]["observed_at"] is None


def test_classifier_signal_insert_params_normalize_analysis_fields():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)

    signals = classifier_signal_insert_params(record)
    signal_pairs = {
        (signal["signal_type"], signal["signal_key"], signal["signal_value"])
        for signal in signals
    }
    commodity_bot_vote = next(
        signal
        for signal in signals
        if signal["signal_type"] == "actor_vote"
        and signal["signal_key"] == "commodity_bot"
    )
    assert commodity_bot_vote["signal_value"] == "1"
    assert ("version", "classifier", "1.0.0") in signal_pairs
    assert ("matched_rule", "rule_id", "sensitive_file_probe") in signal_pairs
    assert ("mitre_tag", "attack_id", "T1005") in signal_pairs
    assert ("feature", "command_count", "4") in signal_pairs
    assert ("analyst_recommendation", "rotate_exposed_credentials", "high") in signal_pairs
    assert ("alert_action", "notify_analyst", "medium") in signal_pairs
    assert signals[0]["signal_index"] == 0
    assert signals[-1]["signal_index"] == len(signals) - 1


def test_classifier_run_statements_include_parent_and_child_writes():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)

    statements = classifier_run_statements(record)
    statement_order = [
        sql.lstrip().splitlines()[0]
        for sql, _params in statements
    ]
    event_count = len(record.session_record["commands"]) + len(
        record.session_record["decoy_files_surfaced"]
    )
    signal_count = len(classifier_signal_insert_params(record))

    assert statement_order == (
        ["DELETE FROM session_events", "INSERT INTO sessions ("]
        + ["INSERT INTO session_events ("] * event_count
        + ["INSERT INTO classifier_runs ("]
        + ["INSERT INTO classifier_signals ("] * signal_count
        + ["INSERT INTO issue_sync_queue (classifier_run_id)"]
    )
    assert statements[-1][1] == {"classifier_run_id": record.id}


def test_manual_label_insert_params_match_storage_columns():
    label = ManualLabelRecord(
        **ManualLabelInput(
            session_id=uuid4(),
            actor_label="skilled_human_operator",
            risk_level="high",
            notes="Analyst confirmed interactive behavior.",
            labeled_by="analyst@example.com",
        ).model_dump()
    )

    params = manual_label_insert_params(label)

    assert params["id"] == label.id
    assert params["session_id"] == label.session_id
    assert params["actor_label"] == "skilled_human_operator"
    assert params["notes"] == "Analyst confirmed interactive behavior."
    assert params["labeled_by"] == "analyst@example.com"
    assert params["created_at"] == label.created_at


def test_stored_classifier_run_from_rows_includes_session_and_signals():
    session = SessionRecord.model_validate(
        make_record(latitude=12.9716, longitude=77.5946)
    )
    summary = classify_session_record(make_record())
    record = ClassifierRunRecord.from_session_summary(session, summary)
    run_row = classifier_run_insert_params(record)
    session_params = session_insert_params(record)
    run_row.update(
        {
            "protocol": session_params["protocol"],
            "peer_ip": session_params["peer_ip"],
            "peer_port": session_params["peer_port"],
            "latitude": session_params["latitude"],
            "longitude": session_params["longitude"],
            "persona_id": session_params["persona_id"],
            "started_at": session_params["started_at"],
            "ended_at": session_params["ended_at"],
            "end_reason": session_params["end_reason"],
        }
    )
    signal_rows = [
        {
            "signal_index": 0,
            "signal_type": "version",
            "signal_key": "classifier",
            "signal_value": "1.0.0",
        },
        {
            "signal_index": 1,
            "signal_type": "matched_rule",
            "signal_key": "rule_id",
            "signal_value": "sensitive_file_probe",
        },
    ]

    stored_run = stored_classifier_run_from_rows(run_row, signal_rows)

    assert stored_run.id == record.id
    assert stored_run.session_id == session.session_id
    assert stored_run.protocol == "tcp_shell"
    assert stored_run.peer_ip == "127.0.0.1"
    assert stored_run.latitude == 12.9716
    assert stored_run.longitude == 77.5946
    assert stored_run.actor_label == "commodity_bot"
    assert stored_run.signals[1].signal_value == "sensitive_file_probe"
    assert stored_run.classification_status == summary.classification_status
    assert stored_run.insufficient_data_reason == summary.insufficient_data_reason


def test_stored_classifier_run_distinguishes_partial_from_complete_classification():
    """A run stored mid-session (real-time partial classification) must be
    told apart from a fully closed session once read back -- previously
    classification_status/insufficient_data_reason were computed but never
    made it into classifier_runs at all."""
    session = SessionRecord.model_validate(make_record())
    active_summary = classify_session(session, active=True)
    assert active_summary.classification_status == "partial"

    record = ClassifierRunRecord.from_session_summary(session, active_summary)
    run_row = classifier_run_insert_params(record)
    session_params = session_insert_params(record)
    run_row.update(
        {
            "protocol": session_params["protocol"],
            "peer_ip": session_params["peer_ip"],
            "peer_port": session_params["peer_port"],
            "latitude": session_params["latitude"],
            "longitude": session_params["longitude"],
            "persona_id": session_params["persona_id"],
            "started_at": session_params["started_at"],
            "ended_at": session_params["ended_at"],
            "end_reason": session_params["end_reason"],
        }
    )

    stored_run = stored_classifier_run_from_rows(run_row, [])

    assert stored_run.classification_status == "partial"


def test_classifier_run_record_rejects_invalid_classification_status():
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())
    valid = ClassifierRunRecord.from_session_summary(session, summary)

    with pytest.raises(ValidationError, match="Classification status must be one of"):
        ClassifierRunRecord(**{**valid.model_dump(), "classification_status": "bogus_status"})


def test_stored_classifier_run_rejects_invalid_classification_status():
    with pytest.raises(ValidationError, match="Classification status must be one of"):
        StoredClassifierRun(
            id=uuid4(),
            session_id=uuid4(),
            protocol="tcp_shell",
            persona_id="generic_linux",
            started_at=1.0,
            ended_at=2.0,
            end_reason="disconnect",
            confidence=0.5,
            risk_score=10,
            risk_level="low",
            behavior_stage="reconnaissance",
            intent="unknown",
            classification_status="bogus_status",
        )


def test_manual_label_from_row_returns_storage_model():
    label = ManualLabelRecord(
        **ManualLabelInput(
            session_id=uuid4(),
            actor_label="commodity_bot",
            notes="Confirmed from command sequence.",
        ).model_dump()
    )
    row = manual_label_insert_params(label)

    stored_label = manual_label_from_row(row)

    assert stored_label == label


def test_dashboard_user_insert_params_match_storage_columns():
    user = DashboardUserRecord(
        email="analyst@example.com",
        password_hash="pbkdf2_sha256$1$salt$digest",
    )

    params = dashboard_user_insert_params(user)

    assert params["id"] == user.id
    assert params["email"] == "analyst@example.com"
    assert params["password_hash"] == "pbkdf2_sha256$1$salt$digest"
    assert params["created_at"] == user.created_at


def test_dashboard_user_from_row_returns_storage_model():
    user = DashboardUserRecord(
        email="analyst@example.com",
        password_hash="pbkdf2_sha256$1$salt$digest",
    )
    row = dashboard_user_insert_params(user)

    stored_user = dashboard_user_from_row(row)

    assert stored_user == user


def test_login_rate_limit_methods_are_backed_by_the_database(monkeypatch):
    """The login rate limiter must go through the repository (shared across
    every API worker process) rather than any process-local cache."""
    fetch_calls = []
    statement_calls = []
    insert_calls = []

    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        lambda database_url, sql, params: fetch_calls.append((sql, params)) or {"total": 3},
    )
    monkeypatch.setattr(
        "classifier.storage.repository._execute_statements",
        lambda database_url, statements: statement_calls.append(statements),
    )
    monkeypatch.setattr(
        "classifier.storage.repository._execute_insert",
        lambda database_url, sql, params: insert_calls.append((sql, params)),
    )

    repository = PostgresClassifierRepository("postgresql://example/echidra")

    total = repository.count_recent_login_failures("127.0.0.1:analyst@example.com", 900)
    assert total == 3
    assert fetch_calls[0][1] == {"key": "127.0.0.1:analyst@example.com", "window_seconds": 900}

    repository.record_login_failure("127.0.0.1:analyst@example.com", window_seconds=900)
    assert len(statement_calls[0]) == 2
    assert statement_calls[0][1][1] == {"key": "127.0.0.1:analyst@example.com"}

    repository.clear_login_failures("127.0.0.1:analyst@example.com")
    assert insert_calls[0][1] == {"key": "127.0.0.1:analyst@example.com"}


def test_issue_from_row_includes_mitre_techniques():
    issue_id = uuid4()
    row = {
        "id": issue_id,
        "title": "SSH password authentication is being targeted.",
        "severity": "high",
        "evidence": "37 brute-force sessions across 4 personas.",
        "recommended_fix": "Disable password login, enforce SSH keys.",
        "impact": "Reduces credential-access exposure.",
        "session_count": 37,
        "persona_count": 4,
        "status": "open",
        "created_at": datetime.now(timezone.utc),
    }
    mitre_rows = [
        {"issue_id": issue_id, "technique_index": 0, "technique_id": "T1110", "technique_name": "Brute Force"},
        {"issue_id": issue_id, "technique_index": 1, "technique_id": "T1078", "technique_name": "Valid Accounts"},
    ]

    issue = issue_from_row(row, mitre_rows)

    assert issue.id == issue_id
    assert issue.status == "open"
    assert [technique.id for technique in issue.mitre] == ["T1110", "T1078"]
    assert issue.mitre[0].name == "Brute Force"


def test_repository_list_issues_batches_mitre_techniques(monkeypatch):
    issue_id_1 = uuid4()
    issue_id_2 = uuid4()
    rows = [
        {
            "id": issue_id_1,
            "title": "SSH password authentication is being targeted.",
            "severity": "high",
            "evidence": "37 brute-force sessions across 4 personas.",
            "recommended_fix": "Disable password login.",
            "impact": "Reduces credential-access exposure.",
            "session_count": 37,
            "persona_count": 4,
            "status": "open",
            "created_at": datetime.now(timezone.utc),
        },
        {
            "id": issue_id_2,
            "title": "Attackers fingerprint the system before staging payloads.",
            "severity": "medium",
            "evidence": "24 sessions ran whoami.",
            "recommended_fix": "Trim shell banner detail.",
            "impact": "Shortens attacker dwell time before detection.",
            "session_count": 24,
            "persona_count": 3,
            "status": "open",
            "created_at": datetime.now(timezone.utc),
        },
    ]
    mitre_rows = [
        {"issue_id": issue_id_1, "technique_index": 0, "technique_id": "T1110", "technique_name": "Brute Force"},
        {
            "issue_id": issue_id_2,
            "technique_index": 0,
            "technique_id": "T1082",
            "technique_name": "System Information Discovery",
        },
    ]
    session_id_1 = uuid4()
    session_rows = [
        {"issue_id": issue_id_1, "session_id": session_id_1},
    ]
    source_ip_rows = [
        {"issue_id": issue_id_1, "peer_ip": "203.0.113.7"},
        {"issue_id": issue_id_1, "peer_ip": "198.51.100.4"},
    ]
    fetch_all_calls = []

    def fake_fetch_all(database_url, sql, params):
        fetch_all_calls.append((sql, params))
        if "FROM issues" in sql:
            return rows
        if "FROM issue_mitre_techniques" in sql:
            return mitre_rows
        if "peer_ip" in sql:
            return source_ip_rows
        if "FROM issue_sessions" in sql:
            return session_rows
        raise AssertionError(f"Unexpected _fetch_all query: {sql}")

    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)

    issues = PostgresClassifierRepository("postgresql://example/echidra").list_issues(status="open")

    # One query for issues, then one batched query each for all their MITRE
    # techniques, linked sessions and source addresses (no N+1).
    assert len(fetch_all_calls) == 4
    for call in fetch_all_calls[1:]:
        assert call[1] == {"issue_ids": [issue_id_1, issue_id_2]}
    assert [issue.id for issue in issues] == [issue_id_1, issue_id_2]
    assert issues[0].mitre[0].id == "T1110"
    assert issues[1].mitre[0].id == "T1082"
    assert issues[0].session_ids == [session_id_1]
    assert issues[1].session_ids == []
    # Busiest address first, as the query returns them.
    assert issues[0].source_ips == ["203.0.113.7", "198.51.100.4"]
    assert issues[1].source_ips == []


def test_list_session_events_returns_ordered_timeline(monkeypatch):
    session_id = uuid4()
    rows = [
        {"event_index": 0, "event_type": "command", "event_value": "whoami", "observed_at": 100.0},
        {"event_index": 1, "event_type": "command", "event_value": "cat /etc/passwd", "observed_at": 101.5},
        {"event_index": 2, "event_type": "decoy_file", "event_value": "/etc/passwd", "observed_at": None},
    ]
    calls = []

    def fake_fetch_all(database_url, sql, params):
        calls.append(params)
        return rows

    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)

    events = PostgresClassifierRepository("postgresql://example/echidra").list_session_events(session_id)

    assert calls == [{"session_id": session_id}]
    assert events == [StoredSessionEvent(**row) for row in rows]


def test_get_analytics_summary_aggregates_all_dimensions_without_driver(monkeypatch):
    """All nine aggregate queries must run via the simple per-call fallback
    (no psycopg installed / cursor-reuse path not exercised here)."""
    query_results = iter(
        [
            [{"hour": 9, "count": 3}, {"hour": 14, "count": 5}],
            [
                {"date": "2026-07-01", "risk_level": "critical", "count": 1},
                {"date": "2026-07-01", "risk_level": "high", "count": 2},
                {"date": "2026-07-01", "risk_level": "medium", "count": 3},
                {"date": "2026-07-02", "risk_level": "low", "count": 4},
                {"date": "2026-07-02", "risk_level": "none", "count": 1},
            ],
            [{"key": "credential_theft", "count": 2}, {"key": "reconnaissance", "count": 6}],
            [{"key": "whoami", "count": 9}],
            [{"key": "generic_linux", "count": 5}],
            [{"key": "United States", "count": 3}],
            [{"key": "tcp_shell", "count": 7}],
        ]
    )

    def raise_driver_missing():
        raise DatabaseDriverMissingError("psycopg is not installed")

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", raise_driver_missing)
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_all",
        lambda database_url, sql, params: next(query_results),
    )
    fetch_one_results = iter(
        [
            {"avg_dwell_seconds": 42.5},
            {"classified_sessions": 12, "unclassified_sessions": 3},
        ]
    )
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        lambda database_url, sql, params: next(fetch_one_results),
    )

    summary = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_analytics_summary(from_ts=1000.0, to_ts=2000.0)

    assert summary.intent_counts == {"credential_theft": 2, "reconnaissance": 6}
    assert summary.attacks_by_hour["09"] == 3
    assert summary.attacks_by_hour["14"] == 5
    assert summary.attacks_by_hour["00"] == 0  # hours with no data default to 0
    # critical folds into high, none folds into low.
    assert summary.risk_trend == [
        {"date": "2026-07-01", "high": 3, "medium": 3, "low": 0},
        {"date": "2026-07-02", "high": 0, "medium": 0, "low": 5},
    ]
    assert summary.risk_trend_bucket == "day"  # 1000s-2000s range is well under 31 days
    assert summary.top_commands == [{"command": "whoami", "count": 9}]
    assert summary.top_personas == [{"persona_id": "generic_linux", "count": 5}]
    assert summary.top_countries == [{"country": "United States", "count": 3}]
    assert summary.protocol_breakdown == [{"protocol": "tcp_shell", "count": 7}]
    assert summary.avg_dwell_seconds == 42.5
    assert summary.classified_sessions == 12
    assert summary.unclassified_sessions == 3


def test_pivot_risk_trend_keeps_empty_buckets_and_empties_a_range_without_runs():
    """The risk trend SQL returns every bucket in the range, with a NULL
    risk_level row for one that had no runs, so an empty day stays as an
    empty column instead of the chart closing the gap. A range with no runs
    at all comes back empty, so the chart shows N/A."""
    from classifier.storage.repository import _analytics_risk_trend_sql, _pivot_risk_trend

    assert _pivot_risk_trend(
        [
            {"date": "2026-07-01", "risk_level": "high", "count": 2},
            {"date": "2026-07-02", "risk_level": None, "count": 0},
            {"date": "2026-07-03", "risk_level": "low", "count": 1},
        ]
    ) == [
        {"date": "2026-07-01", "high": 2, "medium": 0, "low": 0},
        {"date": "2026-07-02", "high": 0, "medium": 0, "low": 0},
        {"date": "2026-07-03", "high": 0, "medium": 0, "low": 1},
    ]
    assert _pivot_risk_trend(
        [
            {"date": "2026-07-01", "risk_level": None, "count": 0},
            {"date": "2026-07-02", "risk_level": None, "count": 0},
        ]
    ) == []

    for bucket, unit in (("day", "day"), ("week", "week"), ("month", "month")):
        sql = _analytics_risk_trend_sql(bucket)
        assert f"interval '1 {unit}'" in sql
        assert "LEFT JOIN counts ON counts.date = buckets.date" in sql


def test_get_analytics_summary_coverage_defaults_to_zero_when_no_runs(monkeypatch):
    """With no classifier runs in range, coverage must read 0/0, not crash on
    a missing row or NULL counts."""

    def raise_driver_missing():
        raise DatabaseDriverMissingError("psycopg is not installed")

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", raise_driver_missing)
    monkeypatch.setattr("classifier.storage.repository._fetch_all", lambda database_url, sql, params: [])
    fetch_one_results = iter([None, {"classified_sessions": None, "unclassified_sessions": None}])
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        lambda database_url, sql, params: next(fetch_one_results),
    )

    summary = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_analytics_summary(from_ts=1000.0, to_ts=2000.0)

    assert summary.classified_sessions == 0
    assert summary.unclassified_sessions == 0
    assert summary.avg_dwell_seconds is None


def test_repository_update_issue_status_returns_none_when_missing(monkeypatch):
    monkeypatch.setattr("classifier.storage.repository._execute_insert", lambda *args, **kwargs: None)
    monkeypatch.setattr("classifier.storage.repository._fetch_one", lambda *args, **kwargs: None)

    result = PostgresClassifierRepository("postgresql://example/echidra").update_issue_status(
        uuid4(), "closed"
    )

    assert result is None


def test_repository_update_issue_status_returns_updated_record(monkeypatch):
    issue_id = uuid4()
    row = {
        "id": issue_id,
        "title": "The same scanner ASNs revisit after short cooldowns to re-validate access.",
        "severity": "medium",
        "evidence": "12 sessions from 3 ASNs returned within 24 hours of a prior scan.",
        "recommended_fix": "Throttle by ASN with an escalating cooldown.",
        "impact": "Frees analyst attention for genuine attacker sessions.",
        "session_count": 12,
        "persona_count": 3,
        "status": "closed",
        "created_at": datetime.now(timezone.utc),
    }
    mitre_rows = [
        {"issue_id": issue_id, "technique_index": 0, "technique_id": "T1595", "technique_name": "Active Scanning"}
    ]
    session_rows = [{"issue_id": issue_id, "session_id": uuid4()}]

    def fake_fetch_all(database_url, sql, params):
        if "FROM issue_mitre_techniques" in sql:
            return mitre_rows
        if "FROM issue_sessions" in sql:
            return session_rows
        raise AssertionError(f"Unexpected _fetch_all query: {sql}")

    monkeypatch.setattr("classifier.storage.repository._execute_insert", lambda *args, **kwargs: None)
    monkeypatch.setattr("classifier.storage.repository._fetch_one", lambda *args, **kwargs: row)
    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)

    updated = PostgresClassifierRepository("postgresql://example/echidra").update_issue_status(
        issue_id, "closed"
    )

    assert updated.status == "closed"
    assert updated.mitre[0].id == "T1595"
    assert updated.session_ids == [session_rows[0]["session_id"]]


def make_issue(**overrides):
    fields = {
        "title": "SSH password authentication is being targeted.",
        "severity": "high",
        "evidence": "37 brute-force sessions across 4 personas.",
        "recommended_fix": "Disable password login, enforce SSH keys.",
        "impact": "Reduces credential-access exposure.",
        "session_count": 37,
        "persona_count": 4,
        "status": "open",
        "mitre": [MitreTechnique(id="T1110", name="Brute Force")],
    }
    fields.update(overrides)
    return IssueRecord(**fields)


def test_issue_insert_params_match_storage_columns():
    issue = make_issue()

    params = issue_insert_params(issue)

    assert params["id"] == issue.id
    assert params["title"] == issue.title
    assert params["severity"] == "high"
    assert params["session_count"] == 37
    assert params["persona_count"] == 4
    assert params["status"] == "open"


def test_issue_upsert_statements_includes_parent_and_child_writes():
    session_id_1, session_id_2 = uuid4(), uuid4()
    issue = make_issue(
        mitre=[
            MitreTechnique(id="T1110", name="Brute Force"),
            MitreTechnique(id="T1078", name="Valid Accounts"),
        ],
        session_ids=[session_id_1, session_id_2],
    )

    statements = issue_upsert_statements(issue)

    assert "INSERT INTO issues" in statements[0][0]
    assert "ON CONFLICT (id) DO UPDATE" in statements[0][0]
    # Status is only ever changed by the upsert to reopen an issue that
    # picked up new sessions -- an analyst's status is otherwise kept.
    update_clause = statements[0][0].split("DO UPDATE SET")[1]
    assert "WHEN EXCLUDED.session_count > issues.session_count THEN 'open'" in update_clause
    assert "ELSE issues.status" in update_clause
    assert "DELETE FROM issue_mitre_techniques" in statements[1][0]
    assert statements[1][1] == {"issue_id": issue.id}
    assert statements[2][1]["technique_id"] == "T1110"
    assert statements[3][1]["technique_id"] == "T1078"
    assert "DELETE FROM issue_sessions" in statements[4][0]
    assert statements[4][1] == {"issue_id": issue.id}
    # All linked sessions in one statement, not one INSERT per session.
    assert "unnest(%(session_ids)s::uuid[])" in statements[5][0]
    assert statements[5][1] == {"issue_id": issue.id, "session_ids": [session_id_1, session_id_2]}
    assert len(statements) == 6


def test_issue_upsert_statements_skips_session_insert_when_issue_has_none():
    issue = make_issue(session_ids=[])

    statements = issue_upsert_statements(issue)

    assert "DELETE FROM issue_sessions" in statements[-1][0]


class RecordingCursor:
    """Records each execute() and answers fetchall() from a queue of
    canned results, one per query that returns rows."""

    def __init__(self, results=None):
        self.executed = []
        self.results = list(results or [])

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchall(self):
        return self.results.pop(0)


def test_issue_sync_store_loads_only_the_queued_runs():
    run_ids = [uuid4(), uuid4()]
    aggregates = [{"actor_label": "automated_scanner", "mitre_tag": "T1087", "max_risk_rank": 2}]
    cursor = RecordingCursor([aggregates])

    result = IssueSyncStore(cursor).load_runs(run_ids=run_ids)

    assert result == aggregates
    create_sql, fill = cursor.executed[0][0], cursor.executed[1]
    assert "CREATE TEMP TABLE issue_sync_runs" in create_sql
    assert "ON COMMIT DROP" in create_sql
    assert "signal_type = 'mitre_tag'" in fill[0]
    assert "classifier_runs.id = ANY(%(run_ids)s::uuid[])" in fill[0]
    assert fill[1] == {"run_ids": run_ids}
    assert cursor.executed[2][0] == "ANALYZE issue_sync_runs"
    # Evidence is read once for every pair and ranked, not re-read per pair.
    aggregate_sql = cursor.executed[3][0]
    assert "ROW_NUMBER() OVER (PARTITION BY actor_label, mitre_tag" in aggregate_sql
    assert "ranked_evidence.rn <= 5" in aggregate_sql


def test_issue_sync_store_loads_every_run_or_one_pair():
    cursor = RecordingCursor([[], []])
    store = IssueSyncStore(cursor)

    store.load_runs()
    every_run = cursor.executed[1]
    assert "ANY(%(run_ids)s" not in every_run[0]
    assert every_run[1] is None

    cursor.executed.clear()
    store.load_runs(pair=("brute_force_bot", "T1110"))
    one_pair = cursor.executed[1]
    assert "mitre_signals.signal_value = %(mitre_tag)s" in one_pair[0]
    assert one_pair[1] == {"actor_label": "brute_force_bot", "mitre_tag": "T1110"}

    with pytest.raises(ValueError):
        store.load_runs(run_ids=[uuid4()], pair=("brute_force_bot", "T1110"))


def test_issue_sync_store_merge_counts_only_newly_linked_rows():
    issue_id = uuid4()
    cursor = RecordingCursor(
        [
            [{"issue_id": issue_id, "added": 3}],
            [],
            [{"issue_id": issue_id, "added": 1}],
        ]
    )

    added = IssueSyncStore(cursor).merge_pairs(
        {("automated_scanner", "T1087"): issue_id},
        reset_issue_ids=[issue_id],
    )

    assert added == {issue_id: {"sessions": 3, "personas": 0, "source_ips": 1}}
    statements = [sql for sql, _params in cursor.executed]
    assert "CREATE TEMP TABLE issue_sync_pairs" in statements[0]
    assert cursor.executed[1][1] == {
        "actor_labels": ["automated_scanner"],
        "mitre_tags": ["T1087"],
        "issue_ids": [issue_id],
    }
    assert "ON CONFLICT (id) DO NOTHING" in statements[2]
    assert "DELETE FROM issue_source_ips" in statements[3]
    assert cursor.executed[3][1] == {"issue_ids": [issue_id]}
    for sql in statements[4:]:
        assert "ON CONFLICT" in sql
        assert "DO NOTHING" in sql
        assert "RETURNING issue_id" in sql


def test_issue_sync_store_merge_without_reset_keeps_existing_links():
    issue_id = uuid4()
    cursor = RecordingCursor([[], [], []])

    IssueSyncStore(cursor).merge_pairs({("automated_scanner", "T1087"): issue_id}, reset_issue_ids=[])

    assert not any("DELETE FROM" in sql for sql, _params in cursor.executed)


def test_issue_sync_store_write_rollup_issue_keeps_stored_status():
    issue = make_issue(status="open", actor_label="automated_scanner")
    cursor = RecordingCursor([[{"status": "closed"}]])
    rollup = {
        "source_ip_count": 2,
        "first_seen": 1.0,
        "last_seen": 2.0,
        "max_risk_rank": 3,
        "sample_evidence": ["whoami"],
    }

    result = IssueSyncStore(cursor).write_rollup_issue(issue, rollup)

    assert result.status == "closed"
    update_sql, params = cursor.executed[0]
    assert "WHEN %(session_count)s > issues.session_count THEN 'open'" in update_sql
    assert "rollup_source = 'classifier'" in update_sql
    assert params["sample_evidence"] == ["whoami"]
    assert params["source_ip_count"] == 2
    assert "DELETE FROM issue_mitre_techniques" in cursor.executed[1][0]
    assert cursor.executed[2][1]["technique_id"] == "T1110"


def test_repository_ping_uses_short_timeouts(monkeypatch):
    executed = []
    connect_kwargs = {}

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql):
            executed.append(sql)

    class FakePsycopg:
        @staticmethod
        def connect(database_url, **kwargs):
            connect_kwargs.update(kwargs)
            return FakeConnection()

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", lambda: FakePsycopg)

    PostgresClassifierRepository("postgresql://example/echidra").ping()

    assert executed == ["SELECT 1"]
    assert connect_kwargs["connect_timeout"] == 2
    assert connect_kwargs["options"] == "-c statement_timeout=2000"


@pytest.mark.parametrize("lock_timeout_seconds", [0, 5])
def test_apply_schema_runs_under_one_lock(monkeypatch, tmp_path, lock_timeout_seconds):
    """The honeypot applies the schema at start, possibly while init-db
    runs: the advisory lock makes one wait for the other."""
    from classifier.storage.repository import _SCHEMA_LOCK_KEY, apply_schema

    executed = []
    connect_kwargs = {}

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=None):
            executed.append((sql, params))

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def transaction(self):
            return self

        def cursor(self):
            return FakeCursor()

    class FakePsycopg:
        @staticmethod
        def connect(database_url, **kwargs):
            connect_kwargs.update(kwargs)
            return FakeConnection()

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", lambda: FakePsycopg)
    schema_path = tmp_path / "schema.sql"
    schema_path.write_text("CREATE TABLE example(id integer);", encoding="utf-8")

    apply_schema("postgresql://example/echidra", schema_path, lock_timeout_seconds=lock_timeout_seconds)

    assert executed[0] == ("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK_KEY,))
    if lock_timeout_seconds:
        assert executed[1] == ("SET LOCAL lock_timeout = '5s'", None)
    assert executed[-1] == ("CREATE TABLE example(id integer);", None)
    assert len(executed) == (3 if lock_timeout_seconds else 2)
    # No statement timeout: a new index on a large table may take a while.
    assert connect_kwargs["options"] == "-c statement_timeout=0"
    assert connect_kwargs["connect_timeout"] == 10


def test_database_disk_full_is_told_apart_from_an_unreachable_database():
    psycopg = pytest.importorskip("psycopg")
    from classifier.storage import is_database_disk_full, is_database_unavailable

    disk_full = psycopg.errors.DiskFull("could not extend file")
    refused = psycopg.OperationalError("connection refused")

    assert is_database_disk_full(disk_full) and is_database_unavailable(disk_full)
    assert not is_database_disk_full(refused) and is_database_unavailable(refused)


@pytest.mark.parametrize("error_name", ["QueryCanceled", "DeadlockDetected", "LockNotAvailable"])
def test_a_busy_database_is_told_apart_from_an_unreachable_one(error_name):
    psycopg = pytest.importorskip("psycopg")
    from classifier.storage import is_database_busy, is_database_unavailable

    busy = getattr(psycopg.errors, error_name)("took too long")
    refused = psycopg.OperationalError("connection refused")

    assert is_database_busy(busy) and not is_database_unavailable(busy)
    assert not is_database_busy(refused)


def test_stored_session_check_counts_a_run_of_any_classification_status():
    from classifier.storage.repository import SELECT_STORED_SESSION_IDS_SQL

    # Weak-evidence sessions are stored as 'partial' or 'insufficient_data';
    # they must count as stored, or `echidra import` stores them again on
    # every run.
    assert "classification_status" not in SELECT_STORED_SESSION_IDS_SQL


@pytest.mark.parametrize("already_stored", [True, False])
def test_save_classifier_run_if_new_checks_and_writes_under_one_lock(monkeypatch, already_stored):
    executed = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=None):
            executed.append(sql)

        def fetchone(self):
            return {"session_id": "stored"} if already_stored else None

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        @contextmanager
        def transaction(self):
            yield

        def cursor(self):
            return FakeCursor()

    class FakePsycopg:
        @staticmethod
        def connect(database_url, **kwargs):
            return FakeConnection()

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", lambda: FakePsycopg)
    session = SessionRecord.model_validate(make_record())
    summary = classify_session_record(make_record())

    run = PostgresClassifierRepository("postgresql://example/echidra").save_classifier_run_if_new(
        session, summary
    )

    assert "pg_advisory_xact_lock" in executed[0]
    assert "FROM classifier_runs" in executed[1]
    if already_stored:
        assert run is None
        assert len(executed) == 2
    else:
        assert run is not None and run.session_id == session.session_id
        assert len(executed) > 2


def test_repository_issue_sync_transaction_uses_longer_timeout_and_lock(monkeypatch):
    executed = []
    connect_kwargs = {}

    class FakeCursor(RecordingCursor):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def fetchone(self):
            return {"locked": locked}

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        @contextmanager
        def transaction(self):
            yield

        def cursor(self, row_factory=None):
            cursor = FakeCursor()
            cursor.executed = executed
            return cursor

    class FakePsycopg:
        class rows:
            dict_row = object()

        @staticmethod
        def connect(database_url, **kwargs):
            connect_kwargs.update(kwargs)
            return FakeConnection()

    monkeypatch.setattr("classifier.storage.repository._load_psycopg", lambda: FakePsycopg)
    repository = PostgresClassifierRepository("postgresql://example/echidra")

    locked = True
    with repository.issue_sync_transaction() as store:
        assert isinstance(store, IssueSyncStore)
    assert connect_kwargs["options"] == "-c statement_timeout=300000"
    assert "pg_try_advisory_xact_lock" in executed[0][0]

    locked = False
    with repository.issue_sync_transaction() as store:
        assert store is None


def test_repository_upsert_issue_refetches_persisted_status(monkeypatch):
    issue = make_issue(status="open")
    persisted_row = {**issue.model_dump(exclude={"mitre", "session_ids"}), "status": "closed"}
    mitre_rows = [
        {"issue_id": issue.id, "technique_index": 0, "technique_id": "T1110", "technique_name": "Brute Force"}
    ]
    session_rows = [{"issue_id": issue.id, "session_id": uuid4()}]

    def fake_fetch_all(database_url, sql, params):
        if "FROM issue_mitre_techniques" in sql:
            return mitre_rows
        if "FROM issue_sessions" in sql:
            return session_rows
        raise AssertionError(f"Unexpected _fetch_all query: {sql}")

    monkeypatch.setattr("classifier.storage.repository._execute_statements", lambda *args, **kwargs: None)
    monkeypatch.setattr("classifier.storage.repository._fetch_one", lambda *args, **kwargs: persisted_row)
    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)

    result = PostgresClassifierRepository("postgresql://example/echidra").upsert_issue(issue)

    # Even though the in-memory issue says "open", the DB already had this
    # issue closed by an analyst — the upsert must not silently reopen it.
    assert result.status == "closed"
    assert result.mitre[0].id == "T1110"
    assert result.session_ids == [session_rows[0]["session_id"]]


def test_dashboard_report_summary_combines_database_aggregates_without_driver(monkeypatch):
    """When psycopg itself is unavailable, fall back to the simple per-call helpers."""
    overview = {
        "total_runs": 12,
        "elevated_runs": 4,
        "distinct_personas": 3,
        "manual_labels": 2,
        "average_risk_score": 42.5,
    }
    grouped_rows = iter(
        [
            [{"key": "high", "count": 4}, {"key": "low", "count": 8}],
            [{"key": "commodity_bot", "count": 7}],
            [{"key": "reconnaissance", "count": 6}],
        ]
    )

    def raise_driver_missing():
        raise DatabaseDriverMissingError("psycopg is not installed")

    monkeypatch.setattr(
        "classifier.storage.repository._load_psycopg",
        raise_driver_missing,
    )
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_one",
        lambda database_url, sql, params: overview,
    )
    monkeypatch.setattr(
        "classifier.storage.repository._fetch_all",
        lambda database_url, sql, params: next(grouped_rows),
    )

    summary = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_dashboard_report_summary()

    assert summary == DashboardReportSummary(
        **overview,
        risk_counts={"high": 4, "low": 8},
        actor_counts={"commodity_bot": 7},
        intent_counts={"reconnaissance": 6},
    )


class _FakeCursor:
    """Stand-in for a psycopg cursor serving one canned result per execute()."""

    def __init__(self, result_sequence):
        self._results = list(result_sequence)

    def execute(self, sql, params):
        pass

    def fetchall(self):
        return self._results.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class _FakeConnection:
    """Stand-in for a psycopg connection that always hands back one cursor."""

    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self, row_factory=None):
        return self._cursor

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def test_dashboard_report_summary_reuses_one_connection_when_driver_available(monkeypatch):
    """Regression test: overview + all three count queries must run even when
    the overview row is found (previously, a stray indent meant risk/actor/
    intent counts were only computed when overview was None, raising a
    NameError as soon as a real database had any classifier runs)."""
    overview_row = {
        "total_runs": 12,
        "elevated_runs": 4,
        "distinct_personas": 3,
        "manual_labels": 2,
        "average_risk_score": 42.5,
    }
    cursor = _FakeCursor(
        [
            [overview_row],
            [{"key": "high", "count": 4}, {"key": "low", "count": 8}],
            [{"key": "commodity_bot", "count": 7}],
            [{"key": "reconnaissance", "count": 6}],
        ]
    )
    connection = _FakeConnection(cursor)

    class _FakeRows:
        dict_row = object()

    class _FakePsycopg:
        rows = _FakeRows()

        @staticmethod
        def connect(database_url, **kwargs):
            return connection

    monkeypatch.setattr(
        "classifier.storage.repository._load_psycopg",
        lambda: _FakePsycopg,
    )

    summary = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_dashboard_report_summary()

    assert summary == DashboardReportSummary(
        **overview_row,
        risk_counts={"high": 4, "low": 8},
        actor_counts={"commodity_bot": 7},
        intent_counts={"reconnaissance": 6},
    )


def test_get_persona_analytics_reuses_one_connection_when_driver_available(monkeypatch):
    """get_persona_analytics shares _fetch_aggregate_batch with
    get_dashboard_report_summary -- exercise its own seven-query order with a
    real (fake) psycopg connection/cursor, not just the per-call fallback."""
    cursor = _FakeCursor(
        [
            [{"total": 9}],
            [{"date": "2026-07-01", "count": 3}],
            [{"key": "reconnaissance", "count": 5}],
            [{"key": "high", "count": 2}],
            [{"technique_id": "T1110", "count": 4}],
            [{"hour": 14, "count": 6}],
            [{"key": "United States", "count": 1}],
        ]
    )
    connection = _FakeConnection(cursor)

    class _FakeRows:
        dict_row = object()

    class _FakePsycopg:
        rows = _FakeRows()

        @staticmethod
        def connect(database_url, **kwargs):
            return connection

    monkeypatch.setattr(
        "classifier.storage.repository._load_psycopg",
        lambda: _FakePsycopg,
    )
    monkeypatch.setattr(
        "classifier.storage.repository.load_mitre_technique_catalog",
        lambda: {},
    )

    analytics = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_persona_analytics("generic_linux")

    assert analytics.sessions_captured == 9
    assert analytics.sessions_trend == [{"date": "2026-07-01", "count": 3}]
    assert analytics.intent_counts == {"reconnaissance": 5}
    assert analytics.risk_counts == {"high": 2}
    assert analytics.top_techniques == [{"id": "T1110", "name": "T1110", "count": 4}]
    # All 24 hours, 0 where there were no sessions, so the chart is evenly
    # spaced (the trend's empty days are filled by its SQL).
    assert analytics.peak_hours == [{"hour": hour, "count": 6 if hour == 14 else 0} for hour in range(24)]
    assert analytics.top_countries == [{"country": "United States", "count": 1}]


def test_get_persona_analytics_leaves_charts_empty_when_the_range_has_no_sessions(monkeypatch):
    """The trend SQL returns every day in the range, so a range with no
    sessions comes back as all zeros. Both charts stay empty then, so the
    page shows N/A instead of a flat line at 0."""
    cursor = _FakeCursor(
        [
            [{"total": 0}],
            [{"date": "2026-07-01", "count": 0}, {"date": "2026-07-02", "count": 0}],
            [],
            [],
            [],
            [],
            [],
        ]
    )
    connection = _FakeConnection(cursor)

    class _FakeRows:
        dict_row = object()

    class _FakePsycopg:
        rows = _FakeRows()

        @staticmethod
        def connect(database_url, **kwargs):
            return connection

    monkeypatch.setattr(
        "classifier.storage.repository._load_psycopg",
        lambda: _FakePsycopg,
    )
    monkeypatch.setattr(
        "classifier.storage.repository.load_mitre_technique_catalog",
        lambda: {},
    )

    analytics = PostgresClassifierRepository(
        "postgresql://example/echidra"
    ).get_persona_analytics("generic_linux", 1782864000.0, 1783036800.0)

    assert analytics.sessions_trend == []
    assert analytics.peak_hours == []


def test_classifier_run_list_query_applies_supported_filters():
    session_id = uuid4()

    sql, params = classifier_run_list_query(
        session_id=session_id,
        risk_level="high",
        actor_label="commodity_bot",
        persona_id="ubuntu_web_server",
        limit=25,
    )

    assert "FROM classifier_runs" in sql
    assert "JOIN sessions" in sql
    assert "classifier_runs.session_id = %(session_id)s" in sql
    assert "classifier_runs.risk_level = %(risk_level)s" in sql
    assert "classifier_runs.actor_label = %(actor_label)s" in sql
    assert "sessions.persona_id = %(persona_id)s" in sql
    assert "ORDER BY sessions.started_at DESC, classifier_runs.id DESC" in sql
    assert "LIMIT %(limit)s" in sql
    assert params == {
        "session_id": session_id,
        "risk_level": "high",
        "actor_label": "commodity_bot",
        "persona_id": "ubuntu_web_server",
        "limit": 25,
    }


def test_classifier_run_list_query_unclassified_matches_null_actor():
    sql, params = classifier_run_list_query(actor_label="unclassified", limit=25)

    assert "classifier_runs.actor_label IS NULL" in sql
    assert "%(actor_label)s" not in sql
    assert params == {"limit": 25}


def test_classifier_run_list_query_offset_pages_past_the_limit():
    sql, params = classifier_run_list_query(limit=500, offset=500)

    assert sql.endswith("LIMIT %(limit)s\nOFFSET %(offset)s")
    assert params["offset"] == 500

    sql, params = classifier_run_list_query(limit=500)
    assert "OFFSET" not in sql
    assert "offset" not in params


def test_classifier_run_list_query_scopes_to_an_issues_sessions():
    issue_id = uuid4()

    sql, params = classifier_run_list_query(issue_id=issue_id, limit=25)

    assert "SELECT session_id FROM issue_sessions WHERE issue_id = %(issue_id)s" in sql
    assert "from_ts" not in sql
    assert params == {"issue_id": issue_id, "limit": 25}


def test_classifier_run_list_query_applies_date_range_filter():
    """sessions.html previously fetched a flat limit=500 (most-recent-first)
    and filtered by date range only client-side -- a range older than the
    500th-most-recent session would silently lose matching data. This must
    filter server-side against sessions.started_at instead."""
    sql, params = classifier_run_list_query(from_ts=1000.0, to_ts=2000.0, limit=25)

    assert "sessions.started_at >= %(from_ts)s" in sql
    assert "sessions.started_at <= %(to_ts)s" in sql
    assert params == {"from_ts": 1000.0, "to_ts": 2000.0, "limit": 25}


def test_classifier_run_list_query_omits_range_filter_when_not_given():
    sql, params = classifier_run_list_query(limit=25)

    assert "from_ts" not in sql
    assert "to_ts" not in sql
    assert params == {"limit": 25}


def test_manual_label_list_query_applies_supported_filters():
    session_id = uuid4()
    classifier_run_id = uuid4()

    sql, params = manual_label_list_query(
        session_id=session_id,
        classifier_run_id=classifier_run_id,
        limit=10,
    )

    assert "FROM manual_labels" in sql
    assert "session_id = %(session_id)s" in sql
    assert "classifier_run_id = %(classifier_run_id)s" in sql
    assert "ORDER BY created_at DESC, id DESC" in sql
    assert "LIMIT %(limit)s" in sql
    assert params == {
        "session_id": session_id,
        "classifier_run_id": classifier_run_id,
        "limit": 10,
    }


def test_issue_list_query_applies_status_filter():
    sql, params = issue_list_query(status="open", limit=10)

    assert "FROM issues" in sql
    assert "status = %(status)s" in sql
    assert "ORDER BY session_count DESC, created_at DESC" in sql
    assert "LIMIT %(limit)s" in sql
    assert params == {"status": "open", "limit": 10}


def test_issue_list_query_omits_filter_when_status_not_given():
    sql, params = issue_list_query(limit=10)

    assert "WHERE" not in sql
    assert params == {"limit": 10}


def test_issue_list_query_counts_only_sessions_in_the_date_range():
    sql, params = issue_list_query(status="open", limit=10, from_ts=100.0, to_ts=200.0)

    assert "FROM issue_sessions" in sql
    assert "in_range.session_count" in sql
    assert "sessions.started_at >= %(from_ts)s" in sql
    assert "sessions.started_at <= %(to_ts)s" in sql
    assert "status = %(status)s" in sql
    assert params == {"status": "open", "limit": 10, "from_ts": 100.0, "to_ts": 200.0}


def test_issue_list_query_clamps_limit_to_maximum():
    _, params = issue_list_query(limit=10_000)

    assert params["limit"] == 500


def test_storage_cli_init_db_requires_database_url(monkeypatch, capsys):
    monkeypatch.delenv("ECHIDRA_DATABASE_URL", raising=False)

    exit_code = storage_cli.main(["init-db"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "ECHIDRA_DATABASE_URL is not set" in captured.err
    assert "postgresql://" not in captured.err


def test_storage_cli_init_db_reports_placeholder_database_url(
    monkeypatch,
    tmp_path,
    capsys,
):
    schema_path = tmp_path / "schema.sql"
    schema_path.write_text("CREATE TABLE example(id integer);", encoding="utf-8")
    database_url = "postgresql://YOUR_USER:secret@example.local:5432/echidra"

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)

    def failing_apply_schema(url, path):
        raise AssertionError("should not attempt to connect with placeholders")

    monkeypatch.setattr(storage_cli, "apply_schema", failing_apply_schema)

    exit_code = storage_cli.main(["init-db", "--schema", str(schema_path)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "still contains the placeholder YOUR_USER" in captured.err
    assert "secret" not in captured.err


def test_storage_cli_init_db_applies_schema_without_printing_url(
    monkeypatch,
    tmp_path,
    capsys,
):
    schema_path = tmp_path / "schema.sql"
    schema_path.write_text("CREATE TABLE example(id integer);", encoding="utf-8")
    database_url = "postgresql://user:secret@example.local:5432/echidra"
    calls = []

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)
    monkeypatch.setattr(
        storage_cli,
        "apply_schema",
        lambda url, path: calls.append((url, path)),
    )

    exit_code = storage_cli.main(["init-db", "--schema", str(schema_path)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert calls == [(database_url, schema_path)]
    assert captured.out == (
        "Connecting to postgresql://user:***@example.local:5432/echidra ...\n"
        "database initialized\n"
    )
    assert "secret" not in captured.out
    assert "secret" not in captured.err


def test_storage_cli_init_db_redacts_database_url_in_errors(
    monkeypatch,
    tmp_path,
    capsys,
):
    schema_path = tmp_path / "schema.sql"
    schema_path.write_text("CREATE TABLE example(id integer);", encoding="utf-8")
    database_url = "postgresql://user:secret@example.local:5432/echidra"

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)

    def failing_apply_schema(url, path):
        raise RuntimeError(f"could not connect to {url}")

    monkeypatch.setattr(storage_cli, "apply_schema", failing_apply_schema)

    exit_code = storage_cli.main(["init-db", "--schema", str(schema_path)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "postgresql://user:***@example.local:5432/echidra" in captured.err
    assert "secret" not in captured.err


def test_storage_cli_init_db_can_seed_demo_issues_when_requested(
    monkeypatch,
    tmp_path,
    capsys,
):
    schema_path = tmp_path / "schema.sql"
    schema_path.write_text("CREATE TABLE example(id integer);", encoding="utf-8")
    database_url = "postgresql://user:secret@example.local:5432/echidra"
    calls = []

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)
    monkeypatch.setattr(
        storage_cli,
        "apply_schema",
        lambda url, path: calls.append(("schema", url, path)),
    )
    monkeypatch.setattr(
        storage_cli,
        "seed_demo_issues",
        lambda url, path=None: calls.append(("seed", url, path)),
    )

    exit_code = storage_cli.main(
        ["init-db", "--schema", str(schema_path), "--seed-demo-issues"]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert calls[0] == ("schema", database_url, schema_path)
    assert calls[1][0] == "seed"
    assert calls[1][1] == database_url
    assert captured.out == (
        "Connecting to postgresql://user:***@example.local:5432/echidra ...\n"
        "database initialized\n"
    )
    assert "secret" not in captured.out


def test_storage_cli_sync_issues_requires_database_url(monkeypatch, capsys):
    monkeypatch.delenv("ECHIDRA_DATABASE_URL", raising=False)

    exit_code = storage_cli.main(["sync-issues"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "ECHIDRA_DATABASE_URL is not set" in captured.err
    assert "postgresql://" not in captured.err


def test_storage_cli_sync_issues_reports_placeholder_database_url(monkeypatch, capsys):
    database_url = "postgresql://YOUR_USER:secret@example.local:5432/echidra"
    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)

    def failing_sync(**kwargs):
        raise AssertionError("should not attempt to connect with placeholders")

    monkeypatch.setattr(storage_cli, "sync_issues_from_classifier_runs", failing_sync)

    exit_code = storage_cli.main(["sync-issues"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "still contains the placeholder YOUR_USER" in captured.err
    assert "secret" not in captured.err


def test_storage_cli_sync_issues_runs_sync_and_prints_count(monkeypatch, capsys):
    database_url = "postgresql://user:secret@example.local:5432/echidra"
    calls = []

    def fake_sync(**kwargs):
        calls.append(kwargs)
        return [object(), object()]

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)
    monkeypatch.setattr(storage_cli, "sync_issues_from_classifier_runs", fake_sync)

    exit_code = storage_cli.main(["sync-issues"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert calls[0]["database_url"] == database_url
    assert calls[0]["full"] is False
    assert captured.out == "synced 2 issue(s)\n"
    assert "secret" not in captured.out


def test_storage_cli_sync_issues_full_flag_requests_a_rebuild(monkeypatch, capsys):
    calls = []

    def fake_sync(**kwargs):
        calls.append(kwargs)
        return []

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", "postgresql://user:secret@example.local:5432/echidra")
    monkeypatch.setattr(storage_cli, "sync_issues_from_classifier_runs", fake_sync)

    exit_code = storage_cli.main(["sync-issues", "--full"])

    assert exit_code == 0
    assert calls[0]["full"] is True


def test_storage_cli_sync_issues_reports_a_sync_already_running(monkeypatch, capsys):
    from classifier.storage.issue_sync import IssueSyncInProgressError

    def busy_sync(**kwargs):
        raise IssueSyncInProgressError("another issue sync is running")

    monkeypatch.setenv("ECHIDRA_DATABASE_URL", "postgresql://user:secret@example.local:5432/echidra")
    monkeypatch.setattr(storage_cli, "sync_issues_from_classifier_runs", busy_sync)

    exit_code = storage_cli.main(["sync-issues"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "another issue sync is running" in captured.err


def test_storage_cli_sync_issues_redacts_database_url_in_errors(monkeypatch, capsys):
    database_url = "postgresql://user:secret@example.local:5432/echidra"
    monkeypatch.setenv("ECHIDRA_DATABASE_URL", database_url)

    def failing_sync(**kwargs):
        raise RuntimeError(f"could not connect to {kwargs['database_url']}")

    monkeypatch.setattr(storage_cli, "sync_issues_from_classifier_runs", failing_sync)

    exit_code = storage_cli.main(["sync-issues"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "postgresql://user:***@example.local:5432/echidra" in captured.err
    assert "secret" not in captured.err


def test_create_persona_config_translates_unique_violation_to_conflict_error(monkeypatch):
    """A duplicate slug ID must surface as PersonaConfigAlreadyExistsError,
    from the DB's own unique constraint rather than a prior existence check
    (which would be a TOCTOU race between two concurrent create requests)."""
    import psycopg

    def raise_unique_violation(*args, **kwargs):
        raise psycopg.errors.UniqueViolation("duplicate key value violates unique constraint")

    monkeypatch.setattr("classifier.storage.repository._execute_insert", raise_unique_violation)

    repository = PostgresClassifierRepository("postgresql://example/echidra")

    with pytest.raises(PersonaConfigAlreadyExistsError):
        repository.create_persona_config("generic_linux", PersonaConfigInput(name="Generic Linux"))


def test_list_attacker_ips_passes_window_and_thresholds(monkeypatch):
    from classifier.storage.repository import (
        SELECT_ATTACKER_IPS_SQL,
        PostgresClassifierRepository,
    )

    captured = {}
    rows = [{"peer_ip": "45.155.205.7", "session_count": 2, "first_seen": 1.0,
             "last_seen": 2.0, "max_risk_rank": 3}]

    def fake_fetch_all(database_url, sql, params):
        captured.update(sql=sql, params=params)
        return rows

    monkeypatch.setattr("classifier.storage.repository._fetch_all", fake_fetch_all)
    repository = PostgresClassifierRepository("postgresql://example/echidra")

    result = repository.list_attacker_ips(since_ts=100.0, min_risk_rank=2, min_sessions=3)

    assert result == rows
    assert captured["sql"] is SELECT_ATTACKER_IPS_SQL
    assert captured["params"] == {
        "since_ts": 100.0, "until_ts": None, "min_risk_rank": 2, "min_sessions": 3,
    }

    repository.list_attacker_ips(since_ts=100.0, until_ts=200.0)

    assert captured["params"] == {
        "since_ts": 100.0, "until_ts": 200.0, "min_risk_rank": 0, "min_sessions": 1,
    }


def test_optional_sql_params_are_typed_before_null_checks():
    """`%(x)s IS NULL` with x = None leaves Postgres no way to infer the
    parameter's type, so the query fails with AmbiguousParameter (this broke
    `echidra blocklist`, which always passes until_ts=None). The fake
    connections used elsewhere in these tests can't catch it, so check the
    SQL text: every bare parameter in a NULL check needs an explicit cast."""
    import re

    from classifier.storage import repository as repository_module

    untyped = {
        name: re.findall(r"%\(\w+\)s\s+IS\s+(?:NOT\s+)?NULL", value)
        for name, value in vars(repository_module).items()
        if isinstance(value, str)
    }
    assert {name: found for name, found in untyped.items() if found} == {}


@pytest.mark.parametrize("row, expected", [({"id": "some-id"}, True), (None, False)])
def test_reset_dashboard_user_password_sets_hash_and_clears_that_users_lockout(monkeypatch, row, expected):
    from classifier.storage.repository import (
        RESET_DASHBOARD_USER_PASSWORD_SQL,
        PostgresClassifierRepository,
    )

    captured = {}

    def fake_fetch_one(database_url, sql, params):
        captured.update(sql=sql, params=params)
        return row

    monkeypatch.setattr("classifier.storage.repository._fetch_one", fake_fetch_one)
    repository = PostgresClassifierRepository("postgresql://example/echidra")

    assert repository.reset_dashboard_user_password("admin@example.com", "hash") is expected
    assert captured["sql"] is RESET_DASHBOARD_USER_PASSWORD_SQL
    assert captured["params"] == {
        "email": "admin@example.com",
        "password_hash": "hash",
        "key_suffix": ":admin@example.com",
    }
    # Logs out existing sessions and only clears this user's lockout.
    assert "session_version = session_version + 1" in RESET_DASHBOARD_USER_PASSWORD_SQL
    assert "DELETE FROM login_failures" in RESET_DASHBOARD_USER_PASSWORD_SQL
    assert "LIKE" not in RESET_DASHBOARD_USER_PASSWORD_SQL


def test_persona_techniques_query_can_use_the_mitre_tag_index():
    """Personas Analytics timed out (10 s statement limit) on a 9.9M-row
    classifier_signals table: the mitre_tag rows are scattered across it.
    A partial index holds just those rows. Postgres only uses a partial
    index when the query repeats its condition exactly, so both are pinned."""
    from classifier.storage.repository import SCHEMA_PATH, SELECT_PERSONA_TOP_TECHNIQUES_SQL

    schema = " ".join(SCHEMA_PATH.read_text(encoding="utf-8").split())
    assert (
        "CREATE INDEX IF NOT EXISTS classifier_signals_mitre_tag_idx "
        "ON classifier_signals (classifier_run_id) INCLUDE (signal_value) "
        "WHERE signal_type = 'mitre_tag';"
    ) in schema
    assert "cs.signal_type = 'mitre_tag'" in SELECT_PERSONA_TOP_TECHNIQUES_SQL
    assert "cs.classifier_run_id" in SELECT_PERSONA_TOP_TECHNIQUES_SQL
