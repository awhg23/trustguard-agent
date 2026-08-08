import importlib
import sys

import pytest

from tests.paths import REPO_ROOT


def _load_gateway_main():
    gateway_root = str(REPO_ROOT / "gateway")
    for name in list(sys.modules.keys()):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)
    sys.path.insert(0, gateway_root)
    try:
        return importlib.import_module("app.main")
    finally:
        if gateway_root in sys.path:
            sys.path.remove(gateway_root)


def test_triage_task_api_contract_converts_internal_result_to_ui_fields():
    gw = _load_gateway_main()

    task = gw._triage_task_to_api(
        {
            "task_id": "at-1",
            "alert_uuid": "alert-1",
            "status": "DONE",
            "enable_rag": True,
            "alert": {"name": "可疑 PowerShell", "severity": "high"},
            "whitelist_matches": [{"id": "wl-1", "name": "approved-script"}],
            "related_incidents": [{"uuId": "inc-1", "title": "关联事件", "severity": "medium"}],
            "rag_degraded": True,
            "validation_errors": ["invalid confidence type"],
            "result": {
                "verdict": "suspicious",
                "confidence": 0.4,
                "severity": "high",
                "summary": "需人工复核",
                "reasoning": "证据不足",
                "recommended_actions": [{
                    "action": "人工确认后隔离主机",
                    "rationale": "存在横向移动迹象",
                    "execution_level": "manual_confirm",
                }],
                "missing_evidence": ["process_tree"],
                "rag_citations": [{"chunk_id": "c1"}],
                "finished_at": "2026-08-03T08:00:00Z",
            },
        },
        {"created_at": "2026-08-03T07:00:00Z", "updated_at": "2026-08-03T08:00:00Z"},
    )

    assert task["taskId"] == "at-1"
    assert task["alertUuid"] == "alert-1"
    assert task["alertSummary"]["severity"] == 4
    assert task["relatedIncidents"] == [{"uuId": "inc-1", "name": "关联事件", "severity": 3}]
    assert task["matchedWhitelists"][0]["id"] == "wl-1"
    assert task["recommendedActions"] == [{
        "action": "人工确认后隔离主机",
        "label": "人工确认后隔离主机",
        "category": "manual_required",
        "description": "存在横向移动迹象",
    }]
    assert task["missingEvidence"] == ["process_tree"]
    assert task["ragDegraded"] is True
    assert task["errors"] == ["invalid confidence type"]


def test_create_request_accepts_all_supported_rag_flag_names():
    gw = _load_gateway_main()

    assert gw.CreateAlertTriageRequest(alert_uuid="alert-1", enable_rag=False).enable_rag is False
    assert gw.CreateAlertTriageRequest(alertUuid="alert-1", enableRag=False).enable_rag is False
    assert gw.CreateAlertTriageRequest(alertUuid="alert-1", ragEnabled=False).enable_rag is False


def test_terminal_database_status_overrides_stale_running_context():
    gw = _load_gateway_main()

    task = gw._triage_task_to_api(
        {"task_id": "at-stale", "alert_uuid": "alert-1", "status": "RUNNING"},
        {"task_id": "at-stale", "target": "alert-1", "status": "FAILED"},
    )

    assert task["status"] == "FAILED"


@pytest.mark.asyncio
async def test_create_triage_returns_without_waiting_for_run(monkeypatch):
    gw = _load_gateway_main()
    scheduled = []
    inserts = []

    monkeypatch.setattr(gw, "_execute", lambda sql, params=(): inserts.append((sql, params)) or 1)
    monkeypatch.setattr(gw, "_find_active_alert_triage_task", lambda alert_uuid: None)
    monkeypatch.setattr(gw, "_get_task_row", lambda task_id: {
        "task_id": task_id,
        "target": "alert-1",
        "status": "PENDING",
        "created_at": "2026-08-03T07:00:00Z",
    })

    async def fake_orch(method, path, **kwargs):
        assert method == "POST"
        assert path.endswith("/tasks")
        return {"status": "PENDING"}

    monkeypatch.setattr(gw, "_orch", fake_orch)
    monkeypatch.setattr(
        gw,
        "_schedule_alert_triage_run",
        lambda task_id: scheduled.append(task_id) is None,
    )

    response = await gw.create_alert_triage_task(gw.CreateAlertTriageRequest(alert_uuid="alert-1"))

    assert response["code"] == "0"
    assert response["data"]["status"] == "PENDING"
    assert len(scheduled) == 1
    assert len(inserts) == 1


@pytest.mark.asyncio
async def test_create_triage_reuses_active_task_for_same_alert(monkeypatch):
    gw = _load_gateway_main()
    row = {
        "task_id": "at-existing",
        "target": "alert-1",
        "status": "RUNNING",
        "created_at": "2026-08-08T07:00:00Z",
    }
    scheduled = []

    monkeypatch.setattr(gw, "_find_active_alert_triage_task", lambda alert_uuid: row)

    async def fake_state(task_id):
        return {
            "task_id": task_id,
            "alert_uuid": "alert-1",
            "status": "RUNNING",
            "enable_rag": False,
        }

    monkeypatch.setattr(gw, "_get_alert_triage_state", fake_state)
    monkeypatch.setattr(
        gw,
        "_schedule_alert_triage_run",
        lambda task_id: scheduled.append(task_id) is None,
    )
    monkeypatch.setattr(
        gw,
        "_execute",
        lambda *args, **kwargs: pytest.fail("duplicate create must not insert a new row"),
    )

    response = await gw.create_alert_triage_task(
        gw.CreateAlertTriageRequest(alert_uuid="alert-1", enable_rag=False)
    )

    assert response["code"] == "0"
    assert response["data"]["taskId"] == "at-existing"
    assert response["data"]["ragEnabled"] is False
    assert scheduled == ["at-existing"]


@pytest.mark.asyncio
async def test_recovery_reschedules_only_pending_or_running_rows(monkeypatch):
    gw = _load_gateway_main()
    monkeypatch.setattr(
        gw,
        "_query",
        lambda sql, params=(): [{"task_id": "at-pending"}, {"task_id": "at-running"}],
    )
    scheduled = []
    monkeypatch.setattr(
        gw,
        "_schedule_alert_triage_run",
        lambda task_id: scheduled.append(task_id) is None,
    )

    count = await gw._recover_alert_triage_tasks()

    assert count == 2
    assert scheduled == ["at-pending", "at-running"]


@pytest.mark.asyncio
async def test_background_runner_retries_transient_orchestrator_failure(monkeypatch):
    gw = _load_gateway_main()
    calls = 0
    synced = []

    async def fake_orch(method, path, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("temporary disconnect")
        return {"task_id": "at-retry", "status": "DONE"}

    async def fake_state(task_id):
        return None

    async def no_sleep(seconds):
        return None

    monkeypatch.setattr(gw, "_execute", lambda *args, **kwargs: 1)
    monkeypatch.setattr(gw, "_orch", fake_orch)
    monkeypatch.setattr(gw, "_get_alert_triage_state", fake_state)
    monkeypatch.setattr(gw.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(gw, "_sync_task_state", lambda task_id, state: synced.append((task_id, state)))

    await gw._run_alert_triage_in_background("at-retry")

    assert calls == 2
    assert synced == [("at-retry", {"task_id": "at-retry", "status": "DONE"})]


@pytest.mark.asyncio
async def test_duplicate_run_keeps_existing_running_state(monkeypatch):
    gw = _load_gateway_main()
    row = {"task_id": "at-running", "target": "alert-1", "status": "RUNNING"}

    async def fake_state(task_id):
        return {"task_id": task_id, "alert_uuid": "alert-1", "status": "RUNNING"}

    monkeypatch.setattr(gw, "_get_task_row", lambda task_id: row)
    monkeypatch.setattr(gw, "_get_alert_triage_state", fake_state)
    monkeypatch.setattr(gw, "_schedule_alert_triage_run", lambda task_id: False)
    monkeypatch.setattr(
        gw,
        "_execute",
        lambda *args, **kwargs: pytest.fail("duplicate run must not reset RUNNING to PENDING"),
    )

    response = await gw.run_alert_triage_task("at-running")

    assert response["code"] == "0"
    assert response["data"]["status"] == "RUNNING"
