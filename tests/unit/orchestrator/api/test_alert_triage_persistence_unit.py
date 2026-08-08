import importlib
import asyncio
import sys

import pytest

from tests.paths import REPO_ROOT


def _load_orchestrator_main():
    orchestrator_root = str(REPO_ROOT / "orchestrator")
    for name in list(sys.modules.keys()):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)
    sys.path.insert(0, orchestrator_root)
    try:
        return importlib.import_module("app.main")
    finally:
        if orchestrator_root in sys.path:
            sys.path.remove(orchestrator_root)


@pytest.mark.asyncio
async def test_alert_triage_state_restores_from_evidence_context(monkeypatch):
    orch = _load_orchestrator_main()
    from app.clients import evidence_client

    contexts = {}

    async def fake_put_context(task_id, context):
        contexts[task_id] = context

    async def fake_get_context(task_id):
        return contexts.get(task_id, {})

    monkeypatch.setattr(evidence_client, "put_context", fake_put_context)
    monkeypatch.setattr(evidence_client, "get_context", fake_get_context)

    state = {
        "task_id": "at-persisted",
        "alert_uuid": "alert-1",
        "status": "DONE",
        "result": {"verdict": "suspicious"},
    }
    await orch._persist_alert_triage_task(state)
    orch._alert_triage_results.clear()

    restored = await orch._load_persisted_alert_triage_task("at-persisted")

    assert restored == state


@pytest.mark.asyncio
async def test_alert_triage_concurrent_run_executes_workflow_once(monkeypatch):
    orch = _load_orchestrator_main()
    orch._alert_triage_results.clear()
    orch._alert_triage_run_locks.clear()
    orch._alert_triage_results["at-once"] = {
        "task_id": "at-once",
        "alert_uuid": "alert-1",
        "status": "PENDING",
        "attempt_count": 0,
    }
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fake_persist(state):
        return None

    async def fake_run(state):
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return {
            "task_id": state["task_id"],
            "alert_uuid": state["alert_uuid"],
            "status": "DONE",
            "result": {"verdict": "suspicious"},
            "finished_at": "2026-08-08T08:00:00Z",
        }

    monkeypatch.setattr(orch, "_persist_alert_triage_task", fake_persist)
    monkeypatch.setattr(orch, "run_alert_triage", fake_run)

    first = asyncio.create_task(orch.alert_triage_run_task("at-once"))
    await started.wait()
    duplicate = asyncio.create_task(orch.alert_triage_run_task("at-once"))
    await asyncio.sleep(0)
    release.set()
    first_result, duplicate_result = await asyncio.gather(first, duplicate)

    assert calls == 1
    assert first_result["status"] == "DONE"
    assert duplicate_result["status"] == "DONE"
    assert first_result["attempt_count"] == 1


@pytest.mark.asyncio
async def test_alert_triage_recovers_persisted_running_task(monkeypatch):
    orch = _load_orchestrator_main()
    orch._alert_triage_results.clear()
    orch._alert_triage_run_locks.clear()
    orch._alert_triage_results["at-recover"] = {
        "task_id": "at-recover",
        "alert_uuid": "alert-1",
        "status": "RUNNING",
        "attempt_count": 1,
        "recovery_count": 0,
    }

    async def fake_persist(state):
        return None

    async def fake_run(state):
        return {
            "task_id": state["task_id"],
            "alert_uuid": state["alert_uuid"],
            "status": "DONE",
            "result": {"verdict": "suspicious"},
            "finished_at": "2026-08-08T08:00:00Z",
        }

    monkeypatch.setattr(orch, "_persist_alert_triage_task", fake_persist)
    monkeypatch.setattr(orch, "run_alert_triage", fake_run)

    result = await orch.alert_triage_run_task("at-recover")

    assert result["status"] == "DONE"
    assert result["attempt_count"] == 2
    assert result["recovery_count"] == 1
    assert result["recovered_from_status"] == "RUNNING"


@pytest.mark.asyncio
async def test_alert_triage_stops_after_max_attempts(monkeypatch):
    orch = _load_orchestrator_main()
    orch._alert_triage_results.clear()
    orch._alert_triage_run_locks.clear()
    orch._alert_triage_results["at-exhausted"] = {
        "task_id": "at-exhausted",
        "alert_uuid": "alert-1",
        "status": "RUNNING",
        "attempt_count": 3,
    }

    async def fake_persist(state):
        return None

    async def should_not_run(state):
        pytest.fail("exhausted task must not execute the graph again")

    monkeypatch.setattr(orch, "_persist_alert_triage_task", fake_persist)
    monkeypatch.setattr(orch, "run_alert_triage", should_not_run)
    monkeypatch.setattr(orch, "_ALERT_TRIAGE_MAX_ATTEMPTS", 3)

    result = await orch.alert_triage_run_task("at-exhausted")

    assert result["status"] == "FAILED"
    assert result["error"] == "ALERT_TRIAGE_MAX_ATTEMPTS_EXCEEDED"
    assert result["finished_at"]


@pytest.mark.asyncio
async def test_alert_triage_persists_terminal_failure_on_exception(monkeypatch):
    orch = _load_orchestrator_main()
    orch._alert_triage_results.clear()
    orch._alert_triage_run_locks.clear()
    orch._alert_triage_results["at-error"] = {
        "task_id": "at-error",
        "alert_uuid": "alert-1",
        "status": "PENDING",
        "attempt_count": 0,
    }
    persisted = []

    async def fake_persist(state):
        persisted.append(dict(state))

    async def fake_run(state):
        raise RuntimeError("LLM unavailable")

    monkeypatch.setattr(orch, "_persist_alert_triage_task", fake_persist)
    monkeypatch.setattr(orch, "run_alert_triage", fake_run)

    result = await orch.alert_triage_run_task("at-error")

    assert result["status"] == "FAILED"
    assert result["error"] == "LLM unavailable"
    assert result["attempt_count"] == 1
    assert result["finished_at"]
    assert persisted[-1]["status"] == "FAILED"
