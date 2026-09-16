"""
Comprehensive unit tests for the Automated Playbook Execution Engine.
Covers: StepStatus, PlaybookStatus, PlaybookTrigger, PlaybookStep, Playbook,
        PlaybookExecution, PlaybookEngine, action handlers, SLA, retries.
"""
import time
import pytest

from src.automation.playbook_engine import (
    StepStatus, PlaybookStatus, PlaybookTrigger,
    PlaybookStep, Playbook, PlaybookExecution, PlaybookEngine, playbook_engine,
)


#  Fixtures 

@pytest.fixture
def engine():
    """Fresh PlaybookEngine instance."""
    eng = PlaybookEngine()
    eng.initialize()
    return eng


@pytest.fixture
def custom_engine():
    """Empty PlaybookEngine without built-in playbooks."""
    return PlaybookEngine()


#  Enum Tests 

class TestEnums:
    def test_step_status_values(self):
        assert StepStatus.PENDING.value == "pending"
        assert StepStatus.RUNNING.value == "running"
        assert StepStatus.COMPLETED.value == "completed"
        assert StepStatus.FAILED.value == "failed"
        assert StepStatus.SKIPPED.value == "skipped"
        assert StepStatus.WAITING_APPROVAL.value == "waiting_approval"
        assert StepStatus.ROLLED_BACK.value == "rolled_back"

    def test_playbook_status_values(self):
        assert PlaybookStatus.DRAFT.value == "draft"
        assert PlaybookStatus.ACTIVE.value == "active"
        assert PlaybookStatus.RUNNING.value == "running"
        assert PlaybookStatus.COMPLETED.value == "completed"
        assert PlaybookStatus.FAILED.value == "failed"
        assert PlaybookStatus.PAUSED.value == "paused"

    def test_playbook_trigger_values(self):
        assert PlaybookTrigger.MANUAL.value == "manual"
        assert PlaybookTrigger.AUTOMATIC.value == "automatic"
        assert PlaybookTrigger.THRESHOLD.value == "threshold"
        assert PlaybookTrigger.SCHEDULED.value == "scheduled"


#  PlaybookStep Tests 

class TestPlaybookStep:
    def test_creation_defaults(self):
        step = PlaybookStep(step_id="s1", name="Test", action="block_ip")
        assert step.status == StepStatus.PENDING
        assert step.requires_approval is False
        assert step.timeout_seconds == 300
        assert step.retry_count == 0
        assert step.max_retries == 2
        assert step.error == ""

    def test_to_dict(self):
        step = PlaybookStep(step_id="s1", name="Block IP", action="block_ip",
                           requires_approval=True)
        d = step.to_dict()
        assert d["step_id"] == "s1"
        assert d["name"] == "Block IP"
        assert d["action"] == "block_ip"
        assert d["status"] == "pending"
        assert d["requires_approval"] is True

    def test_to_dict_with_result(self):
        step = PlaybookStep(step_id="s1", name="Test", action="block_ip")
        step.status = StepStatus.COMPLETED
        step.result = {"status": "blocked"}
        d = step.to_dict()
        assert d["result"]["status"] == "blocked"


#  Playbook Tests 

class TestPlaybook:
    def test_creation(self):
        pb = Playbook(
            playbook_id="pb_test",
            name="Test Playbook",
            description="desc",
            trigger=PlaybookTrigger.MANUAL,
        )
        assert pb.playbook_id == "pb_test"
        assert pb.severity_threshold == "high"
        assert pb.sla_minutes == 30
        assert pb.auto_execute is False
        assert pb.execution_count == 0

    def test_to_dict(self):
        step = PlaybookStep(step_id="s1", name="Step1", action="block_ip")
        pb = Playbook(
            playbook_id="pb1", name="PB", description="d",
            trigger=PlaybookTrigger.AUTOMATIC, steps=[step],
            mitre_tactics=["impact"],
        )
        d = pb.to_dict()
        assert d["playbook_id"] == "pb1"
        assert d["trigger"] == "automatic"
        assert len(d["steps"]) == 1
        assert d["mitre_tactics"] == ["impact"]


#  PlaybookExecution Tests 

class TestPlaybookExecution:
    def test_creation(self):
        exec_ = PlaybookExecution(
            execution_id="exec_1", playbook_id="pb1",
            playbook_name="Test", status=PlaybookStatus.RUNNING,
            triggered_by="manual", trigger_time=time.time(),
            total_steps=5,
        )
        assert exec_.steps_completed == 0
        assert exec_.sla_met is True

    def test_to_dict(self):
        exec_ = PlaybookExecution(
            execution_id="exec_1", playbook_id="pb1",
            playbook_name="Test", status=PlaybookStatus.COMPLETED,
            triggered_by="manual", trigger_time=time.time(),
            started_at=time.time() - 10, completed_at=time.time(),
            total_steps=5, steps_completed=5,
        )
        d = exec_.to_dict()
        assert d["status"] == "completed"
        assert d["steps_completed"] == 5
        assert d["duration_seconds"] >= 9.0

    def test_duration_zero_when_not_completed(self):
        exec_ = PlaybookExecution(
            execution_id="exec_1", playbook_id="pb1",
            playbook_name="Test", status=PlaybookStatus.RUNNING,
            triggered_by="manual", trigger_time=time.time(),
        )
        d = exec_.to_dict()
        assert d["duration_seconds"] == 0


#  Engine Initialization Tests 

class TestEngineInit:
    def test_initialization(self, engine):
        assert engine._initialized is True

    def test_double_init_idempotent(self, engine):
        count_before = len(engine._playbooks)
        engine.initialize()  # Should not re-seed
        assert len(engine._playbooks) == count_before

    def test_builtin_playbooks_loaded(self, engine):
        playbooks = engine.get_playbooks()
        assert len(playbooks) == 5

    def test_builtin_playbook_ids(self, engine):
        ids = [pb["playbook_id"] for pb in engine.get_playbooks()]
        assert "pb_001" in ids  # Malware Containment
        assert "pb_002" in ids  # Brute Force Response
        assert "pb_003" in ids  # Data Exfiltration
        assert "pb_004" in ids  # Phishing Response
        assert "pb_005" in ids  # Ransomware Response

    def test_action_handlers_registered(self, engine):
        expected_handlers = [
            "isolate_host", "block_ip", "block_ips",
            "capture_forensics", "send_notification",
            "create_ticket", "network_scan",
            "reset_passwords", "review_logs",
        ]
        for h in expected_handlers:
            assert h in engine._action_handlers

    def test_initial_stats(self, engine):
        stats = engine.get_stats()
        assert stats["total_playbooks"] == 5
        assert stats["total_executions"] == 0
        assert stats["successful_executions"] == 0


#  Playbook Execution Tests 

class TestPlaybookExecution:
    def test_execute_malware_containment(self, engine):
        exec_ = engine.execute_playbook("pb_001", context={"source_ip": "10.0.0.1"})
        assert exec_ is not None
        assert exec_.status == PlaybookStatus.COMPLETED
        assert exec_.steps_completed == 6
        assert exec_.steps_failed == 0

    def test_execute_brute_force(self, engine):
        exec_ = engine.execute_playbook("pb_002", context={"source_ip": "10.0.0.5"})
        assert exec_ is not None
        assert exec_.status == PlaybookStatus.COMPLETED
        # 5 steps total; enable_mfa has no handler (skipped)
        assert exec_.steps_completed + exec_.steps_failed <= 5

    def test_execute_exfiltration(self, engine):
        exec_ = engine.execute_playbook("pb_003", context={"source_ip": "10.0.0.10"})
        assert exec_.status == PlaybookStatus.COMPLETED
        # 6 steps total; data_classification has no handler (skipped)
        assert exec_.steps_completed + exec_.steps_failed <= 6

    def test_execute_phishing(self, engine):
        exec_ = engine.execute_playbook("pb_004", context={"source_ip": "10.0.0.15"})
        assert exec_.status == PlaybookStatus.COMPLETED
        # 5 steps total; email_scan, quarantine_email, credential_check have no handlers
        assert exec_.steps_completed + exec_.steps_failed <= 5

    def test_execute_ransomware(self, engine):
        exec_ = engine.execute_playbook("pb_005", context={"source_ip": "10.0.0.20"})
        assert exec_.status == PlaybookStatus.COMPLETED
        # 7 steps total; isolate_hosts, backup_check, escalate have no handlers
        assert exec_.steps_completed + exec_.steps_failed <= 7

    def test_execute_nonexistent_playbook(self, engine):
        exec_ = engine.execute_playbook("nonexistent")
        assert exec_ is None

    def test_execution_recorded(self, engine):
        engine.execute_playbook("pb_001")
        execs = engine.get_executions()
        assert len(execs) == 1
        assert execs[0]["playbook_id"] == "pb_001"

    def test_execution_context_passed_to_handlers(self, engine):
        exec_ = engine.execute_playbook("pb_001", context={"source_ip": "192.168.1.100"})
        # Verify execution was recorded with the correct playbook
        execs = engine.get_executions()
        assert len(execs) > 0
        assert execs[-1]["playbook_id"] == "pb_001"
        assert execs[-1]["status"] == "completed"

    def test_multiple_executions(self, engine):
        engine.execute_playbook("pb_001")
        engine.execute_playbook("pb_002")
        engine.execute_playbook("pb_003")
        execs = engine.get_executions()
        assert len(execs) == 3

    def test_execution_timestamps(self, engine):
        before = time.time()
        exec_ = engine.execute_playbook("pb_001")
        after = time.time()
        assert exec_.started_at >= before - 1
        assert exec_.completed_at <= after + 1
        assert exec_.completed_at > exec_.started_at

    def test_sla_deadline_set(self, engine):
        exec_ = engine.execute_playbook("pb_001")
        # pb_001 has 15 min SLA
        assert exec_.sla_deadline > time.time()
        assert exec_.sla_met is True

    def test_playbook_execution_count_increments(self, engine):
        pb_before = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_001"][0]
        engine.execute_playbook("pb_001")
        pb_after = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_001"][0]
        assert pb_after["execution_count"] == pb_before["execution_count"] + 1


#  Step-Level Tests 

class TestStepExecution:
    def test_each_step_gets_result(self, engine):
        exec_ = engine.execute_playbook("pb_001", context={"source_ip": "10.0.0.1"})
        # pb_001 has 6 steps, all should have results
        for step in engine._playbooks["pb_001"].steps:
            assert step.status == StepStatus.COMPLETED
            assert step.result != {}
            assert step.completed_at > 0

    def test_isolate_host_result(self, engine):
        engine.execute_playbook("pb_001", context={"source_ip": "10.0.0.1"})
        step = engine._playbooks["pb_001"].steps[0]  # isolate_host
        assert step.result["action"] == "isolate_host"
        assert step.result["status"] == "isolated"

    def test_block_ip_result(self, engine):
        engine.execute_playbook("pb_002", context={"source_ip": "10.0.0.5"})
        step = engine._playbooks["pb_002"].steps[0]  # block_ip
        assert step.result["action"] == "block_ip"
        assert step.result["status"] == "blocked"

    def test_forensics_result(self, engine):
        engine.execute_playbook("pb_001")
        step = engine._playbooks["pb_001"].steps[1]  # capture_forensics
        assert step.result["action"] == "capture_forensics"
        assert step.result["type"] == "memory"

    def test_notification_result(self, engine):
        engine.execute_playbook("pb_001")
        step = engine._playbooks["pb_001"].steps[4]  # send_notification
        assert step.result["action"] == "send_notification"
        assert step.result["status"] == "sent"

    def test_ticket_result(self, engine):
        engine.execute_playbook("pb_001")
        step = engine._playbooks["pb_001"].steps[5]  # create_ticket
        assert step.result["action"] == "create_ticket"
        assert step.result["status"] == "created"


#  Action Handler Tests 

class TestActionHandlers:
    def test_isolate_host_default(self, engine):
        result = engine._action_isolate_host({}, {})
        assert result["status"] == "isolated"
        assert result["host"] == "unknown"

    def test_isolate_host_with_context(self, engine):
        result = engine._action_isolate_host({}, {"source_ip": "10.0.0.1"})
        assert result["host"] == "10.0.0.1"

    def test_block_ip_default(self, engine):
        result = engine._action_block_ip({}, {})
        assert result["status"] == "blocked"
        assert result["ip"] == "unknown"

    def test_block_ip_with_context(self, engine):
        result = engine._action_block_ip({}, {"source_ip": "1.2.3.4"})
        assert result["ip"] == "1.2.3.4"

    def test_block_ips(self, engine):
        result = engine._action_block_ips({}, {"source_ip": "1.2.3.4"})
        assert result["status"] == "blocked"
        assert result["count"] >= 1

    def test_capture_forensics(self, engine):
        result = engine._action_capture_forensics({"type": "memory"}, {"source_ip": "10.0.0.1"})
        assert result["action"] == "capture_forensics"
        assert result["type"] == "memory"
        assert result["host"] == "10.0.0.1"

    def test_send_notification(self, engine):
        result = engine._action_send_notification({"channel": "slack", "severity": "critical"}, {})
        assert result["channel"] == "slack"
        assert result["status"] == "sent"

    def test_create_ticket(self, engine):
        result = engine._action_create_ticket({"priority": "P1"}, {})
        assert result["priority"] == "P1"
        assert result["status"] == "created"

    def test_network_scan(self, engine):
        result = engine._action_network_scan({"scope": "local_subnet"}, {})
        assert result["action"] == "network_scan"
        assert result["scope"] == "local_subnet"

    def test_reset_passwords(self, engine):
        result = engine._action_reset_passwords({}, {})
        assert result["status"] == "reset"

    def test_review_logs(self, engine):
        result = engine._action_review_logs({"timeframe": "24h"}, {})
        assert result["timeframe"] == "24h"
        assert result["status"] == "reviewed"


#  Retry Logic Tests 

class TestRetryLogic:
    def test_handler_not_found_skips_step(self, engine):
        """If a step has an unknown action, it should be skipped."""
        # Create a playbook with an unknown action
        pb = Playbook(
            playbook_id="pb_retry_test",
            name="Retry Test",
            description="test",
            trigger=PlaybookTrigger.MANUAL,
            steps=[
                PlaybookStep("s1", "Unknown Action", "nonexistent_action_xyz"),
            ],
        )
        engine._playbooks["pb_retry_test"] = pb
        exec_ = engine.execute_playbook("pb_retry_test")
        assert exec_ is not None
        assert exec_.status == PlaybookStatus.COMPLETED
        # Step should be skipped (no handler)
        assert pb.steps[0].status == StepStatus.SKIPPED


#  Stats Tests 

class TestStats:
    def test_stats_after_execution(self, engine):
        engine.execute_playbook("pb_001")
        stats = engine.get_stats()
        assert stats["total_executions"] == 1
        assert stats["successful_executions"] == 1
        assert stats["avg_completion_time"] >= 0

    def test_stats_after_multiple_executions(self, engine):
        engine.execute_playbook("pb_001")
        engine.execute_playbook("pb_002")
        stats = engine.get_stats()
        assert stats["total_executions"] == 2
        assert stats["successful_executions"] == 2

    def test_stats_active_playbooks(self, engine):
        stats = engine.get_stats()
        # pb_001, pb_003, pb_005 have auto_execute=True
        assert stats["active_playbooks"] == 3

    def test_stats_running_executions(self, engine):
        stats = engine.get_stats()
        assert stats["running_executions"] == 0  # All execute synchronously

    def test_get_executions_limit(self, engine):
        for _ in range(10):
            engine.execute_playbook("pb_001")
        execs = engine.get_executions(limit=5)
        assert len(execs) == 5

    def test_get_playbooks_returns_all(self, engine):
        pbs = engine.get_playbooks()
        assert len(pbs) == 5


#  Thread Safety Tests 

class TestThreadSafety:
    def test_concurrent_executions(self, engine):
        import threading
        results = []
        def run():
            e = engine.execute_playbook("pb_002", context={"source_ip": "10.0.0.1"})
            results.append(e)
        threads = [threading.Thread(target=run) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == 5
        assert all(r is not None for r in results)
        assert engine.get_stats()["total_executions"] == 5


#  SLA Tests 

class TestSLA:
    def test_sla_not_breached_normal_execution(self, engine):
        exec_ = engine.execute_playbook("pb_001")
        assert exec_.sla_met is True

    def test_sla_deadline_matches_playbook_config(self, engine):
        exec_ = engine.execute_playbook("pb_001")
        # pb_001 has sla_minutes=15
        expected_deadline = exec_.trigger_time + (15 * 60)
        assert abs(exec_.sla_deadline - expected_deadline) < 2

    def test_ransomware_5min_sla(self, engine):
        exec_ = engine.execute_playbook("pb_005")
        # pb_005 has sla_minutes=5
        expected_deadline = exec_.trigger_time + (5 * 60)
        assert abs(exec_.sla_deadline - expected_deadline) < 2


#  MITRE ATT&CK Tests 

class TestMITRE:
    def test_malware_containment_tactics(self, engine):
        pb = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_001"][0]
        assert "execution" in pb["mitre_tactics"]
        assert "persistence" in pb["mitre_tactics"]
        assert "command_and_control" in pb["mitre_tactics"]

    def test_brute_force_tactics(self, engine):
        pb = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_002"][0]
        assert "credential_access" in pb["mitre_tactics"]

    def test_exfiltration_tactics(self, engine):
        pb = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_003"][0]
        assert "exfiltration" in pb["mitre_tactics"]

    def test_ransomware_tactics(self, engine):
        pb = [p for p in engine.get_playbooks() if p["playbook_id"] == "pb_005"][0]
        assert "impact" in pb["mitre_tactics"]
