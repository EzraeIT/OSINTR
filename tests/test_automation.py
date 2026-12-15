"""Test per osintr.automation (stdlib unittest, nessun network)."""

from __future__ import annotations

import unittest

from osintr.automation import (
    AutomationSafetyControls,
    AutomationScheduler,
    ConditionalWorkflowEngine,
    ExecutionStateManager,
    PipelineBuilder,
    TaskRetryController,
    WorkflowLogger,
    export_workflow,
    validate_workflow,
    workflow_to_json,
)


class TestPipeline(unittest.TestCase):
    def test_run_sequence(self):
        pipeline = PipelineBuilder()
        pipeline.add_step("doppio", lambda x: x * 2).add_step("piu_uno", lambda x: x + 1)
        result = pipeline.run(5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"], 11)
        self.assertEqual(result["executed"], ["doppio", "piu_uno"])

    def test_run_failure_stops(self):
        pipeline = PipelineBuilder()
        pipeline.add_step("ok", lambda x: x)
        pipeline.add_step("boom", lambda x: 1 / 0)
        pipeline.add_step("mai", lambda x: x)
        result = pipeline.run(1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_step"], "boom")
        self.assertNotIn("mai", result["executed"])

    def test_empty_pipeline(self):
        with self.assertRaises(ValueError):
            PipelineBuilder().run(1)

    def test_invalid_step(self):
        with self.assertRaises(ValueError):
            PipelineBuilder().add_step("x", "not-callable")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            PipelineBuilder().add_step("", lambda x: x)


class TestScheduler(unittest.TestCase):
    def test_add_list_remove(self):
        sched = AutomationScheduler()
        sched.add_task("mattina", "0 8 * * *", "scan")
        self.assertEqual(len(sched.list_tasks()), 1)
        self.assertEqual(len(sched.due_tasks()), 1)
        sched.remove_task("mattina")
        self.assertEqual(sched.list_tasks(), [])

    def test_invalid_cron(self):
        sched = AutomationScheduler()
        for bad in ("", "0 8 * *", "ogni giorno", "99 99 * * *x"):
            with self.assertRaises(ValueError, msg=bad):
                sched.add_task("t", bad, "scan")

    def test_duplicate_and_unknown(self):
        sched = AutomationScheduler()
        sched.add_task("t", "0 8 * * *", "scan")
        with self.assertRaises(ValueError):
            sched.add_task("t", "0 9 * * *", "scan")
        with self.assertRaises(ValueError):
            sched.remove_task("inesistente")


class TestConditionalWorkflow(unittest.TestCase):
    def test_condition_skips(self):
        engine = ConditionalWorkflowEngine()
        engine.add_step("sempre", lambda x: x + 1)
        engine.add_step("solo_se_grande", lambda x: x * 10,
                        condition=lambda x: x > 100)
        result = engine.run(1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"], 2)
        self.assertEqual(result["trace"][1]["status"], "skipped")

    def test_fallback_on_error(self):
        engine = ConditionalWorkflowEngine()
        engine.add_step("rischioso", lambda x: 1 / 0, fallback=lambda x: -1)
        result = engine.run(5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"], -1)
        self.assertEqual(result["trace"][0]["status"], "fallback")

    def test_failure_without_fallback(self):
        engine = ConditionalWorkflowEngine()
        engine.add_step("boom", lambda x: 1 / 0)
        result = engine.run(5)
        self.assertFalse(result["ok"])
        self.assertEqual(result["trace"][0]["status"], "failed")

    def test_empty_workflow(self):
        with self.assertRaises(ValueError):
            ConditionalWorkflowEngine().run(1)


class TestRetryLoggerState(unittest.TestCase):
    def test_retry_controller(self):
        ctrl = TaskRetryController(max_attempts=3, base_delay_seconds=2.0)
        self.assertTrue(ctrl.can_retry("t"))
        ctrl.record_attempt("t")
        ctrl.record_attempt("t")
        self.assertEqual(ctrl.attempts("t"), 2)
        self.assertEqual(ctrl.delay_for("t"), 4.0)
        ctrl.record_attempt("t")
        self.assertFalse(ctrl.can_retry("t"))
        ctrl.reset("t")
        self.assertEqual(ctrl.attempts("t"), 0)

    def test_retry_invalid(self):
        with self.assertRaises(ValueError):
            TaskRetryController(max_attempts=0)
        with self.assertRaises(ValueError):
            TaskRetryController(max_attempts=99)
        with self.assertRaises(ValueError):
            TaskRetryController(max_attempts=3).delay_for("mai")

    def test_logger(self):
        logger = WorkflowLogger(clock=lambda: 1234.5)
        logger.log("info", "avvio", run_id="r1")
        logger.log("error", "fallito", run_id="r1")
        self.assertEqual(len(logger.entries(run_id="r1")), 2)
        self.assertEqual(len(logger.errors()), 1)
        self.assertEqual(logger.entries()[0].timestamp, 1234.5)
        with self.assertRaises(ValueError):
            logger.log("critico", "x")
        with self.assertRaises(ValueError):
            logger.log("info", "")

    def test_execution_state(self):
        mgr = ExecutionStateManager()
        mgr.start("run-1")
        self.assertEqual(mgr.state("run-1"), "running")
        mgr.finish("run-1", success=True)
        self.assertEqual(mgr.state("run-1"), "succeeded")
        self.assertEqual(mgr.history("run-1"), ["running", "succeeded"])
        mgr.start("run-2")
        mgr.cancel("run-2")
        self.assertEqual(mgr.state("run-2"), "cancelled")
        with self.assertRaises(ValueError):
            mgr.state("inesistente")
        mgr.start("run-1")  # da "succeeded" si può riavviare
        self.assertEqual(mgr.state("run-1"), "running")
        with self.assertRaises(ValueError):
            mgr.start("run-1")  # già running: doppio start vietato


class TestExportValidateSafety(unittest.TestCase):
    def test_export_and_validate(self):
        definition = export_workflow("w1", ["a", "b"], {"owner": "x"})
        self.assertEqual(definition["name"], "w1")
        validated = validate_workflow(definition)
        self.assertEqual(validated["steps"], ["a", "b"])
        parsed = workflow_to_json(definition)
        self.assertIn('"w1"', parsed)

    def test_validate_invalid(self):
        for bad in ({}, {"name": "w"}, {"name": "w", "steps": []},
                    {"name": "w", "steps": ["a", "a"]},
                    {"name": "w", "steps": ["a"], "conditions": {"z": "x"}},
                    "not-a-mapping"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_workflow(bad)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            export_workflow("w", [])

    def test_safety_controls(self):
        controls = AutomationSafetyControls(
            allowed_actions=frozenset({"scan", "send_email"}))
        self.assertTrue(controls.is_allowed("scan"))
        self.assertFalse(controls.is_allowed("delete"))
        self.assertTrue(controls.authorize("scan")["authorized"])
        denied = controls.authorize("send_email")
        self.assertFalse(denied["authorized"])
        self.assertEqual(denied["reason"], "approvazione_richiesta")
        self.assertTrue(controls.authorize("send_email", approved=True)["authorized"])
        self.assertFalse(controls.authorize("delete")["authorized"])

    def test_safety_limits(self):
        controls = AutomationSafetyControls(
            allowed_actions=frozenset({"scan"}), max_steps=2, max_retries=1,
            max_duration_seconds=60)
        self.assertEqual(controls.check_limits(2, 1, 60), [])
        violations = controls.check_limits(3, 2, 61)
        self.assertEqual(len(violations), 3)
        with self.assertRaises(ValueError):
            AutomationSafetyControls(max_steps=0)
        with self.assertRaises(ValueError):
            AutomationSafetyControls(max_retries=99)


if __name__ == "__main__":
    unittest.main()
