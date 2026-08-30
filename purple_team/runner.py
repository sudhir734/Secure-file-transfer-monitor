"""
Purple Team Lab Runner for SFTM.
Executes adversary emulation scenarios in isolated sandboxes and validates detection coverage against MITRE ATT&CK.
"""

from datetime import datetime, timezone
import os
import tempfile
from typing import Optional, List, Dict, Any

from config import Config
from database import Database
from logger import StructuredLogger, get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.detection_rule import Detection
from purple_team.models import PurpleResult, PurpleReport
from purple_team.scenario_base import PurpleScenario
from purple_team.scenarios import get_all_scenarios
from purple_team.results import format_terminal_report


class PurpleRunner:
    """
    Orchestrates execution of Purple Team adversary scenarios against SFTM detection pipeline.
    """

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
        logger: Optional[StructuredLogger] = None,
        event_bus: Optional[EventBus] = None,
        detection_engine: Optional[DetectionEngine] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = logger or get_logger(self.config.log)
        
        # Wiring EventBus and DetectionEngine
        self.event_bus = event_bus or EventBus(self.logger)
        self.detection_engine = detection_engine or DetectionEngine(
            self.config, self.db, self.logger, load_default_rules=True
        )

        # Wire event bus to detection engine
        self.event_bus.subscribe(self.detection_engine.evaluate)

        # Capture detections during exercise
        self._active_detections: List[Detection] = []
        self.detection_engine.register_callback(self._on_detection_captured)

    def _on_detection_captured(self, detection: Detection) -> None:
        """Capture detections generated during scenario run."""
        self._active_detections.append(detection)

    def run_scenario(
        self,
        scenario: PurpleScenario,
        lab_dir: Optional[str] = None,
    ) -> PurpleResult:
        """
        Execute a single Purple Team scenario in an isolated lab sandbox
        and track multi-stage pipeline state progression.
        """
        self._active_detections.clear()
        self.detection_engine.clear_state()

        is_temp = False
        if lab_dir is None:
            temp_context = tempfile.TemporaryDirectory(prefix="sftm_purple_lab_")
            sandbox_dir = temp_context.name
            is_temp = True
        else:
            sandbox_dir = lab_dir
            temp_context = None

        if self.logger:
            self.logger.info(f"Starting Purple Exercise [{scenario.scenario_id}] - {scenario.name}")

        try:
            scenario.setup(sandbox_dir)
            scenario.execute(sandbox_dir, self.event_bus, self.detection_engine)
            
            # Validate results
            result = scenario.validate(self._active_detections)
            
            # Ensure multi-stage pipeline state is populated
            if result.detected or (not result.expected_detection and result.result == "PASS"):
                result.telemetry_observed = True
                result.event_normalized = True
                result.detection_triggered = bool(result.detected)
                result.pipeline_state = "DETECTED" if result.detected else "NORMALIZED"
            else:
                result.pipeline_state = "FAILED"

            # Persist to database
            try:
                self.db.add_purple_result(result)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Failed to record purple exercise result in DB: {e}")

            scenario.cleanup(sandbox_dir)
            return result

        except Exception as e:
            return PurpleResult(
                scenario_id=scenario.scenario_id,
                scenario_name=scenario.name,
                result="FAIL",
                pipeline_state="FAILED",
                failure_reason=str(e),
            )

        finally:
            if is_temp and temp_context:
                temp_context.cleanup()

    def run_all(
        self,
        scenarios: Optional[List[PurpleScenario]] = None,
        verbose: bool = True,
    ) -> PurpleReport:
        """
        Execute full suite of registered adversary emulation scenarios
        and compute multi-stage pipeline coverage metrics.
        """
        scenario_list = scenarios or get_all_scenarios()
        report = PurpleReport(
            timestamp=datetime.now(timezone.utc).isoformat(),
            total_scenarios=len(scenario_list),
            results=[],
        )

        passed_count = 0
        telemetry_count = 0
        norm_count = 0
        det_count = 0
        expected_det_total = 0

        for scenario in scenario_list:
            res = self.run_scenario(scenario)
            report.results.append(res)
            
            if res.telemetry_observed:
                telemetry_count += 1
            if res.event_normalized:
                norm_count += 1
            if res.expected_detection:
                expected_det_total += 1
                if res.detected:
                    det_count += 1
            if res.result == "PASS":
                passed_count += 1

        total = len(scenario_list)
        report.passed_count = passed_count
        report.failed_count = total - passed_count
        report.telemetry_coverage = round((telemetry_count / total) * 100, 1) if total > 0 else 0.0
        report.normalization_coverage = round((norm_count / total) * 100, 1) if total > 0 else 0.0
        report.detection_coverage = round((det_count / expected_det_total) * 100, 1) if expected_det_total > 0 else 100.0
        report.incident_coverage = report.detection_coverage
        report.overall_coverage = round((passed_count / total) * 100, 1) if total > 0 else 0.0

        if verbose:
            format_terminal_report(report)

        return report


if __name__ == "__main__":
    runner = PurpleRunner()
    runner.run_all(verbose=True)
