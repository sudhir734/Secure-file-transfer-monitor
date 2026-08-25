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
        Execute a single Purple Team scenario in an isolated lab sandbox.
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

            # Persist to database
            try:
                self.db.add_purple_result(result)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Failed to record purple exercise result in DB: {e}")

            scenario.cleanup(sandbox_dir)
            return result

        finally:
            if is_temp and temp_context:
                temp_context.cleanup()

    def run_all(
        self,
        scenarios: Optional[List[PurpleScenario]] = None,
        verbose: bool = True,
    ) -> PurpleReport:
        """
        Execute full suite of registered adversary emulation scenarios.
        """
        scenario_list = scenarios or get_all_scenarios()
        report = PurpleReport(
            timestamp=datetime.now(timezone.utc).isoformat(),
            total_scenarios=len(scenario_list),
            results=[],
        )

        detected_count = 0
        passed_count = 0

        for scenario in scenario_list:
            res = self.run_scenario(scenario)
            report.results.append(res)
            if res.detected:
                detected_count += 1
            if res.result == "PASS":
                passed_count += 1

        report.detected_count = detected_count
        report.passed_count = passed_count
        report.coverage_percentage = (
            round((detected_count / len(scenario_list)) * 100, 1)
            if len(scenario_list) > 0
            else 0.0
        )

        if verbose:
            format_terminal_report(report)

        return report


if __name__ == "__main__":
    runner = PurpleRunner()
    runner.run_all(verbose=True)
