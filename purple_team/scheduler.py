"""
Purple Team Automated Exercise Scheduler for SFTM.
"""

import asyncio
import threading
import time
from typing import Optional
from purple_team.runner import PurpleRunner
from purple_team.models import PurpleReport


class PurpleScheduler:
    """Schedules and executes periodic adversary emulation validation runs."""

    def __init__(
        self,
        runner: Optional[PurpleRunner] = None,
        interval_seconds: int = 3600,
    ):
        self.runner = runner or PurpleRunner()
        self.interval_seconds = interval_seconds
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def run_once(self, verbose: bool = True) -> PurpleReport:
        """Run an immediate validation cycle."""
        return self.runner.run_all(verbose=verbose)

    def _loop(self) -> None:
        """Background execution loop."""
        while self._running:
            self.run_once(verbose=True)
            time.sleep(self.interval_seconds)

    def start(self) -> None:
        """Start the background scheduler thread."""
        if not self._running:
            self._running = True
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop the background scheduler."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)
