"""
Purple Team Scenarios Package.
Exports all adversary emulation scenarios.
"""

from typing import List
from purple_team.scenario_base import PurpleScenario
from .sensitive_file_access import SensitiveFileAccessScenario
from .failed_authentication import FailedAuthenticationScenario
from .mass_file_activity import MassFileActivityScenario
from .integrity_tampering import IntegrityTamperingScenario
from .threat_intel_tool import ThreatIntelToolScenario
from .after_hours_transfer import AfterHoursTransferScenario
from .insecure_encryption import InsecureEncryptionScenario
from .multi_stage_exfiltration import MultiStageExfiltrationScenario


def get_all_scenarios() -> List[PurpleScenario]:
    """Retrieve instances of all registered Purple Team scenarios."""
    return [
        SensitiveFileAccessScenario(),
        FailedAuthenticationScenario(),
        MassFileActivityScenario(),
        IntegrityTamperingScenario(),
        ThreatIntelToolScenario(),
        AfterHoursTransferScenario(),
        InsecureEncryptionScenario(),
        MultiStageExfiltrationScenario(),
    ]


__all__ = [
    "PurpleScenario",
    "SensitiveFileAccessScenario",
    "FailedAuthenticationScenario",
    "MassFileActivityScenario",
    "IntegrityTamperingScenario",
    "ThreatIntelToolScenario",
    "AfterHoursTransferScenario",
    "InsecureEncryptionScenario",
    "MultiStageExfiltrationScenario",
    "get_all_scenarios",
]
