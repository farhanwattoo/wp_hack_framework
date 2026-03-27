"""
Risk assessment metadata for findings. Used by report generator for CVSS/risk level.
"""

from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


# Static risk mapping for common finding types (assessment only)
FINDING_RISK = {
    "exposed_config": {"level": "Critical", "cvss": 9.0},
    "cve_scanner": {"level": "High", "cvss": 7.5},
    "directory_listing": {"level": "Low", "cvss": 3.0},
    "security_headers": {"level": "Medium", "cvss": 4.0},
    "debug_mode": {"level": "Medium", "cvss": 5.0},
    "default_creds": {"level": "Critical", "cvss": 9.0},
}


class RiskAssessor(BaseModule):
    module_id = "risk_assessor"
    name = "Risk Assessor"
    description = "Provide risk scoring metadata for report generation (no scan)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        data = {"target": target, "risk_map": FINDING_RISK}
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
