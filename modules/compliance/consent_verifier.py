"""
Remind operator to verify testing consent. No automated consent check.
"""

from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


class ConsentVerifier(BaseModule):
    module_id = "consent_verifier"
    name = "Consent Verifier"
    description = "Document consent verification requirement (manual process)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        data = {
            "target": target,
            "message": "Ensure written authorization exists before testing this target.",
            "recommendation": "Keep authorization and scope in data/compliance/.",
        }
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
