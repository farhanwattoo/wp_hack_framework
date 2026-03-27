"""
Scope validation for authorized security assessments. Checks targets and compliance files before running.
"""
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple


class ScopeValidator:
    """Checks that testing is authorized and scope is documented (e.g. authorization.txt, scope_documentation.txt)."""

    def __init__(self, config: Dict[str, Any], base_path: Optional[Path] = None) -> None:
        """Store config and paths to authorization and scope documentation files."""
        self.config = config
        self.base_path = base_path or Path.cwd()
        self.auth_file = self.base_path / "data" / "compliance" / "authorization.txt"
        self.scope_file = self.base_path / "data" / "compliance" / "scope_documentation.txt"

    def is_scope_validation_required(self) -> bool:
        """Return True if general config has require_scope_validation and authorized_testing enabled."""
        general = self.config.get("general", {})
        return general.get("require_scope_validation", True) and general.get("authorized_testing", True)

    def validate_targets(self, targets: List[str]) -> Tuple[bool, List[str]]:
        """
        Check targets and compliance files; optionally warn for localhost/HTTP.
        :return: (True if valid or validation not required, list of warning/error messages).
        """
        messages = []
        if not self.is_scope_validation_required():
            return True, []

        if not targets:
            return False, ["No targets provided."]

        # Check for localhost/private IPs without explicit scope (informational)
        for t in targets:
            t_lower = t.lower()
            if "localhost" in t_lower or "127.0.0.1" in t_lower:
                messages.append(f"Target {t} appears to be local - ensure you have authorization.")
            if t_lower.startswith("http://") and "localhost" not in t_lower:
                messages.append(f"Target {t} uses HTTP (unencrypted) - consider HTTPS for production.")

        # If authorization file exists, consider scope documented
        if self.auth_file.exists():
            pass  # Authorization file present - good for audit
        else:
            messages.append(
                "No data/compliance/authorization.txt found. "
                "For authorized testing, document scope in data/compliance/scope_documentation.txt"
            )

        valid = len([m for m in messages if "No targets" in m or "authorization" in m.lower()]) == 0 or not self.config.get("general", {}).get("require_scope_validation", True)
        return valid, messages

    def check_authorization_files(self) -> Dict[str, bool]:
        """Return dict with keys authorization_file_exists and scope_documentation_exists."""
        return {
            "authorization_file_exists": self.auth_file.exists(),
            "scope_documentation_exists": self.scope_file.exists(),
        }

    def get_legal_disclaimer(self) -> str:
        """Return a short legal disclaimer string for display before assessment."""
        return (
            "WordPress Security Assessment Framework - AUTHORIZED TESTING ONLY. "
            "Only use on systems you own or have explicit written authorization to test. "
            "Unauthorized access is illegal. All actions are logged for audit."
        )
