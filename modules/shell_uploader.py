"""
Shell upload capability checker - for authorized penetration testing only.
Checks availability of upload vectors (media, theme editor, etc.) without uploading payloads.
"""
from __future__ import annotations

import requests
import urllib3
from typing import Dict, Any
from core.base_module import BaseModule, ModuleResult

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ShellUploader(BaseModule):
    """Check WordPress upload vectors (media, theme editor, plugin upload) for authorized testing."""

    module_id = "shell_uploader"
    name = "Shell Upload Vectors"
    description = "Check availability of media/theme/plugin upload endpoints (authorized testing only)"
    enabled_by_default = False  # Opt-in for explicit testing

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"

        session = requests.Session()
        session.verify = False
        timeout = context.get("module_config", {}).get("timeout", 15)
        vectors = []

        # Media library upload (wp-admin/async-upload.php or media-new.php)
        for path, label in [
            ("/wp-admin/media-new.php", "media_new"),
            ("/wp-admin/async-upload.php", "async_upload"),
            ("/wp-admin/theme-editor.php", "theme_editor"),
            ("/wp-admin/plugin-editor.php", "plugin_editor"),
            ("/wp-admin/plugin-install.php?tab=upload", "plugin_upload"),
        ]:
            try:
                r = session.get(base + path, timeout=timeout, allow_redirects=True)
                if r.status_code == 200:
                    vectors.append({"path": path, "label": label, "status": r.status_code})
            except Exception:
                pass

        return ModuleResult(
            module_id=self.module_id,
            target=target,
            ok=True,
            status="ok",
            data={
                "target": base,
                "upload_vectors": vectors,
                "message": "Authorized testing only - no payloads uploaded",
            },
        )
