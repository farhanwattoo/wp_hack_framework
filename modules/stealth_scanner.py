from __future__ import annotations

import requests
import time
import re
from typing import Dict, Any
from core.base_module import BaseModule, ModuleResult


class StealthScanner(BaseModule):
    """Stealth WordPress vulnerability scanner."""
    
    module_id = "stealth_scanner"
    name = "Stealth Scanner"
    description = "Stealthy WordPress vulnerability detection with TOR/proxy support"
    enabled_by_default = True
    config_key = "scan_config"
    
    def normalize_url(self, url: str) -> str:
        """Ensure URL has http:// or https:// prefix."""
        url = url.strip()
        if not url.startswith(('http://', 'https://')):
            # Try https first, fallback to http
            return f"https://{url}"
        return url
    
    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Scan a WordPress site for vulnerabilities."""
        
        # Normalize URL
        normalized_target = self.normalize_url(target)
        
        # Get configuration from context or defaults
        module_config = context.get("module_config", context.get("config", {}).get("modules", {}).get(self.module_id, {}))
        delay = module_config.get("delay", 2)
        timeout = module_config.get("timeout", 10)
        
        # Get fingerprints from context
        fingerprints = context.get("fingerprints", {})
        user_agents = fingerprints.get("user_agents", [])
        
        # Prepare headers
        headers = {
            'User-Agent': user_agents[0] if user_agents else 'Mozilla/5.0',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
        }
        
        # Add extra headers from config
        headers.update(fingerprints.get("extra_headers", {}))
        
        results = {
            "target": normalized_target,
            "original_target": target,
            "is_wordpress": False,
            "version": None,
            "plugins": [],
            "themes": [],
            "users_found": [],
            "vulnerabilities": []
        }
        
        try:
            # Check if WordPress (try both http/https if needed)
            wp_login_url = f"{normalized_target.rstrip('/')}/wp-login.php"
            
            # First try with current protocol
            try:
                response = requests.get(
                    wp_login_url,
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=True,
                    verify=False  # Disable SSL verification for testing
                )
            except requests.exceptions.SSLError:
                # If SSL error, try with verify=False
                response = requests.get(
                    wp_login_url,
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=True,
                    verify=False
                )
            except requests.exceptions.ConnectionError:
                # If connection error with https, try http
                if normalized_target.startswith('https://'):
                    http_target = normalized_target.replace('https://', 'http://')
                    wp_login_url = f"{http_target.rstrip('/')}/wp-login.php"
                    results["target"] = http_target
                    
                    response = requests.get(
                        wp_login_url,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=True,
                        verify=False
                    )
                else:
                    raise
            
            if response.status_code == 200 and ("wp-login.php" in response.text or "WordPress" in response.text):
                results["is_wordpress"] = True
                
                # Try to get version
                version = self.extract_version(response.text)
                if version:
                    results["version"] = version
                
                # Check for common vulnerabilities
                vulns = self.check_vulnerabilities(results["target"], headers, timeout)
                results["vulnerabilities"] = vulns
                
                return ModuleResult(
                    module_id=self.module_id,
                    target=target,
                    ok=True,
                    status="ok",
                    data=results
                )
            else:
                results["error"] = "Not a WordPress site or login page not accessible"
                return ModuleResult(
                    module_id=self.module_id,
                    target=target,
                    ok=False,
                    status="skipped",
                    data=results
                )
                
        except Exception as e:
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=False,
                status="error",
                error=str(e),
                data=results
            )
    
    def extract_version(self, html: str) -> str:
        """Extract WordPress version from HTML."""
        # Look for generator meta tag
        pattern = r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)'
        match = re.search(pattern, html)
        if match:
            return match.group(1)
        
        # Look in readme.html
        pattern2 = r'Version (\d+\.\d+(?:\.\d+)?)'
        match2 = re.search(pattern2, html)
        if match2:
            return match2.group(1)
        
        return ""
    
    def check_vulnerabilities(self, target: str, headers: dict, timeout: int) -> list:
        """Check for common WordPress vulnerabilities."""
        vulns = []
        
        # Check for exposed wp-config.php
        config_url = f"{target.rstrip('/')}/wp-config.php"
        try:
            resp = requests.get(config_url, headers=headers, timeout=timeout, verify=False)
            if resp.status_code == 200 and ("DB_NAME" in resp.text or "define(" in resp.text):
                vulns.append({
                    "type": "exposed_config",
                    "url": config_url,
                    "severity": "high"
                })
        except:
            pass
        
        # Check for XML-RPC
        xmlrpc_url = f"{target.rstrip('/')}/xmlrpc.php"
        try:
            resp = requests.get(xmlrpc_url, headers=headers, timeout=timeout, verify=False)
            if resp.status_code == 200 and "XML-RPC" in resp.text:
                vulns.append({
                    "type": "xmlrpc_enabled",
                    "url": xmlrpc_url,
                    "severity": "medium"
                })
        except:
            pass
        
        # Check for directory listing
        uploads_url = f"{target.rstrip('/')}/wp-content/uploads/"
        try:
            resp = requests.get(uploads_url, headers=headers, timeout=timeout, verify=False)
            if resp.status_code == 200 and "<title>Index of" in resp.text:
                vulns.append({
                    "type": "directory_listing",
                    "url": uploads_url,
                    "severity": "low"
                })
        except:
            pass
        
        return vulns
