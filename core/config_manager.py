"""
Load and save framework configuration from JSON. Merges file with defaults; paths relative to base_path.
"""
import json
from pathlib import Path
from typing import Dict, Any, Optional


def _deep_copy_dict(d: Dict) -> Dict:
    """Return a deep copy of a nested dict so defaults are not mutated."""
    out = {}
    for k, v in d.items():
        out[k] = _deep_copy_dict(v) if isinstance(v, dict) else v
    return out


class ConfigManager:
    """Manages framework config: load from JSON, merge with DEFAULT_CONFIG, get/set by dot-notation keys."""
    
    DEFAULT_CONFIG = {
        "general": {
            "authorized_testing": True,
            "require_scope_validation": True,
            "safe_mode": True,
            "max_threads": 10,
            "timeout": 30,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "retry_count": 3,
            "delay_between_requests": 1.0,
            "shuffle_targets": False,
            "max_requests_per_minute": 60,
        },
        "stealth": {
            "use_tor": False,
            "use_proxies": False,
            "rotate_user_agent": True,
            "delay_min": 1.0,
            "delay_max": 3.0,
            "tor_socks_port": 9050,
            "proxy_list_path": "data/proxies.txt",
            "user_agents_path": "data/user_agents.txt",
        },
        "scanning": {
            "check_cves": True,
            "check_plugins": True,
            "check_themes": True,
            "non_destructive": True,
            "respect_robots_txt": True,
        },
        "authentication": {
            "default_creds": True,
            "brute_force": False,
            "max_login_attempts": 3,
            "stop_on_success": True,
            "verify_authorization": True,
            "max_default_attempts": 10,
            "xmlrpc_max_attempts": 5,
            "login_max_attempts": 5,
            "spray_max_users": 5,
        },
        "exploitation": {
            "shell_upload": False,
            "admin_creation": False,
        },
        "output": {
            "save_json": True,
            "save_csv": True,
            "json_path": "data/results/results.jsonl",
            "csv_path": "data/results/results.csv",
            "report_path": "data/results/report.html",
            "findings_path": "data/findings/vulnerabilities.csv",
            "log_level": "INFO",
            "log_file": "logs/wpscan.log",
        },
        "reporting": {
            "generate_html_report": True,
            "generate_csv_report": True,
            "generate_json_report": True,
            "include_remediation": True,
            "risk_scoring": True,
        },
        "compliance": {
            "log_all_actions": True,
            "require_authorization_file": False,
            "respect_rate_limits": True,
            "legal_disclaimer": True,
        },
        "bulk": {
            "checkpoint_every": 100,
            "resume": True,
            "checkpoint_path": "data/results/checkpoint.json",
        },
        "modules": {},
    }
    
    def __init__(self, config_path: str = "data/config.json", base_path: Optional[Path] = None) -> None:
        """Set base path and config path; load from file or write defaults if missing."""
        self.base_path = base_path or Path.cwd()
        self.config_path = self.base_path / config_path if not Path(config_path).is_absolute() else Path(config_path)
        self.config = _deep_copy_dict(self.DEFAULT_CONFIG)
        self._load_from_file()

    def _load_from_file(self) -> Dict[str, Any]:
        """Read config JSON and merge into self.config; on missing file, save defaults and return."""
        if self.config_path.exists():
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    file_config = json.load(f)
                # json.load already converts true/false to True/False
                self._merge_configs(self.config, file_config)
                return self.config
            except Exception as e:
                print(f"[!] Error loading config: {e}, using defaults")
        else:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.save_config()
        return self.config
    
    def save_config(self) -> None:
        """Write self.config to config_path as formatted JSON."""
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_path, 'w') as f:
                json.dump(self.config, f, indent=2)
        except Exception as e:
            print(f"[X] Error saving config: {e}")
    
    def get(self, key: str, default: Any = None) -> Any:
        """Return config value for dot-notation key (e.g. 'general.timeout'); default if missing."""
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def set(self, key: str, value: Any) -> None:
        """Set config value for dot-notation key; creates nested dicts as needed; saves to file."""
        keys = key.split('.')
        config = self.config
        
        # Navigate to the nested dictionary
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        # Set the value
        config[keys[-1]] = value
        self.save_config()
    
    def _merge_configs(self, base: Dict, override: Dict) -> None:
        """Recursively merge override into base (override wins for leaf values)."""
        for key, value in override.items():
            if (key in base and isinstance(base[key], dict) and 
                isinstance(value, dict)):
                self._merge_configs(base[key], value)
            else:
                base[key] = value
    
    @staticmethod
    def load_config(config_path: str = "data/config.json", base_path: Optional[Path] = None) -> Dict[str, Any]:
        """Load config from file and return the merged config dict (static helper)."""
        manager = ConfigManager(config_path, base_path)
        return manager.config
