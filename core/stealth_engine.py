"""
Stealth engine: TOR, proxy rotation, user-agent rotation, rate limiting.
For authorized testing only.
"""
import random
import time
from pathlib import Path
from typing import Dict, Any, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


# Common user agents for rotation
DEFAULT_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]


def load_proxies(proxy_list_path: Optional[Path] = None) -> List[str]:
    """Read proxy list from file; one proxy per line, # lines skipped. Returns list of proxy strings."""
    if not proxy_list_path or not Path(proxy_list_path).exists():
        return []
    proxies = []
    with open(proxy_list_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                proxies.append(line)
    return proxies


def get_tor_proxies(socks_port: int = 9050) -> Dict[str, str]:
    """Return requests-style proxy dict for TOR SOCKS port. Requires PySocks for socks5h."""
    return {
        "http": f"socks5h://127.0.0.1:{socks_port}",
        "https": f"socks5h://127.0.0.1:{socks_port}",
    }


def load_user_agents(base_path: Optional[Path], path: str = "data/user_agents.txt") -> List[str]:
    """Read user agent strings from file under base_path; one per line. Returns empty list if missing."""
    if not base_path:
        return []
    p = base_path / path if not isinstance(path, Path) else base_path / str(path)
    if not p.exists():
        return []
    out = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


def build_session(
    config: Dict[str, Any],
    base_path: Optional[Path] = None,
    user_agents: Optional[List[str]] = None,
) -> requests.Session:
    """
    Create a requests.Session with TOR or HTTP proxy (from config), optional UA rotation,
    retries and timeout from general config. SSL verify is disabled for testing.
    """
    stealth = config.get("stealth", {})
    general = config.get("general", {})
    session = requests.Session()
    session.verify = False

    # Proxies
    if stealth.get("use_tor"):
        try:
            session.proxies.update(get_tor_proxies(stealth.get("tor_socks_port", 9050)))
        except Exception:
            pass
    elif stealth.get("use_proxies"):
        proxy_path = stealth.get("proxy_list_path", "data/proxies.txt")
        if base_path:
            proxy_path = base_path / proxy_path if not isinstance(proxy_path, Path) else base_path / str(proxy_path)
        else:
            proxy_path = Path(proxy_path)
        proxy_list = load_proxies(proxy_path)
        if proxy_list:
            proxy = random.choice(proxy_list)
            if "://" not in proxy:
                proxy = f"http://{proxy}"
            session.proxies = {"http": proxy, "https": proxy}

    # User-Agent (file overrides default)
    uas = user_agents or load_user_agents(base_path, stealth.get("user_agents_path", "data/user_agents.txt")) or DEFAULT_USER_AGENTS
    if stealth.get("rotate_user_agent"):
        session.headers["User-Agent"] = random.choice(uas)
    else:
        session.headers["User-Agent"] = general.get("user_agent", uas[0])

    # Timeout / retries
    timeout = general.get("timeout", 30)
    retries = Retry(total=general.get("retry_count", 3), backoff_factor=0.5)
    adapter = HTTPAdapter(max_retries=retries)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session._default_timeout = timeout
    return session


def apply_delay(config: Dict[str, Any]) -> None:
    """Apply random delay between requests (delay_min to delay_max) with jitter."""
    stealth = config.get("stealth", {})
    if not stealth:
        return
    lo = stealth.get("delay_min", 0)
    hi = stealth.get("delay_max", 1)
    if hi > 0:
        time.sleep(random.uniform(lo, hi))
