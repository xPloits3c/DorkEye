"""
DorkEye - User-Agent manager.

Builds User-Agent strings from the *current* stable versions of Chrome,
Firefox and Edge, caches them on disk, and warns when the cache is old.

Version sources (public, no API key):
  - Chrome:  https://versionhistory.googleapis.com  (Google VersionHistory API)
  - Firefox: https://product-details.mozilla.org     (Mozilla product-details)
Edge follows Chromium, so it reuses the Chrome major version.

Usage:
    from ua_manager import get_manager
    ua = get_manager()
    ua.ensure_fresh()          # at startup: asks to update if the cache is old
    headers = {"User-Agent": ua.random()}

CLI:
    python dorkeye.py --update-ua           # force update
    python Tools/ua_manager.py --status     # show cache status
"""
from __future__ import annotations

import json
import logging
import os
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)

CHROME_API = ("https://versionhistory.googleapis.com/v1/chrome/platforms/"
              "win/channels/stable/versions")
FIREFOX_API = "https://product-details.mozilla.org/1.0/firefox_versions.json"

CACHE_DIR = Path(os.environ.get("DORKEYE_HOME", Path.home() / ".dorkeye"))
CACHE_FILE = CACHE_DIR / "user_agents.json"

MAX_AGE_DAYS = 30          # older than this -> considered stale
REQUEST_TIMEOUT = 10       # seconds
SCHEMA_VERSION = 1

# Fallback used when there is no cache and the network is unavailable.
# Update these defaults on every DorkEye release.
FALLBACK_CHROME = 159
FALLBACK_FIREFOX = 161

# Safari: Apple publishes no version API. Bump these by hand on releases.
# (Safari 26+ freezes the OS token: macOS stays 10_15_7, iOS stays 18_6.)
SAFARI_AGENTS = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/26.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
)

SAFARI_VERSION = "26.1"

# Patterns used by UserAgentManager.modernize()
_RE_CHROME = re.compile(r"Chrome/\d+(?:\.\d+){0,3}")
_RE_EDGE = re.compile(r"\b(EdgA?|EdgiOS)/\d+(?:\.\d+){0,3}")
_RE_OPERA = re.compile(r"OPR/\d+(?:\.\d+){0,3}")
_RE_FF_RV = re.compile(r"rv:\d+(?:\.\d+)?")
_RE_FF = re.compile(r"Firefox/\d+(?:\.\d+)*")
_RE_GECKO_MOBILE = re.compile(r"Gecko/(?!20100101)\d+(?:\.\d+)?")
_RE_SAFARI_VER = re.compile(r"Version/\d+(?:\.\d+)*")
_RE_MAC_OS = re.compile(r"Mac OS X \d+(?:_\d+)*")
_RE_IOS = re.compile(r"(iPhone OS|CPU OS) \d+(?:_\d+)*")

PLATFORMS = {
    "win":   "Windows NT 10.0; Win64; x64",
    "mac":   "Macintosh; Intel Mac OS X 10_15_7",
    "linux": "X11; Linux x86_64",
}
# Firefox exposes a slightly different platform token on macOS.
FIREFOX_PLATFORMS = {
    "win":   "Windows NT 10.0; Win64; x64",
    "mac":   "Macintosh; Intel Mac OS X 10.15",
    "linux": "X11; Linux x86_64",
}


# --------------------------------------------------------------------------- #
# Fetching the current versions
# --------------------------------------------------------------------------- #
def _major(version: str) -> int:
    return int(str(version).split(".", 1)[0])


def fetch_chrome_major(session: requests.Session) -> int:
    resp = session.get(CHROME_API, timeout=REQUEST_TIMEOUT)
    resp.raise_for_status()
    versions = resp.json().get("versions") or []
    if not versions:
        raise ValueError("empty Chrome version list")
    return max(_major(v["version"]) for v in versions)


def fetch_firefox_major(session: requests.Session) -> int:
    resp = session.get(FIREFOX_API, timeout=REQUEST_TIMEOUT)
    resp.raise_for_status()
    return _major(resp.json()["LATEST_FIREFOX_VERSION"])


# --------------------------------------------------------------------------- #
# Building the UA strings
# --------------------------------------------------------------------------- #
def build_user_agents(chrome: int, firefox: int) -> List[str]:
    """UA strings in the reduced format real browsers send today
    (Chrome/Edge show only the major version: 159.0.0.0).
    The current and previous major are both used, as real traffic mixes them."""
    agents: List[str] = []
    for major in (chrome, chrome - 1):
        for plat in PLATFORMS.values():
            agents.append(
                f"Mozilla/5.0 ({plat}) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{major}.0.0.0 Safari/537.36")
        # Edge: Windows and macOS only
        for key in ("win", "mac"):
            agents.append(
                f"Mozilla/5.0 ({PLATFORMS[key]}) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{major}.0.0.0 Safari/537.36 Edg/{major}.0.0.0")
    for major in (firefox, firefox - 1):
        for plat in FIREFOX_PLATFORMS.values():
            agents.append(
                f"Mozilla/5.0 ({plat}; rv:{major}.0) Gecko/20100101 Firefox/{major}.0")
    return agents


# --------------------------------------------------------------------------- #
# Manager
# --------------------------------------------------------------------------- #
class UserAgentManager:
    def __init__(self, cache_file: Path = CACHE_FILE,
                 max_age_days: int = MAX_AGE_DAYS,
                 session: Optional[requests.Session] = None):
        self.cache_file = Path(cache_file)
        self.max_age_days = max_age_days
        self.session = session or requests.Session()
        self.data = self._load()

    # ---- cache ------------------------------------------------------------ #
    def _load(self) -> dict:
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
            if data.get("schema") == SCHEMA_VERSION and data.get("agents"):
                return data
        except (OSError, ValueError):
            pass
        return self._fallback()

    @staticmethod
    def _fallback() -> dict:
        return {
            "schema": SCHEMA_VERSION,
            "updated": None,                 # None = never updated
            "chrome": FALLBACK_CHROME,
            "firefox": FALLBACK_FIREFOX,
            "agents": build_user_agents(FALLBACK_CHROME, FALLBACK_FIREFOX),
            "source": "fallback",
        }

    def _save(self) -> None:
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        tmp.replace(self.cache_file)         # atomic write

    # ---- status ----------------------------------------------------------- #
    def age_days(self) -> Optional[int]:
        if not self.data.get("updated"):
            return None
        updated = datetime.fromisoformat(self.data["updated"])
        return (datetime.now(timezone.utc) - updated).days

    def is_stale(self) -> bool:
        age = self.age_days()
        return age is None or age > self.max_age_days

    def status(self) -> str:
        age = self.age_days()
        when = "never" if age is None else f"{age} days ago"
        flag = "OUTDATED" if self.is_stale() else "OK"
        return (f"User-Agents: {len(self.data['agents'])} | Chrome {self.data['chrome']} | "
                f"Firefox {self.data['firefox']} | updated: {when} | {flag}")

    # ---- update ----------------------------------------------------------- #
    def update(self) -> bool:
        """Fetch the current versions and rebuild the list.
        On any network error the existing list is kept. Returns True on success."""
        try:
            chrome = fetch_chrome_major(self.session)
            firefox = fetch_firefox_major(self.session)
        except (requests.RequestException, ValueError, KeyError) as exc:
            logger.warning("User-Agent update failed: %s", exc)
            return False
        # Sanity check: a version lower than what we already have is a bad answer.
        if chrome < self.data.get("chrome", 0) or firefox < self.data.get("firefox", 0):
            logger.warning("Received versions are older than the cached ones, ignored.")
            return False
        self.data = {
            "schema": SCHEMA_VERSION,
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "chrome": chrome,
            "firefox": firefox,
            "agents": build_user_agents(chrome, firefox),
            "source": "online",
        }
        self._save()
        return True

    def ensure_fresh(self, interactive: Optional[bool] = None,
                     ask: Callable[[str], str] = input) -> None:
        """Call at startup. If the list is stale:
        - interactive terminal -> asks the user whether to update now
        - non-interactive (scripts, cron, pipes) -> only logs a warning"""
        if not self.is_stale():
            return
        if interactive is None:
            interactive = sys.stdin.isatty()
        age = self.age_days()
        reason = ("have never been updated" if age is None
                  else f"are {age} days old (limit {self.max_age_days})")
        if not interactive:
            logger.warning("User-Agents %s. Run: python dorkeye.py --update-ua", reason)
            return
        try:
            answer = ask(f"[!] User-Agents {reason}. Update now? [Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if answer in ("", "y", "yes", "s", "si", "sì"):
            if self.update():
                print(f"[+] {self.status()}")
            else:
                print("[-] Update failed, keeping the current list.")

    # ---- use -------------------------------------------------------------- #
    def random(self) -> str:
        return random.choice(self.data["agents"])

    @property
    def agents(self) -> List[str]:
        return list(self.data["agents"])

    def browser_pools(self) -> Dict[str, List[str]]:
        """Same shape as the historic sqli.USER_AGENTS dict.
        Safari has no public version API, so its entries stay static."""
        pools: Dict[str, List[str]] = {"chrome": [], "firefox": [], "edge": []}
        for ua in self.data["agents"]:
            if "Edg/" in ua:
                pools["edge"].append(ua)
            elif "Firefox/" in ua:
                pools["firefox"].append(ua)
            else:
                pools["chrome"].append(ua)
        pools["safari"] = list(SAFARI_AGENTS)
        return pools

    def modernize(self, ua: str) -> str:
        """Bring the browser versions inside any UA string up to date, keeping
        everything else (OS, device, browser brand) as it is. Used for the
        UAs stored in http_fingerprints.json, so their headers stay realistic
        while the versions follow the live cache."""
        if not ua:
            return ua
        c, f = self.data["chrome"], self.data["firefox"]
        ua = _RE_CHROME.sub(f"Chrome/{c}.0.0.0", ua)
        ua = _RE_EDGE.sub(lambda m: f"{m.group(1)}/{c}.0.0.0", ua)
        # Opera runs ~15 majors behind its Chromium base (OPR 116 = Chrome 131)
        ua = _RE_OPERA.sub(f"OPR/{c - 15}.0.0.0", ua)
        if "Firefox/" in ua:
            ua = _RE_FF_RV.sub(f"rv:{f}.0", ua)
            ua = _RE_FF.sub(f"Firefox/{f}.0", ua)
            ua = _RE_GECKO_MOBILE.sub(f"Gecko/{f}.0", ua)
        if "Version/" in ua and "Chrome/" not in ua:           # Safari
            ua = _RE_SAFARI_VER.sub(f"Version/{SAFARI_VERSION}", ua)
            ua = _RE_MAC_OS.sub("Mac OS X 10_15_7", ua)
            ua = _RE_IOS.sub(r"\1 18_6", ua)
        return ua

    def client_hints(self, browser: str, os_name: str,
                      mobile: Optional[bool] = None) -> Dict[str, str]:
        """Sec-CH-UA request headers for a Chromium browser, versioned from the
        live Chrome major. Firefox and Safari send no client hints -> {}.
        The brand version tracks ua_manager, so these never go stale either."""
        b = (browser or "").lower()
        o = (os_name or "").lower()
        if not any(k in b for k in ("chrome", "edge", "opera", "brave", "samsung")):
            return {}
        c = self.data["chrome"]
        chromium = f'"Chromium";v="{c}"'
        grease = '"Not_A Brand";v="24"'          # GREASE brand (any value is valid)
        if "edge" in b:
            brands = f'{chromium}, "Microsoft Edge";v="{c}", {grease}'
        elif "opera" in b:
            brands = f'{chromium}, "Opera";v="{c - 15}", {grease}'
        elif "samsung" in b or "brave" in b:
            brands = f'{chromium}, {grease}'     # kept brand-neutral
        else:
            brands = f'"Google Chrome";v="{c}", {chromium}, {grease}'
        if mobile is None:
            mobile = o == "android" or b.endswith("_mobile") or "android" in b
        platform = {"windows": "Windows", "macos": "macOS", "linux": "Linux",
                    "android": "Android"}.get(o, "Windows")
        return {
            "Sec-CH-UA":          brands,
            "Sec-CH-UA-Mobile":   "?1" if mobile else "?0",
            "Sec-CH-UA-Platform": f'"{platform}"',
        }

    def refresh_pools(self, chrome_pools: Dict[str, List[str]],
                      flat_pools: List[List[str]] = ()) -> None:
        """Rewrite already-imported pools *in place* after an update, so modules
        that did `from sqli import USER_AGENTS` see the new strings too."""
        new = self.browser_pools()
        chrome_pools.clear()
        chrome_pools.update(new)
        for pool in flat_pools:
            pool[:] = self.agents + list(SAFARI_AGENTS)


_MANAGER: Optional[UserAgentManager] = None


def get_manager() -> UserAgentManager:
    """Process-wide instance: the cache file is read once."""
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = UserAgentManager()
    return _MANAGER


def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="DorkEye User-Agent manager")
    parser.add_argument("--update", action="store_true", help="update now")
    parser.add_argument("--status", action="store_true", help="show cache status")
    parser.add_argument("--list", action="store_true", help="print every User-Agent")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    mgr = get_manager()
    if args.update:
        print("[+] Updated" if mgr.update() else "[-] Update failed")
    if args.list:
        print("\n".join(mgr.agents))
    print(mgr.status())
    return 0


if __name__ == "__main__":
    sys.exit(main())
