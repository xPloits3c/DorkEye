#!/usr/bin/env python3
"""
DorkEye OSINT Graph
Passive, keyless OSINT collection engine for the DorkEye Project.

Lives in: DorkEye/Tools/osint.py

  * You start from one or more SEED nodes (a domain, host, IP or URL).
  * Each node is passed through a CHAIN of steps. Every step queries a
    PASSIVE, KEYLESS public source and stores what it finds as CHILD nodes
    under the node that produced them.
  * The output of one node feeds the next request through <placeholders>,
    exactly like Facepager (e.g. a <objectid> or a <dns.A[0]> field).
  * Everything is stored in a small SQLite graph and can be exported to CSV.

Passive sources (NO personal API keys required):
  - crt.sh          domain  -> subdomains from Certificate Transparency logs
  - RDAP (rdap.org) domain/ip -> registrar, creation/expiry dates, nameservers
  - DNS-over-HTTPS  host    -> A / AAAA / MX / NS / TXT records (Cloudflare DoH)
  - Wayback CDX     domain  -> sample of historically archived URLs
  - HTTP meta       url     -> status code, Server header, <title>, security.txt
  - Shodan InternetDB ip    -> open ports, CPEs, known CVEs, hostnames (keyless)
  - Reverse DNS     ip      -> PTR hostname (via Cloudflare DoH)
  - IP meta         ip      -> ASN, org/ISP, country/city (ipwho.is, keyless)

v1.1 adds the IP-enrichment resolvers above: the IP nodes discovered in v1.0
are no longer dead ends — each is expanded with ports/vulns, reverse DNS and
ASN/geo, all from passive, keyless public endpoints.

These query public archives and registries, not the target itself, so the
collection stays on the passive-OSINT side and pairs naturally with the dorks
DorkEye already produces: hosts/URLs found by dorks become seeds here, and
hosts discovered here can be fed back into dorking.

Author: xPloits3c | DorkEye Project
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from queue import Queue, Empty
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

# ── Optional rich console (same pattern as the other DorkEye tools) ───────────
try:
    from rich.console import Console
    from rich.markup import escape as _re
    _console = Console()

    def _log(msg: str, style: str = "cyan") -> None:
        # style="" means msg already carries its own Rich markup.
        if style:
            _console.print(f"[{style}]{msg}[/{style}]")
        else:
            _console.print(msg)
except Exception:  # pragma: no cover
    _console = None

    def _re(s: str) -> str:
        return s

    def _log(msg: str, style: str = "") -> None:
        # Messages escape "[" for Rich (\\[osint]); plain print shows them bare.
        print(msg.replace("\\[", "["))


USER_AGENT = "DorkEye-OSINT/1.4 (+https://github.com/xPloits3c/dorkeye)"

# ── MetaByte extractors ───────────────────────────────────────────────────────
# MetaByte (xPloits3c/MetaByte) only extracts emails/phones/IPs/URLs from text
# and deduplicates them. Those parsers live natively in DorkEye's main module
# (dorkeye.py: mb_extract_*). When osint runs under DorkEye we reuse that single
# source; the local copies below are the same MetaByte v1.2 logic and are used
# only when osint.py runs standalone (main module not loaded).
import sys as _sys


def _mb_email(content):
    _main = _sys.modules.get("dorkeye")
    if _main is not None and hasattr(_main, "mb_extract_email"):
        return _main.mb_extract_email(content)
    return sorted(set(re.findall(
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", content or "")))


def _mb_phone(content):
    _main = _sys.modules.get("dorkeye")
    if _main is not None and hasattr(_main, "mb_extract_phone"):
        return _main.mb_extract_phone(content)
    nums = re.findall(r"\+?\d[\d\s\-]{6,}\d", content or "")
    return sorted(set(re.sub(r"\s+|-", "", n) for n in nums))


def _extract_contacts(text: str) -> Tuple[List[str], List[str]]:
    """Run MetaByte (or the built-in fallback) and sanity-filter the phones."""
    if not text:
        return [], []
    emails = [e.lower() for e in _mb_email(text)
              if not e.lower().endswith((".png", ".jpg", ".gif", ".svg", ".webp"))]
    phones = []
    for p in _mb_phone(text):
        digits = re.sub(r"\D", "", p)
        # Keep plausible phone numbers only (E.164 is 8–15 digits); this drops
        # years, IDs, hashes and other numeric noise MetaByte would also catch.
        if 8 <= len(digits) <= 15 and len(set(digits)) > 2:
            phones.append(p)
    return sorted(set(emails)), sorted(set(phones))

_TEL_RE = re.compile(r"""href\s*=\s*["']\s*tel:([^"'>]+)["']""", re.IGNORECASE)
# Wallet payment links (scheme:address?amount=..., as BIP 21 defines them)
_PAYLINK_RE = re.compile(
    r"""href\s*=\s*["']\s*(bitcoin|litecoin|monero|ethereum|nano):([^"'>\s]+)["']""",
    re.IGNORECASE)
_WALLET_RE = re.compile(r"^[A-Za-z0-9_]{20,130}$")
_MAILTO_RE = re.compile(r"""href\s*=\s*["']\s*mailto:([^"'?>]+)""", re.IGNORECASE)


def _page_contacts(body: str, sec_txt: str = "") -> Tuple[List[str], List[str]]:
    """
    Contacts from a web page, precision first:
      * emails  -> MetaByte over body + security.txt, plus mailto: links
      * phones  -> ONLY tel: links in the page and numbers in security.txt.
    Running the phone regex over a whole HTML page catches prices, IDs,
    timestamps and tracking numbers; a tel: link is an explicit declaration.
    """
    from urllib.parse import unquote
    body = body or ""
    mailto = " ".join(unquote(m) for m in _MAILTO_RE.findall(body))
    emails, _ = _extract_contacts(body + "\n" + sec_txt + "\n" + mailto)
    tel = " ; ".join(unquote(t).strip() for t in _TEL_RE.findall(body))
    _, phones = _extract_contacts(tel + " ; " + (sec_txt or ""))
    return emails, phones


def _page_wallets(body: str) -> List[str]:
    """
    Wallet addresses from payment links in a web page (nano:, bitcoin:,
    litecoin:, monero:, ethereum:), as "scheme:address" without the amount.
    Like phones, only explicit links count: a page full of hex is not a wallet.
    """
    wallets = set()
    for scheme, rest in _PAYLINK_RE.findall(body or ""):
        scheme = scheme.lower()
        address = rest[2:] if rest.startswith("//") else rest
        address = address.split("?", 1)[0]
        if scheme == "ethereum":
            # EIP-681: ethereum:[pay-]address[@chain_id][/function]
            if address.startswith("pay-"):
                address = address[len("pay-"):]
            address = address.split("@", 1)[0].split("/", 1)[0]
        if _WALLET_RE.match(address):
            wallets.add(f"{scheme}:{address}")
    return sorted(wallets)

# ══════════════════════════════════════════════════════════════════════════════
#  [1] Graph node
# ══════════════════════════════════════════════════════════════════════════════


@dataclass
class OsintNode:
    """A single node in the OSINT graph."""
    objectid: str                       # the entity value (domain, host, ip, url…)
    objtype: str                        # entity type: domain|host|ip|url|record|whois|meta
    source: str = "seed"                # which resolver produced it
    parent_id: Optional[int] = None
    depth: int = 0
    status: str = "new"                 # new|ok|empty|error
    data: Dict[str, Any] = field(default_factory=dict)
    id: Optional[int] = None            # assigned by the DB
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # In-memory link to a parent created in the same resolver call (its DB id
    # is not known yet when the child is built). Never persisted.
    parent: Optional["OsintNode"] = field(default=None, repr=False, compare=False)

    def key(self) -> Tuple[str, str]:
        """Dedup key: an entity is unique by (type, value)."""
        return (self.objtype, self.objectid.lower().strip())


# ══════════════════════════════════════════════════════════════════════════════
#  [2] SQLite storage (the local DB / graph)
# ══════════════════════════════════════════════════════════════════════════════


class OsintDB:
    """Minimal SQLite-backed node store. One table, parent_id -> tree/graph."""

    def __init__(self, path: str, fresh: bool = False):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if fresh:
            # One run = one graph: start from an empty database so every seed
            # is expanded again and earlier targets don't leak into the report.
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    os.remove(path + suffix)
                except FileNotFoundError:
                    pass
        # check_same_thread=False: the engine inserts from worker threads but
        # serialises every write through self._lock below.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_id INTEGER,
                    objectid  TEXT NOT NULL,
                    objtype   TEXT NOT NULL,
                    source    TEXT,
                    depth     INTEGER DEFAULT 0,
                    status    TEXT,
                    response  TEXT,
                    ts        TEXT,
                    FOREIGN KEY (parent_id) REFERENCES nodes(id) ON DELETE CASCADE
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_parent ON nodes(parent_id)"
            )
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_entity "
                "ON nodes(objtype, objectid)"
            )
            self._conn.commit()

    _CI_TYPES = ("domain", "host", "ip", "email")

    def add(self, node: OsintNode) -> Optional[int]:
        """Insert a node. Returns its id, or None if the entity already exists."""
        node.objectid = node.objectid.strip()
        if node.objtype in self._CI_TYPES:
            # Same entity, different case (Example.com / example.com) → one node.
            node.objectid = node.objectid.lower()
        with self._lock:
            try:
                cur = self._conn.execute(
                    "INSERT INTO nodes "
                    "(parent_id, objectid, objtype, source, depth, status, response, ts) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        node.parent_id,
                        node.objectid,
                        node.objtype,
                        node.source,
                        node.depth,
                        node.status,
                        json.dumps(node.data, ensure_ascii=False),
                        node.ts,
                    ),
                )
                self._conn.commit()
                node.id = cur.lastrowid
                return node.id
            except sqlite3.IntegrityError:
                # Entity (objtype, objectid) already collected — skip duplicate.
                return None

    def update_status(self, node_id: int, status: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE nodes SET status=?, response=? WHERE id=?",
                (status, json.dumps(data, ensure_ascii=False), node_id),
            )
            self._conn.commit()

    def all_nodes(self) -> List[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute("SELECT * FROM nodes ORDER BY id"))

    def count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]

    def by_type(self) -> Dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT objtype, COUNT(*) c FROM nodes GROUP BY objtype"
            )
            return {r["objtype"]: r["c"] for r in rows}

    def export_csv(self, path: str) -> str:
        rows = self.all_nodes()
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "parent_id", "depth", "objtype", "objectid", "source", "status", "response"])
            for r in rows:
                w.writerow([
                    r["id"], r["parent_id"], r["depth"], r["objtype"],
                    r["objectid"], r["source"], r["status"], r["response"],
                ])
        return path

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ══════════════════════════════════════════════════════════════════════════════
#  [3] Placeholder resolution (the Facepager <field> mechanic, in miniature)
# ══════════════════════════════════════════════════════════════════════════════

_PLACEHOLDER_RE = re.compile(r"<([^<>]+)>")


def dict_get_path(data: Any, path: str, default: str = "") -> str:
    """
    Resolve a dotted path with optional list indexes against nested JSON.
      "dns.A[0]"   -> data["dns"]["A"][0]
      "whois.name" -> data["whois"]["name"]
    A bare list with no index collapses to its first element.
    """
    cur = data
    for part in path.split("."):
        m = re.match(r"^([^\[\]]+)((?:\[\d+\])*)$", part)
        if not m:
            return default
        name, idx = m.group(1), m.group(2)
        if isinstance(cur, dict):
            cur = cur.get(name)
        else:
            return default
        for i in re.findall(r"\[(\d+)\]", idx):
            if isinstance(cur, list) and int(i) < len(cur):
                cur = cur[int(i)]
            else:
                return default
        if cur is None:
            return default
    if isinstance(cur, list):
        cur = cur[0] if cur else default
    return str(cur)


def resolve_placeholders(template: str, node: OsintNode) -> str:
    """Replace <objectid> and <field.path> tokens using the node's own data."""
    def _sub(match: re.Match) -> str:
        key = match.group(1).strip()
        if key in ("objectid", "Object ID"):
            return node.objectid
        if key == "objtype":
            return node.objtype
        return dict_get_path(node.data, key, default="")
    return _PLACEHOLDER_RE.sub(_sub, template)


# ══════════════════════════════════════════════════════════════════════════════
#  [4] HTTP helper
# ══════════════════════════════════════════════════════════════════════════════


class Http:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self._s = requests.Session()
        self._s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})

    def get_json(self, url: str, **kw) -> Any:
        r = self._s.get(url, timeout=self.timeout, **kw)
        r.raise_for_status()
        return r.json()

    def get(self, url: str, **kw) -> requests.Response:
        return self._s.get(url, timeout=self.timeout, **kw)


# ══════════════════════════════════════════════════════════════════════════════
#  [5] Resolvers — one passive, keyless source each.
#     A resolver takes (node, http) and returns a list of child OsintNodes.
# ══════════════════════════════════════════════════════════════════════════════

Resolver = Callable[[OsintNode, Http], List[OsintNode]]

_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")


def _is_private(host: str) -> bool:
    """
    True for loopback / private / link-local IPs and local-only hostnames.
    The old prefix regex also matched public names such as fcbarcelona.com or
    fdic.gov ("fc"/"fd" is an IPv6 ULA prefix, not a hostname rule).
    """
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return h == "localhost" or h.endswith(_LOCAL_SUFFIXES)
    return not ip.is_global


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


def _is_valid_hostname(name: str) -> bool:
    """Reject malformed / non-hostname crt.sh noise (spaces, bad labels, …)."""
    return bool(_HOSTNAME_RE.match(name.strip().lower()))


def _ip_is_public(value: str) -> bool:
    """True only for a syntactically valid, globally routable IP address."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _child(node: OsintNode, objectid: str, objtype: str, source: str,
           data: Optional[Dict[str, Any]] = None) -> OsintNode:
    return OsintNode(
        objectid=objectid.strip(),
        objtype=objtype,
        source=source,
        parent_id=node.id,
        depth=node.depth + 1,
        status="ok",
        data=data or {},
        parent=node,
    )


# Max subdomains kept from crt.sh per domain. Big targets return tens of
# thousands of names, which alone would exhaust max_nodes (and every one of
# them is DNS-resolved afterwards). 0 = no limit. CLI: --crtsh-max.
CRTSH_MAX_HOSTS = 300


def resolve_crtsh(node: OsintNode, http: Http) -> List[OsintNode]:
    """domain -> subdomains from crt.sh Certificate Transparency logs."""
    domain = resolve_placeholders("<objectid>", node)
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        data = http.get_json(url)
    except Exception as exc:
        node.data["crtsh_error"] = str(exc)
        return []
    # name -> (newest not_before seen, issuer)
    found: Dict[str, Tuple[str, str]] = {}
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        nb = str(entry.get("not_before") or entry.get("entry_timestamp") or "")
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lstrip("*.").lower()
            if not name or name == domain or not name.endswith("." + domain):
                continue
            if not _is_valid_hostname(name):
                continue
            if name not in found or nb > found[name][0]:
                found[name] = (nb, entry.get("issuer_name", ""))
    del data  # crt.sh JSON can be large: free it before building children

    # Keep the most useful names when capping: "interesting" labels first
    # (dev/admin/vpn/…), then the ones with the most recent certificates
    # (still alive more often than names last seen years ago).
    names = sorted(found, key=lambda n: (not _host_is_interesting(n),
                                         _neg(found[n][0]), n))
    total = len(names)
    cap = int(CRTSH_MAX_HOSTS or 0)
    if cap and total > cap:
        names = names[:cap]
        node.data["crtsh_truncated"] = {"kept": cap, "total": total}
        _log(f"\\[osint] crt.sh: {total} subdomains for {_re(domain)} — "
             f"keeping {cap} (interesting + most recent). Use --crtsh-max to change.",
             style="yellow")
    node.data["crtsh_total"] = total
    return [_child(node, n, "host", "crtsh",
                   {"issuer": found[n][1], "last_cert": found[n][0]})
            for n in names]


def _neg(ts: str) -> Tuple[int, ...]:
    """Sort key that orders ISO timestamps newest-first inside an ascending sort."""
    return tuple(-ord(c) for c in ts)


def resolve_rdap(node: OsintNode, http: Http) -> List[OsintNode]:
    """domain/ip -> RDAP whois summary (registrar, dates, nameservers)."""
    target = resolve_placeholders("<objectid>", node)
    kind = "ip" if node.objtype == "ip" or _ip_is_public(target) else "domain"
    url = f"https://rdap.org/{kind}/{target}"
    try:
        data = http.get_json(url)
    except Exception as exc:
        node.data["rdap_error"] = str(exc)
        return []

    events = {e.get("eventAction"): e.get("eventDate")
              for e in data.get("events", []) if isinstance(e, dict)}
    registrar = ""
    registrar_id = ""
    for ent in data.get("entities", []) or []:
        roles = ent.get("roles", []) or []
        if "registrar" in roles:
            # Prefer the human-readable vCard name; the bare handle is just the
            # IANA registrar ID (e.g. "376"), which is useless on its own.
            registrar = _vcard_name(ent)
            registrar_id = ent.get("handle", "")
            if not registrar:
                for pid in ent.get("publicIds", []) or []:
                    if pid.get("type", "").lower().startswith("iana"):
                        registrar_id = pid.get("identifier", registrar_id)
                registrar = registrar_id
            break
    nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", []) or []]

    whois = {
        "registrar": registrar,
        "registrar_id": registrar_id,
        "registered": events.get("registration", ""),
        "expires": events.get("expiration", ""),
        "last_changed": events.get("last changed", ""),
        "status": data.get("status", []),
        "nameservers": nameservers,
    }
    whois_node = _child(node, f"whois:{target}", "whois", "rdap", whois)
    children = [whois_node]
    for ns in nameservers:
        if ns:
            children.append(_child(node, ns.lower(), "host", "rdap-ns", {}))

    # Contact emails / phones from the RDAP vCards (often redacted, but not
    # always — registrant/abuse contacts sometimes expose a real address).
    emails, phones = set(), set()
    for ent in data.get("entities", []) or []:
        e, p = _vcard_contacts(ent)
        emails.update(e)
        phones.update(p)
    whois["emails"] = sorted(emails)
    whois["phones"] = sorted(phones)
    for e in sorted(emails):
        children.append(_child(whois_node, e, "email", "rdap", {"on": target}))
    for p in sorted(phones):
        children.append(_child(whois_node, p, "phone", "rdap", {"on": target}))
    return children


def _vcard_contacts(entity: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Pull email + tel values out of an RDAP entity's jCard, MetaByte-filtered."""
    text_bits: List[str] = []
    try:
        for item in entity.get("vcardArray", [[], []])[1]:
            if item and item[0] in ("email", "tel"):
                text_bits.append(str(item[3]))
    except Exception:
        pass
    return _extract_contacts(" ".join(text_bits))


def _vcard_name(entity: Dict[str, Any]) -> str:
    try:
        for item in entity.get("vcardArray", [[], []])[1]:
            if item and item[0] == "fn":
                return str(item[3])
    except Exception:
        pass
    return ""


_DNS_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16}


def resolve_dns(node: OsintNode, http: Http) -> List[OsintNode]:
    """host -> A / AAAA / MX / NS / TXT via Cloudflare DNS-over-HTTPS."""
    host = resolve_placeholders("<objectid>", node)
    if _is_private(host):
        return []
    records: Dict[str, List[str]] = {}
    for rtype, code in _DNS_TYPES.items():
        try:
            data = http.get_json(
                f"https://cloudflare-dns.com/dns-query?name={host}&type={rtype}",
                headers={"Accept": "application/dns-json"},
            )
            # An A/AAAA query also returns the CNAME chain (type 5): keep only
            # answers of the requested type, otherwise CNAME targets end up
            # stored as "ip" nodes.
            answers: List[str] = []
            for a in data.get("Answer", []) or []:
                if not isinstance(a, dict) or a.get("type") != code:
                    continue
                val = str(a.get("data", "")).strip().strip('"')
                if rtype in ("A", "AAAA"):
                    if not _ip_is_public(val):
                        continue
                    val = str(ipaddress.ip_address(val))
                if val and val not in answers:
                    answers.append(val)
            if answers:
                records[rtype] = answers
        except Exception:
            continue
    if not records:
        return []
    node.data.setdefault("dns", records)
    children: List[OsintNode] = []
    for ip in records.get("A", []) + records.get("AAAA", []):
        children.append(_child(node, ip, "ip", "dns", {}))
    return children


def resolve_wayback(node: OsintNode, http: Http) -> List[OsintNode]:
    """domain -> sample of archived URLs from the Wayback CDX API."""
    domain = resolve_placeholders("<objectid>", node)
    url = (
        f"https://web.archive.org/cdx/search/cdx?url={domain}/*"
        "&output=json&fl=original&collapse=urlkey&limit=40"
    )
    try:
        rows = http.get_json(url)
    except Exception as exc:
        node.data["wayback_error"] = str(exc)
        return []
    out: List[OsintNode] = []
    for row in rows[1:] if isinstance(rows, list) and rows else []:
        original = row[0] if isinstance(row, list) and row else None
        if original:
            out.append(_child(node, original, "url", "wayback", {}))
    return out


def resolve_http_meta(node: OsintNode, http: Http) -> List[OsintNode]:
    """url/host -> status, Server header, <title>, security.txt presence."""
    target = resolve_placeholders("<objectid>", node)
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    host = urlparse(target).netloc
    if _is_private(host):
        return []
    meta: Dict[str, Any] = {}
    try:
        r = http.get(target, allow_redirects=True, stream=True)
        meta["status"] = r.status_code
        meta["server"] = r.headers.get("Server", "")
        meta["final_url"] = r.url
        # Read at most ~200 KB: a large download/ISO must not fill the RAM.
        raw = b""
        for chunk in r.iter_content(16384):
            raw += chunk
            if len(raw) >= 200000:
                break
        r.close()
        body = raw[:200000].decode(r.encoding or "utf-8", errors="replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", body[:20000],
                      re.IGNORECASE | re.DOTALL)
        meta["title"] = m.group(1).strip()[:200] if m else ""
    except Exception as exc:
        meta["error"] = str(exc)
        body = ""
    # security.txt (RFC 9116) — a passive, well-known public endpoint; also a
    # rich source of contact emails.
    sec_txt = ""
    try:
        base = f"{urlparse(target).scheme}://{host}"
        sr = http.get(base + "/.well-known/security.txt", allow_redirects=True)
        meta["security_txt"] = (sr.status_code == 200)
        if sr.status_code == 200:
            sec_txt = sr.text[:20000]
    except Exception:
        meta["security_txt"] = False

    children = [_child(node, f"meta:{target}", "meta", "http", meta)]
    # Harvest contacts: emails from body + security.txt, phones only from
    # explicit tel: links and security.txt (free-text numbers are mostly noise).
    emails, phones = _page_contacts(body, sec_txt)
    meta["emails"] = emails
    meta["phones"] = phones
    wallets = _page_wallets(body)
    meta["wallets"] = wallets
    for e in emails:
        children.append(_child(node, e, "email", "http", {"on": host}))
    for p in phones:
        children.append(_child(node, p, "phone", "http", {"on": host}))
    for w in wallets:
        children.append(_child(node, w, "wallet", "http", {"on": host}))
    return children


# ── v1.1 IP-enrichment resolvers (all passive, all keyless) ───────────────────


def resolve_internetdb(node: OsintNode, http: Http) -> List[OsintNode]:
    """
    ip -> Shodan InternetDB: open ports, CPEs, known CVEs and hostnames.
    This is Shodan's *passive* free endpoint (no key, no active scan): it only
    returns what Shodan already observed. Private/invalid IPs are skipped.
    """
    ip = resolve_placeholders("<objectid>", node)
    if not _ip_is_public(ip):
        return []
    try:
        data = http.get_json(f"https://internetdb.shodan.io/{ip}")
    except requests.exceptions.HTTPError as exc:
        # 404 = IP simply not in Shodan's dataset — normal, not an error.
        if getattr(exc.response, "status_code", None) != 404:
            node.data["internetdb_error"] = str(exc)
        return []
    except Exception as exc:
        node.data["internetdb_error"] = str(exc)
        return []

    node.data["ports"] = data.get("ports", [])
    node.data["cpes"] = data.get("cpes", [])
    node.data["vulns"] = data.get("vulns", [])
    children: List[OsintNode] = []
    seen = set()
    for hn in data.get("hostnames", []) or []:
        hn = str(hn).strip().lower()
        if hn and hn not in seen and _is_valid_hostname(hn):
            seen.add(hn)
            children.append(_child(node, hn, "host", "internetdb", {}))
    return children


def resolve_ptr(node: OsintNode, http: Http) -> List[OsintNode]:
    """ip -> reverse-DNS (PTR) hostname via Cloudflare DoH."""
    ip = resolve_placeholders("<objectid>", node)
    if not _ip_is_public(ip):
        return []
    try:
        pointer = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return []
    try:
        data = http.get_json(
            f"https://cloudflare-dns.com/dns-query?name={pointer}&type=PTR",
            headers={"Accept": "application/dns-json"},
        )
    except Exception:
        return []
    children: List[OsintNode] = []
    seen = set()
    for ans in data.get("Answer", []) or []:
        name = str(ans.get("data", "")).strip().rstrip(".").lower()
        if name and name not in seen and _is_valid_hostname(name):
            seen.add(name)
            node.data.setdefault("ptr", []).append(name)
            children.append(_child(node, name, "host", "ptr", {}))
    return children


def resolve_ipmeta(node: OsintNode, http: Http) -> List[OsintNode]:
    """ip -> ASN, org/ISP and country/city via ipwho.is (keyless). Emits an ASN node."""
    ip = resolve_placeholders("<objectid>", node)
    if not _ip_is_public(ip):
        return []
    try:
        data = http.get_json(f"https://ipwho.is/{ip}")
    except Exception as exc:
        node.data["ipmeta_error"] = str(exc)
        return []
    if not data.get("success", False):
        return []
    conn = data.get("connection", {}) or {}
    node.data["geo"] = {
        "country": data.get("country", ""),
        "country_code": data.get("country_code", ""),
        "city": data.get("city", ""),
    }
    node.data["asn"] = conn.get("asn", "")
    node.data["org"] = conn.get("org", "") or conn.get("isp", "")
    asn = conn.get("asn", "")
    if asn:
        asn_id = f"AS{asn}"
        return [_child(node, asn_id, "asn", "ipmeta", {
            "org": conn.get("org", ""),
            "isp": conn.get("isp", ""),
            "domain": conn.get("domain", ""),
        })]
    return []


# Sources that touch the target itself: only run them on in-scope hosts.
_SCOPED_SOURCES = {"http"}

# Registry of available sources.
RESOLVERS: Dict[str, Resolver] = {
    "crtsh": resolve_crtsh,
    "rdap": resolve_rdap,
    "dns": resolve_dns,
    "wayback": resolve_wayback,
    "http": resolve_http_meta,
    "internetdb": resolve_internetdb,
    "ptr": resolve_ptr,
    "ipmeta": resolve_ipmeta,
}


# ══════════════════════════════════════════════════════════════════════════════
#  [6] Chains — ordered steps. Each step runs a source over nodes of a type.
# ══════════════════════════════════════════════════════════════════════════════

# A step: {"source": <name>, "on": [<objtype>, ...]}  (which node types to expand)
BUILTIN_CHAINS: Dict[str, List[Dict[str, Any]]] = {
    # Fast, registry/CT only — good default on low-RAM devices.
    "recon-basic": [
        {"source": "rdap",  "on": ["domain"]},
        {"source": "crtsh", "on": ["domain"]},
        {"source": "dns",   "on": ["domain", "host"]},
    ],
    # recon-basic + IP enrichment: every discovered IP is expanded with
    # Shodan InternetDB (ports/CVEs), reverse DNS and ASN/geo. Keyless, passive.
    "recon-ip": [
        {"source": "rdap",       "on": ["domain"]},
        {"source": "crtsh",      "on": ["domain"]},
        {"source": "dns",        "on": ["domain", "host"]},
        {"source": "internetdb", "on": ["ip"]},
        {"source": "ptr",        "on": ["ip"]},
        {"source": "ipmeta",     "on": ["ip"]},
    ],
    # recon-ip + contact harvesting: probes discovered hosts over HTTP and mines
    # emails/phones from page bodies, security.txt and whois (MetaByte parsers).
    "recon-contacts": [
        {"source": "rdap",       "on": ["domain"]},
        {"source": "crtsh",      "on": ["domain"]},
        {"source": "dns",        "on": ["domain", "host"]},
        {"source": "internetdb", "on": ["ip"]},
        {"source": "ipmeta",     "on": ["ip"]},
        {"source": "http",       "on": ["host", "domain"]},
    ],
    # Adds archived URLs and a light live-meta probe of discovered hosts.
    "recon-passive": [
        {"source": "rdap",       "on": ["domain"]},
        {"source": "crtsh",      "on": ["domain"]},
        {"source": "dns",        "on": ["domain", "host"]},
        {"source": "wayback",    "on": ["domain"]},
        {"source": "http",       "on": ["host"]},
        {"source": "internetdb", "on": ["ip"]},
        {"source": "ptr",        "on": ["ip"]},
        {"source": "ipmeta",     "on": ["ip"]},
    ],
}


def default_db_path(seeds: List[str], dump_dir: str = "Dump",
                    chain: str = "recon-basic", label: Optional[str] = None) -> str:
    """
    Per-run default DB path, inside a brand-new run folder:
    Dump/osint/<target>/<YYYY-MM-DD_HHMM>_<chain>[_<label>]/graph.sqlite
    """
    return run_paths(run_dir(seeds, chain, dump_dir, label))["db"]


def load_chain(name_or_path: str) -> List[Dict[str, Any]]:
    """Load a built-in chain by name, or a custom chain from a JSON file."""
    if name_or_path in BUILTIN_CHAINS:
        return BUILTIN_CHAINS[name_or_path]
    if os.path.isfile(name_or_path):
        with open(name_or_path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data.get("chain", data) if isinstance(data, dict) else data
    raise ValueError(
        f"Unknown chain '{name_or_path}'. "
        f"Built-in: {', '.join(BUILTIN_CHAINS)} — or pass a .json file path."
    )


# ══════════════════════════════════════════════════════════════════════════════
#  [7] Report object (mirrors db_portscan's report/save contract)
# ══════════════════════════════════════════════════════════════════════════════


@dataclass
class OsintReport:
    seeds: List[str]
    chain: str
    db_path: str
    counts: Dict[str, int]
    total: int
    started: str
    finished: str

    def print_summary(self) -> None:
        _log("\n┌─[ OSINT Graph — summary ]", style="bold cyan")
        _log(f"│  Seeds   : {', '.join(self.seeds) or '-'}", style="cyan")
        _log(f"│  Chain   : {self.chain}", style="cyan")
        _log(f"│  Nodes   : {self.total}", style="cyan")
        for t, c in sorted(self.counts.items(), key=lambda kv: -kv[1]):
            _log(f"│    {t:<8}: {c}", style="dim")
        shown = self.db_path
        try:
            rel = os.path.relpath(self.db_path)
            if not rel.startswith(".."):
                shown = rel              # Dump/osint/… instead of /home/…/Dump/osint/…
        except ValueError:               # other drive on Windows
            pass
        _log(f"└─ DB → {_re(shown)}", style="bold green")


def save_osint_report(report: OsintReport, base_path: str) -> str:
    """Write a JSON summary next to the SQLite DB; returns the path written."""
    os.makedirs(os.path.dirname(os.path.abspath(base_path)), exist_ok=True)
    out = base_path if base_path.lower().endswith(".json") else base_path + ".json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(report.__dict__, fh, indent=2, ensure_ascii=False)
    return out


# ══════════════════════════════════════════════════════════════════════════════
#  [8] The engine
# ══════════════════════════════════════════════════════════════════════════════


class OsintGraphAgent:
    """
    BFS graph walker. Seeds go in, the chain is applied level by level, every
    discovery is stored as a child node. A small thread pool parallelises the
    network calls of a single step; defaults stay low for low-RAM devices.
    """

    def __init__(
        self,
        db_path: str = "Dump/osint_graph.sqlite",
        chain: str = "recon-basic",
        threads: int = 2,
        timeout: float = 15.0,
        max_nodes: int = 2000,
        rate: float = 0.5,
        fresh: bool = True,
        crtsh_max: Optional[int] = None,
    ):
        # Load the chain first: an invalid chain must not wipe an existing DB.
        self.chain_name = chain
        self.chain = load_chain(chain)
        if crtsh_max is not None:
            global CRTSH_MAX_HOSTS
            CRTSH_MAX_HOSTS = max(0, int(crtsh_max))
        self.db = OsintDB(db_path, fresh=fresh)
        self.threads = max(1, int(threads))
        self.http = Http(timeout=timeout)
        self.max_nodes = max_nodes
        self.rate = rate                      # min seconds between calls per worker
        self._emitted = 0
        self._lock = threading.Lock()
        self.scope: set = set()

    # -- seeding ---------------------------------------------------------------
    @staticmethod
    def classify_seed(value: str) -> Tuple[str, str]:
        """Guess the entity type of a raw seed string."""
        v = value.strip()
        if "://" in v:
            v = urlparse(v).hostname or ""
        v = v.strip().strip("[]").rstrip(".").lower()
        try:
            return (str(ipaddress.ip_address(v)), "ip")
        except ValueError:
            pass
        # host:port without scheme
        if v.count(":") == 1:
            v = v.split(":", 1)[0]
        return (v, "domain")

    def seed(self, raw_seeds: List[str]) -> List[OsintNode]:
        nodes: List[OsintNode] = []
        for raw in raw_seeds:
            objectid, objtype = self.classify_seed(raw)
            if not objectid:
                continue
            n = OsintNode(objectid=objectid, objtype=objtype, source="seed", depth=0)
            if self.db.add(n) is not None:
                nodes.append(n)
        return nodes

    @staticmethod
    def seeds_from_results(results: List[Dict[str, Any]]) -> List[str]:
        """Extract unique hostnames from DorkEye search results (the bridge)."""
        seeds: List[str] = []
        seen = set()
        for r in results or []:
            url = (r.get("url") or r.get("href") or "").strip()
            if not url:
                continue
            try:
                host = urlparse(url if "://" in url else "//" + url).hostname or ""
            except ValueError:
                continue
            host = host.strip().rstrip(".").lower()
            if host and host not in seen and not _is_private(host):
                seen.add(host)
                seeds.append(host)
        return seeds

    # -- running ---------------------------------------------------------------
    def _expand_node(self, node: OsintNode, source: str) -> int:
        resolver = RESOLVERS.get(source)
        if resolver is None:
            return 0
        time.sleep(self.rate)
        try:
            children = resolver(node, self.http)
        except Exception as exc:
            _log(f"\\[osint] {source} failed on {_re(node.objectid)}: {_re(str(exc))}",
                 style="yellow")
            return 0
        # Persist any data the resolver stored on the parent (e.g. dns records).
        if node.id is not None:
            self.db.update_status(node.id, "ok", node.data)
        added = 0
        for ch in children:
            # Child of a node created in this same call (e.g. email under the
            # whois node): its id exists only now that the parent was inserted.
            if ch.parent_id is None and ch.parent is not None:
                ch.parent_id = ch.parent.id
                if ch.parent_id is None:
                    ch.parent_id = node.id   # parent was a duplicate → attach here
            with self._lock:
                if self._emitted >= self.max_nodes:
                    break
                if self.db.add(ch) is not None:
                    self._emitted += 1
                    added += 1
        return added

    def _in_scope(self, value: str) -> bool:
        host = value.lower()
        if "://" in host:
            host = urlparse(host).hostname or ""
        return any(host == d or host.endswith("." + d) for d in self.scope)

    def run(self, raw_seeds: List[str]) -> OsintReport:
        started = datetime.now(timezone.utc).isoformat()
        seed_nodes = self.seed(raw_seeds)
        self.scope = {n.objectid for n in seed_nodes if n.objtype == "domain"}
        self._emitted = len(seed_nodes)
        _log(f"\\[osint] {len(seed_nodes)} seed node(s) · chain '{self.chain_name}' · "
             f"{self.threads} thread(s)", style="bold cyan")

        # Nodes available for expansion, keyed by type. Start with the seeds.
        frontier: List[OsintNode] = list(seed_nodes)

        for step in self.chain:
            source = step.get("source")
            on_types = set(step.get("on", []))
            targets = [n for n in frontier
                       if n.objtype in on_types and n.status != "error"]
            if source in _SCOPED_SOURCES and self.scope:
                # Only touch hosts that belong to the seeds: PTR / InternetDB
                # hostnames (ec2-…amazonaws.com, CDN edges) are out of scope.
                targets = [n for n in targets if self._in_scope(n.objectid)]
            if not targets:
                continue
            _log(f"\\[osint] step '{source}' → {len(targets)} node(s)", style="cyan")

            q: "Queue[OsintNode]" = Queue()
            for t in targets:
                q.put(t)

            def worker() -> None:
                while True:
                    try:
                        n = q.get_nowait()
                    except Empty:
                        return
                    self._expand_node(n, source)
                    q.task_done()

            pool = [threading.Thread(target=worker, daemon=True)
                    for _ in range(min(self.threads, len(targets)))]
            for th in pool:
                th.start()
            for th in pool:
                th.join()

            # Rebuild the frontier from the DB so later steps see new nodes.
            frontier = self._load_frontier()
            if self._emitted >= self.max_nodes:
                _log(f"\\[osint] node cap {self.max_nodes} reached — stopping.",
                     style="yellow")
                break

        finished = datetime.now(timezone.utc).isoformat()
        report = OsintReport(
            seeds=raw_seeds,
            chain=self.chain_name,
            db_path=self.db.path,
            counts=self.db.by_type(),
            total=self.db.count(),
            started=started,
            finished=finished,
        )
        return report

    def _load_frontier(self) -> List[OsintNode]:
        nodes: List[OsintNode] = []
        for r in self.db.all_nodes():
            try:
                data = json.loads(r["response"] or "{}")
            except Exception:
                data = {}
            nodes.append(OsintNode(
                objectid=r["objectid"], objtype=r["objtype"], source=r["source"],
                parent_id=r["parent_id"], depth=r["depth"], status=r["status"],
                data=data, id=r["id"], ts=r["ts"],
            ))
        return nodes

    def export_csv(self, path: str) -> str:
        return self.db.export_csv(path)

    def build_graph(self) -> Dict[str, Any]:
        return build_graph(self.db)

    def close(self) -> None:
        self.db.close()


# ══════════════════════════════════════════════════════════════════════════════
#  [9] Correlation / pivoting graph (v2)
#     Reconstructs a richer graph than the raw parent->child tree: shared-IP and
#     shared-ASN relationships are recovered from each node's stored data, so an
#     IP hosting several subdomains shows up as a pivot even though it is stored
#     only once (unique entity index).
# ══════════════════════════════════════════════════════════════════════════════

# Subdomain keywords worth surfacing in the report (light triage).
_INTERESTING = (
    "dev", "staging", "stage", "test", "qa", "uat", "admin", "vpn", "git",
    "gitlab", "jenkins", "ci", "api", "internal", "intranet", "corp", "old",
    "legacy", "backup", "bak", "db", "sql", "jira", "confluence", "portal",
    "dashboard", "grafana", "kibana", "s3", "beta", "demo", "mail", "owa",
)


def _eid(objtype: str, objectid: str) -> str:
    """Stable graph node id = type:value."""
    return f"{objtype}:{objectid.lower().strip()}"


def _host_is_interesting(host: str) -> bool:
    label = host.split(".")[0].lower()
    return label in _INTERESTING or any(host.lower().startswith(k + ".") for k in _INTERESTING)


def build_graph(db: "OsintDB") -> Dict[str, Any]:
    """
    Build a correlation graph from the stored nodes.
    Returns: {nodes, edges, clusters, findings, counts}.
    """
    rows = db.all_nodes()
    id2entity: Dict[int, str] = {}
    nodes: Dict[str, Dict[str, Any]] = {}
    parsed: List[Dict[str, Any]] = []

    for r in rows:
        try:
            data = json.loads(r["response"] or "{}")
        except Exception:
            data = {}
        ent = _eid(r["objtype"], r["objectid"])
        id2entity[r["id"]] = ent
        nodes.setdefault(ent, {
            "id": ent, "type": r["objtype"], "label": r["objectid"],
            "source": r["source"], "data": data,
        })
        parsed.append({"row_id": r["id"], "parent_id": r["parent_id"],
                       "type": r["objtype"], "objectid": r["objectid"],
                       "ent": ent, "data": data})

    edges: List[Dict[str, str]] = []
    seen_edges: set = set()

    def add_edge(src: str, dst: str, rel: str) -> None:
        if src == dst or src not in nodes or dst not in nodes:
            return
        k = (src, dst, rel)
        if k in seen_edges:
            return
        seen_edges.add(k)
        edges.append({"src": src, "dst": dst, "rel": rel})

    # 1) Tree edges (parent -> child).
    for p in parsed:
        if p["parent_id"] and p["parent_id"] in id2entity:
            add_edge(id2entity[p["parent_id"]], p["ent"], "child")

    # 2) resolves: host/domain -> ip, recovered from stored A/AAAA records.
    #    This is what captures SHARED IPs across different hosts.
    ip_to_hosts: Dict[str, set] = defaultdict(set)
    for p in parsed:
        if p["type"] in ("host", "domain"):
            dns = (p["data"].get("dns") or {})
            for ip in (dns.get("A", []) or []) + (dns.get("AAAA", []) or []):
                ip_ent = _eid("ip", ip)
                if ip_ent in nodes:
                    add_edge(p["ent"], ip_ent, "resolves")
                    ip_to_hosts[ip].add(p["objectid"].lower())

    # 3) announced_by: ip -> asn, from stored data.asn.
    asn_to_ips: Dict[str, set] = defaultdict(set)
    for p in parsed:
        if p["type"] == "ip" and p["data"].get("asn"):
            asn_ent = _eid("asn", f"AS{p['data']['asn']}")
            if asn_ent in nodes:
                add_edge(p["ent"], asn_ent, "announced_by")
                asn_to_ips[f"AS{p['data']['asn']}"].add(p["objectid"])

    # 4) nameserver edges from whois data.
    for p in parsed:
        if p["type"] in ("whois", "domain"):
            for ns in (p["data"].get("nameservers") or []):
                ns_ent = _eid("host", str(ns).lower().rstrip("."))
                if ns_ent in nodes:
                    add_edge(p["ent"], ns_ent, "ns")

    # ── Clusters (the pivots) ────────────────────────────────────────────────
    shared_ip = sorted(
        ({"ip": ip, "hosts": sorted(h)} for ip, h in ip_to_hosts.items() if len(h) >= 2),
        key=lambda c: -len(c["hosts"]),
    )
    asn_clusters = sorted(
        ({"asn": a,
          "org": nodes.get(_eid("asn", a), {}).get("data", {}).get("org", ""),
          "ips": sorted(i)}
         for a, i in asn_to_ips.items() if i),
        key=lambda c: -len(c["ips"]),
    )

    # ── Findings (light triage) ──────────────────────────────────────────────
    vulnerable = []
    open_ports: Dict[int, int] = defaultdict(int)
    for p in parsed:
        if p["type"] == "ip":
            for port in (p["data"].get("ports") or []):
                open_ports[port] += 1
            vulns = p["data"].get("vulns") or []
            if vulns:
                vulnerable.append({"ip": p["objectid"], "vulns": sorted(vulns),
                                   "ports": p["data"].get("ports", [])})
    interesting_hosts = sorted({
        p["objectid"].lower() for p in parsed
        if p["type"] == "host" and _host_is_interesting(p["objectid"])
    })

    findings = {
        "vulnerable_ips": vulnerable,
        "interesting_hosts": interesting_hosts,
        "top_ports": sorted(open_ports.items(), key=lambda kv: -kv[1])[:15],
    }

    counts: Dict[str, int] = defaultdict(int)
    for n in nodes.values():
        counts[n["type"]] += 1

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "clusters": {"shared_ip": shared_ip, "asn": asn_clusters},
        "findings": findings,
        "counts": dict(counts),
        "ip_hosts": {ip: sorted(h) for ip, h in ip_to_hosts.items()},
    }


# ── GraphML export (Gephi / yEd / Cytoscape) ──────────────────────────────────


def export_graphml(graph: Dict[str, Any], path: str) -> str:
    """Write the correlation graph as GraphML for Gephi/yEd/Cytoscape."""
    import xml.sax.saxutils as sx

    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="d_type" for="node" attr.name="type" attr.type="string"/>',
        '  <key id="d_label" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="d_rel" for="edge" attr.name="relation" attr.type="string"/>',
        '  <graph edgedefault="directed">',
    ]
    for n in graph["nodes"]:
        out.append(f'    <node id={sx.quoteattr(n["id"])}>')
        out.append(f'      <data key="d_type">{sx.escape(str(n["type"]))}</data>')
        out.append(f'      <data key="d_label">{sx.escape(str(n["label"]))}</data>')
        out.append('    </node>')
    for i, e in enumerate(graph["edges"]):
        out.append(
            f'    <edge id="e{i}" source={sx.quoteattr(e["src"])} '
            f'target={sx.quoteattr(e["dst"])}>'
        )
        out.append(f'      <data key="d_rel">{sx.escape(str(e["rel"]))}</data>')
        out.append('    </edge>')
    out.append('  </graph>')
    out.append('</graphml>')
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    return path


# ══════════════════════════════════════════════════════════════════════════════
#  [10] Self-contained HTML report (offline; in-browser export to other formats)
# ══════════════════════════════════════════════════════════════════════════════


def _h(s: Any) -> str:
    import html
    return html.escape(str(s))


# How many items a tag list / host cell shows before folding the rest.
_FOLD_TAGS = 40
_FOLD_HOSTS = 3


def _fold(items: List[str], limit: int, tag: bool = True, empty: str = "none") -> str:
    """Render a list, showing the first `limit` items and folding the rest."""
    if not items:
        return f'<span class="dim">{_h(empty)}</span>'
    wrap = (lambda x: f"<span class=tag>{_h(x)}</span>") if tag else \
           (lambda x: f"<span class=hv>{_h(x)}</span>")
    head = "".join(wrap(x) for x in items[:limit])
    rest = items[limit:]
    if not rest:
        return head
    return (head + f'<details class="more"><summary>+{len(rest)} more</summary>'
            + "".join(wrap(x) for x in rest) + "</details>")


def _ip_sort_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def _render_ip_groups(graph: Dict[str, Any]) -> Tuple[str, int, int]:
    """
    The "All IPs" section, grouped by ASN into collapsible blocks instead of one
    giant flat table. Returns (html, n_ips, n_groups).
    """
    ip_hosts: Dict[str, List[str]] = graph.get("ip_hosts", {}) or {}
    groups: Dict[str, Dict[str, Any]] = {}
    for n in graph["nodes"]:
        if n["type"] != "ip":
            continue
        d = n.get("data", {}) or {}
        asn = f"AS{d['asn']}" if d.get("asn") else "—"
        g = groups.setdefault(asn, {"org": "", "rows": [], "cves": 0, "cc": set()})
        g["org"] = g["org"] or d.get("org", "")
        geo = d.get("geo", {}) or {}
        cc = geo.get("country_code", "") or geo.get("country", "")
        if cc:
            g["cc"].add(cc)
        vulns = d.get("vulns", []) or []
        g["cves"] += len(vulns)
        g["rows"].append((n["label"], d, cc, vulns))

    if not groups:
        return '<div class="card dim">no IP nodes</div>', 0, 0

    # Biggest ASN first; the "unknown ASN" bucket always last.
    order = sorted(groups.items(),
                   key=lambda kv: (kv[0] == "—", -len(kv[1]["rows"]), kv[0]))
    total = sum(len(g["rows"]) for g in groups.values())
    out: List[str] = []
    for gi, (asn, g) in enumerate(order):
        rows_html = []
        for ip, d, cc, vulns in sorted(g["rows"], key=lambda r: _ip_sort_key(r[0])):
            hosts = ip_hosts.get(ip, [])
            ports = ", ".join(map(str, d.get("ports", []) or []))
            ptr = ", ".join(d.get("ptr", []) or [])
            search = " ".join([ip, asn, g["org"], cc, ports, ptr] + hosts
                              + list(vulns)).lower()
            cve_cell = (f'<span class="crit" title="{_h(", ".join(vulns))}">'
                        f'{len(vulns)}</span>') if vulns else '<span class="dim">0</span>'
            rows_html.append(
                f'<tr data-s="{_h(search)}"><td class="mono">{_h(ip)}</td>'
                f'<td>{_fold(hosts, _FOLD_HOSTS, tag=False, empty="—")}</td>'
                f'<td>{_h(ports) or "<span class=dim>—</span>"}</td>'
                f'<td>{cve_cell}</td><td>{_h(cc)}</td>'
                f'<td class="small">{_h(ptr)}</td></tr>'
            )
        # Open the first group only when it is small; everything else folded.
        is_open = " open" if gi == 0 and len(g["rows"]) <= 25 else ""
        cves = (f' · <span class="crit">{g["cves"]} CVE</span>' if g["cves"] else "")
        ccs = ", ".join(sorted(g["cc"]))
        out.append(
            f'<details class="grp"{is_open}><summary>'
            f'<b>{_h(asn)}</b> <span class="org">{_h(g["org"] or "unknown org")}</span>'
            f' <span class="badge">{len(g["rows"])} IP</span>'
            f'{" <span class=dim>· " + _h(ccs) + "</span>" if ccs else ""}{cves}'
            f'</summary><div class="tw"><table class="iptab">'
            f'<tr><th>IP</th><th>Hosts</th><th>Ports</th><th>CVE</th><th>CC</th>'
            f'<th>PTR</th></tr>{"".join(rows_html)}</table></div></details>'
        )
    return "".join(out), total, len(groups)


def _fmt_ts(ts: str) -> str:
    """ISO timestamp -> '2026-12-03 18:58 UTC' for the report header."""
    try:
        return datetime.fromisoformat(ts).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(ts)


def render_html(report: "OsintReport", graph: Dict[str, Any],
                sqlite_b64: str = "") -> str:
    """
    Build a single self-contained dark-theme HTML report. All node/edge data is
    embedded as JSON, so the in-page buttons can export JSON / CSV / TXT /
    GraphML client-side without any server or network. When sqlite_b64 is given,
    the SQLite database is embedded too and downloadable from the page.
    """
    payload = {
        "meta": {
            "seeds": report.seeds, "chain": report.chain,
            "total": report.total, "started": report.started,
            "finished": report.finished,
        },
        "nodes": graph["nodes"], "edges": graph["edges"],
        "clusters": graph["clusters"], "findings": graph["findings"],
        "counts": graph["counts"],
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")

    f = graph["findings"]
    vuln_rows = "".join(
        f"<tr><td class=mono>{_h(v['ip'])}</td>"
        f"<td>{_fold(v['vulns'], 8)}</td>"
        f"<td>{_h(', '.join(map(str, v['ports'])))}</td></tr>"
        for v in f["vulnerable_ips"]
    ) or '<tr><td colspan="3" class="dim">none</td></tr>'
    ihosts = _fold(f["interesting_hosts"], _FOLD_TAGS)
    ports = "".join(f"<span class=tag>{_h(p)}<small>×{_h(c)}</small></span>"
                    for p, c in f["top_ports"]) or '<span class="dim">none</span>'
    shared = "".join(
        f"<tr><td class=mono>{_h(c['ip'])}</td><td>{len(c['hosts'])}</td>"
        f"<td>{_fold(c['hosts'], 5, tag=False)}</td></tr>"
        for c in graph["clusters"]["shared_ip"]
    ) or '<tr><td colspan="3" class="dim">no shared-IP pivots</td></tr>'
    asn_rows = "".join(
        f"<tr><td>{_h(c['asn'])}</td><td>{_h(c.get('org',''))}</td>"
        f"<td>{len(c['ips'])}</td></tr>"
        for c in graph["clusters"]["asn"]
    ) or '<tr><td colspan="3" class="dim">none</td></tr>'
    counts = " · ".join(f"{_h(k)}: <b>{_h(v)}</b>"
                        for k, v in sorted(graph["counts"].items()))

    ip_groups, n_ips, n_groups = _render_ip_groups(graph)

    trunc = [(n["label"], n["data"]["crtsh_truncated"]) for n in graph["nodes"]
             if isinstance(n.get("data"), dict) and n["data"].get("crtsh_truncated")]
    if trunc:
        counts += "".join(
            f'<br><span class="warn">⚠ crt.sh: {_h(d)} has {_h(t["total"])} subdomains, '
            f'kept {_h(t["kept"])} (interesting + most recent first)</span>'
            for d, t in trunc)

    # Contacts — email / phone nodes harvested via MetaByte.
    emails = sorted({n["label"] for n in graph["nodes"] if n["type"] == "email"})
    phones = sorted({n["label"] for n in graph["nodes"] if n["type"] == "phone"})
    wallets = sorted({n["label"] for n in graph["nodes"] if n["type"] == "wallet"})
    emails_html = _fold(emails, _FOLD_TAGS)
    phones_html = _fold(phones, _FOLD_TAGS)
    wallets_html = _fold(wallets, _FOLD_TAGS)

    sqlite_btn = (
        '<button onclick="dl(\'sqlite\')">⬇ SQLite</button>' if sqlite_b64 else ''
    )
    sqlite_script = (
        f'<script id="sqlite" type="application/octet-stream">{sqlite_b64}</script>'
        if sqlite_b64 else ''
    )

    return _HTML_TEMPLATE.format(
        seeds=_h(", ".join(report.seeds)), chain=_h(report.chain),
        total=report.total, finished=_h(_fmt_ts(report.finished)),
        counts=counts, vuln_rows=vuln_rows, ihosts=ihosts, ports=ports,
        shared=shared, asn_rows=asn_rows, ip_groups=ip_groups,
        n_ips=n_ips, n_groups=n_groups,
        n_shared=len(graph["clusters"]["shared_ip"]),
        n_asn=len(graph["clusters"]["asn"]),
        emails_html=emails_html, phones_html=phones_html, wallets_html=wallets_html,
        sqlite_btn=sqlite_btn, sqlite_script=sqlite_script,
        data_json=data_json,
    )


# The embedded SQLite is base64 (+33 %) on top of the JSON already in the page:
# keep it small so the report stays light. Bigger DBs stay next to the HTML.
SQLITE_EMBED_MAX = 3 * 1024 * 1024


def build_osint_html(report: "OsintReport", graph: Dict[str, Any],
                     db_path: Optional[str] = None) -> str:
    """Return the OSINT report HTML string (embedding the SQLite DB when small)."""
    sqlite_b64 = ""
    if db_path and os.path.isfile(db_path):
        try:
            import base64
            if os.path.getsize(db_path) <= SQLITE_EMBED_MAX:
                with open(db_path, "rb") as dbf:
                    sqlite_b64 = base64.b64encode(dbf.read()).decode("ascii")
        except Exception:
            sqlite_b64 = ""
    return render_html(report, graph, sqlite_b64)


def write_html_report(report: "OsintReport", graph: Dict[str, Any], path: str,
                      db_path: Optional[str] = None) -> str:
    """Write the OSINT HTML report to disk."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_osint_html(report, graph, db_path))
    return path


_HTML_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DorkEye OSINT Report</title>
<style>
:root{{--bg:#000;--panel:rgba(0,12,0,0.85);--line:#00aa2a;--fg:#00ff41;--accent:#00ff41;
--accent2:#00cc99;--warn:#ffaa00;--crit:#ff3344;--dim:#009922;}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:24px;max-width:1400px;margin:auto}}
h1{{font-size:20px;margin:0 0 2px;color:var(--accent);letter-spacing:.5px}}
h2{{font-size:14px;margin:26px 0 10px;color:var(--accent2);
border-bottom:1px solid var(--line);padding-bottom:6px;text-transform:uppercase;letter-spacing:1px}}
h2 .dim{{text-transform:none;letter-spacing:0;font-weight:400}}
.sub{{color:var(--dim);margin:0 0 14px;overflow-wrap:anywhere}}
.bar{{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}}
.bar button,.tb button{{background:var(--panel);color:var(--fg);border:1px solid var(--line);
border-radius:7px;padding:7px 12px;cursor:pointer;font:inherit}}
.bar button:hover,.tb button:hover{{border-color:var(--accent);color:var(--accent)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}}
.k{{color:var(--dim)}} .b{{font-weight:700}}
.tw{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;margin-top:6px}}
th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #0a3a14;
vertical-align:top;overflow-wrap:anywhere}}
th{{color:var(--dim);font-weight:600;position:sticky;top:0;background:#000}}
td.mono{{white-space:nowrap}} td.small{{font-size:12px;color:var(--dim)}}
.tag{{display:inline-block;background:#0f1b16;border:1px solid var(--line);
border-radius:6px;padding:2px 8px;margin:2px}}
.tag small{{color:var(--dim)}}
.hv{{display:block}}
.dim{{color:var(--dim)}}
.crit{{color:var(--crit)}} .warn{{color:var(--warn)}}
.badge{{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 8px;
font-size:12px;margin-left:6px}}
details.more{{display:inline-block}}
details.more>summary{{cursor:pointer;color:var(--accent2);font-size:12px;list-style:none}}
details.more[open]>summary{{margin-bottom:4px}}
details.grp,details.sec{{background:var(--panel);border:1px solid var(--line);border-radius:10px;
margin:8px 0;padding:0 12px}}
details.grp>summary,details.sec>summary{{cursor:pointer;padding:9px 0;overflow-wrap:anywhere}}
details.grp>summary .org{{color:var(--fg);opacity:.85}}
details.grp[open]>summary{{border-bottom:1px solid #0a3a14}}
details.grp .tw{{max-height:460px;overflow:auto;padding-bottom:8px}}
.tb{{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:6px 0 10px}}
.tb input{{flex:1;min-width:200px;background:#000;color:var(--fg);border:1px solid var(--line);
border-radius:7px;padding:7px 10px;font:inherit}}
#gwrap{{max-height:640px;overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}}
#svg{{display:block;width:100%}}
.legend span{{margin-right:14px;cursor:pointer;user-select:none}}
.legend span.off{{opacity:.3;text-decoration:line-through}}
.footer{{margin-top:28px;color:var(--dim);font-size:12px}}
@media (max-width:640px){{body{{padding:12px;font-size:13px}}}}
</style></head><body>
<h1>◢ DorkEye — OSINT Correlation Report</h1>
<p class="sub">Seeds: <b>{seeds}</b> · Chain: <b>{chain}</b> · Nodes: <b>{total}</b> · {finished}</p>

<div class="bar">
  <button onclick="dl('json')">⬇ JSON</button>
  <button onclick="dl('csv')">⬇ CSV (nodes)</button>
  <button onclick="dl('edges')">⬇ CSV (edges)</button>
  <button onclick="dl('txt')">⬇ TXT summary</button>
  <button onclick="dl('graphml')">⬇ GraphML</button>
  {sqlite_btn}
</div>

<div class="card"><span class="k">Entity counts</span><br>{counts}</div>

<h2>Graph <span class="dim">(click a type to hide/show it · large columns are capped)</span></h2>
<div class="legend card" id="legend" style="padding:8px 14px"></div>
<div id="gwrap" style="margin-top:8px"><svg id="svg"></svg></div>

<h2>Findings</h2>
<div class="grid">
  <div class="card"><div class="k">Interesting subdomains</div><div style="margin-top:6px">{ihosts}</div></div>
  <div class="card"><div class="k">Top open ports</div><div style="margin-top:6px">{ports}</div></div>
</div>
<div class="card" style="margin-top:12px">
  <div class="k">IPs with known CVEs (Shodan InternetDB)</div>
  <div class="tw"><table><tr><th>IP</th><th>CVEs</th><th>Ports</th></tr>{vuln_rows}</table></div>
</div>

<h2>Contacts (MetaByte)</h2>
<div class="grid">
  <div class="card"><div class="k">Emails</div><div style="margin-top:6px">{emails_html}</div></div>
  <div class="card"><div class="k">Phones</div><div style="margin-top:6px">{phones_html}</div></div>
  <div class="card"><div class="k">Wallets</div><div style="margin-top:6px">{wallets_html}</div></div>
</div>

<h2>All IPs <span class="dim">· {n_ips} IP in {n_groups} ASN group(s)</span></h2>
<div class="tb">
  <input id="ipq" type="search" placeholder="filter: IP, host, ASN, org, country, port, CVE…" autocomplete="off">
  <button onclick="ipAll(true)">expand all</button>
  <button onclick="ipAll(false)">collapse all</button>
  <span id="ipn" class="dim"></span>
</div>
<div id="ipgroups">{ip_groups}</div>

<details class="sec"><summary><b>Pivots — shared IP</b> <span class="badge">{n_shared}</span></summary>
<div class="tw"><table><tr><th>IP</th><th>#hosts</th><th>Hosts</th></tr>{shared}</table></div></details>

<details class="sec"><summary><b>ASN clusters</b> <span class="badge">{n_asn}</span></summary>
<div class="tw"><table><tr><th>ASN</th><th>Org</th><th>#IPs</th></tr>{asn_rows}</table></div></details>

<p class="footer">Generated by DorkEye OSINT · data embedded below · all exports run in your browser, offline.</p>

<script id="data" type="application/json">{data_json}</script>
{sqlite_script}
<script>
const DATA = JSON.parse(document.getElementById('data').textContent);
const COLOR = {{domain:'#4aa3ff',host:'#39d98a',ip:'#ffb454',asn:'#ff5d6c',
whois:'#9b8cff',email:'#f78fb3',phone:'#ffd93d',wallet:'#2ec4b6',url:'#6b7d7a',meta:'#6b7d7a'}};
const ORDER = ['domain','whois','host','ip','asn','email','phone','wallet','url','meta'];
const HIDDEN = new Set(['url','meta']);   // noisy by default
const COL_CAP = 60;                        // max nodes drawn per column
const ROW_H = 14;

// --- legend (toggles) ---
(function legend(){{
  const el=document.getElementById('legend');
  ORDER.forEach(t=>{{
    const n=DATA.counts[t]||0; if(!n)return;
    const s=document.createElement('span');
    s.style.color=COLOR[t]||'#6b7d7a';
    s.textContent='● '+t+' ('+n+')';
    if(HIDDEN.has(t))s.classList.add('off');
    s.onclick=()=>{{HIDDEN.has(t)?HIDDEN.delete(t):HIDDEN.add(t);s.classList.toggle('off');draw();}};
    el.appendChild(s);
  }});
}})();

// --- columnar graph: capped columns, height grows with content, scrollable ---
function draw(){{
  const svg=document.getElementById('svg');
  while(svg.firstChild)svg.removeChild(svg.firstChild);
  const W=Math.max(document.getElementById('gwrap').clientWidth||900,600);
  const deg={{}}; DATA.edges.forEach(e=>{{deg[e.src]=(deg[e.src]||0)+1;deg[e.dst]=(deg[e.dst]||0)+1;}});
  const byType={{}};
  DATA.nodes.forEach(n=>{{if(!HIDDEN.has(n.type))(byType[n.type]=byType[n.type]||[]).push(n);}});
  const used=ORDER.filter(t=>byType[t]&&byType[t].length);
  const shown={{}}, extra={{}};
  used.forEach(t=>{{
    // keep the best-connected nodes when a column is too long
    const arr=byType[t].slice().sort((a,b)=>(deg[b.id]||0)-(deg[a.id]||0));
    shown[t]=arr.slice(0,COL_CAP); extra[t]=arr.length-shown[t].length;
  }});
  const maxRows=Math.max(1,...used.map(t=>shown[t].length+(extra[t]?1:0)));
  const H=Math.max(300,maxRows*ROW_H+40);
  svg.setAttribute('viewBox','0 0 '+W+' '+H); svg.setAttribute('height',H);
  const colW=W/Math.max(used.length,1), pos={{}}, NS='http://www.w3.org/2000/svg';
  const mk=(tag,attrs)=>{{const el=document.createElementNS(NS,tag);for(const k in attrs)el.setAttribute(k,attrs[k]);return el;}};
  used.forEach((t,ci)=>{{
    const x=colW*ci+12;
    svg.appendChild(mk('text',{{x:x,y:16,fill:COLOR[t]||'#6b7d7a','font-size':11,'font-weight':700}})).textContent=t;
    shown[t].forEach((nd,ri)=>{{pos[nd.id]={{x:x,y:34+ri*ROW_H}};}});
    if(extra[t]){{
      svg.appendChild(mk('text',{{x:x,y:34+shown[t].length*ROW_H+3,fill:'#8aa','font-size':10}}))
        .textContent='+'+extra[t]+' more (see tables)';
    }}
  }});
  const g=mk('g',{{}}); svg.appendChild(g);
  DATA.edges.forEach(e=>{{
    const a=pos[e.src],b=pos[e.dst]; if(!a||!b)return;
    g.appendChild(mk('line',{{x1:a.x,y1:a.y,x2:b.x,y2:b.y,
      stroke:e.rel==='resolves'?'#2b4a3f':'#1e2a2c','stroke-width':e.rel==='resolves'?1.2:0.7}}));
  }});
  const maxChars=Math.max(8,Math.floor((colW-26)/5.6));
  DATA.nodes.forEach(nd=>{{
    const p=pos[nd.id]; if(!p)return;
    const c=mk('circle',{{cx:p.x,cy:p.y,r:4,fill:COLOR[nd.type]||'#6b7d7a'}});
    const tt=document.createElementNS(NS,'title'); tt.textContent=nd.type+': '+nd.label; c.appendChild(tt);
    svg.appendChild(c);
    const lbl=nd.label.length>maxChars?nd.label.slice(0,maxChars-1)+'…':nd.label;
    svg.appendChild(mk('text',{{x:p.x+8,y:p.y+3,fill:'#8aa','font-size':9}})).textContent=lbl;
  }});
}}
draw();
let _rt; window.addEventListener('resize',()=>{{clearTimeout(_rt);_rt=setTimeout(draw,200);}});

// --- IP filter / expand ---
function ipAll(open){{document.querySelectorAll('#ipgroups details.grp').forEach(d=>{{if(d.style.display!=='none')d.open=open;}});}}
(function ipFilter(){{
  const q=document.getElementById('ipq'), info=document.getElementById('ipn');
  if(!q)return;
  const groups=[...document.querySelectorAll('#ipgroups details.grp')];
  q.addEventListener('input',()=>{{
    const terms=q.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let hits=0;
    groups.forEach(d=>{{
      let n=0;
      d.querySelectorAll('tr[data-s]').forEach(tr=>{{
        const ok=terms.every(t=>tr.dataset.s.includes(t));
        tr.style.display=ok?'':'none'; if(ok)n++;
      }});
      d.style.display=n?'':'none';
      if(terms.length)d.open=n>0&&n<=50;
      hits+=n;
    }});
    info.textContent=terms.length?hits+' match(es)':'';
  }});
}})();

// --- client-side exporters ---
function save(name,txt,mime){{
  const b=new Blob([txt],{{type:mime||'text/plain'}});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(b);a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}}
function csvRow(a){{return a.map(x=>'"'+String(x==null?'':x).replace(/"/g,'""')+'"').join(',');}}
function dl(kind){{
  const stamp=(DATA.meta.seeds[0]||'osint').replace(/[^a-z0-9.-]/gi,'_');
  if(kind==='json'){{save(stamp+'.json',JSON.stringify(DATA,null,2),'application/json');}}
  else if(kind==='csv'){{
    const rows=[csvRow(['id','type','label','source'])];
    DATA.nodes.forEach(n=>rows.push(csvRow([n.id,n.type,n.label,n.source])));
    save(stamp+'_nodes.csv',rows.join('\n'),'text/csv');
  }}
  else if(kind==='edges'){{
    const rows=[csvRow(['src','dst','relation'])];
    DATA.edges.forEach(e=>rows.push(csvRow([e.src,e.dst,e.rel])));
    save(stamp+'_edges.csv',rows.join('\n'),'text/csv');
  }}
  else if(kind==='txt'){{
    let t='DorkEye OSINT report\nSeeds: '+DATA.meta.seeds.join(', ')
      +'\nChain: '+DATA.meta.chain+'\nNodes: '+DATA.meta.total+'\n\nCounts:\n';
    for(const k in DATA.counts)t+='  '+k+': '+DATA.counts[k]+'\n';
    t+='\nVulnerable IPs:\n';
    DATA.findings.vulnerable_ips.forEach(v=>t+='  '+v.ip+' -> '+v.vulns.join(', ')+'\n');
    t+='\nShared-IP pivots:\n';
    DATA.clusters.shared_ip.forEach(c=>t+='  '+c.ip+' <- '+c.hosts.join(', ')+'\n');
    save(stamp+'.txt',t,'text/plain');
  }}
  else if(kind==='sqlite'){{
    const el=document.getElementById('sqlite'); if(!el){{return;}}
    const bin=atob(el.textContent.trim());
    const arr=new Uint8Array(bin.length);
    for(let i=0;i<bin.length;i++)arr[i]=bin.charCodeAt(i);
    const b=new Blob([arr],{{type:'application/x-sqlite3'}});
    const a=document.createElement('a');
    a.href=URL.createObjectURL(b);a.download=stamp+'.sqlite';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  }}
  else if(kind==='graphml'){{
    const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    let x='<?xml version="1.0" encoding="UTF-8"?>\n<graphml xmlns="http://graphml.graphdrawing.org/xmlns">\n';
    x+='<key id="d_type" for="node" attr.name="type" attr.type="string"/>\n';
    x+='<key id="d_label" for="node" attr.name="label" attr.type="string"/>\n';
    x+='<key id="d_rel" for="edge" attr.name="relation" attr.type="string"/>\n<graph edgedefault="directed">\n';
    DATA.nodes.forEach(n=>{{x+='<node id="'+esc(n.id)+'"><data key="d_type">'+esc(n.type)
      +'</data><data key="d_label">'+esc(n.label)+'</data></node>\n';}});
    DATA.edges.forEach((e,i)=>{{x+='<edge id="e'+i+'" source="'+esc(e.src)+'" target="'+esc(e.dst)
      +'"><data key="d_rel">'+esc(e.rel)+'</data></edge>\n';}});
    x+='</graph>\n</graphml>\n';
    save(stamp+'.graphml',x,'application/xml');
  }}
}}
</script>
</body></html>"""


# ══════════════════════════════════════════════════════════════════════════════
#  [11] Run folders — one self-describing folder per OSINT run
#
#      Dump/osint/
#      ├── index.html                       ← every run, newest first
#      └── <target>/
#          └── <YYYY-MM-DD_HHMM>_<chain>[_<label>]/
#              ├── report.html   graph.sqlite   run.json
#              └── nodes.csv  graph.json  graph.graphml  summary.txt  (--export)
# ══════════════════════════════════════════════════════════════════════════════

__version__ = "1.4"

OSINT_SUBDIR = "osint"

# Fixed file names inside a run folder: the folder already says what/when.
RUN_FILES: Dict[str, str] = {
    "html": "report.html",
    "db": "graph.sqlite",
    "manifest": "run.json",
    "csv": "nodes.csv",
    "json": "graph.json",
    "graphml": "graph.graphml",
    "txt": "summary.txt",
}

# Two-letter second-level labels under a ccTLD (example.co.uk, example.com.br …).
_SLD = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


def _slug(value: Any, maxlen: int = 48) -> str:
    """Filesystem-safe name: lowercase, [a-z0-9.-], everything else → '_'."""
    s = re.sub(r"[^a-z0-9.-]+", "_", str(value).lower()).strip("._-")
    return s[:maxlen].rstrip("._-") or "x"


def _base_domain(host: str) -> str:
    """dev.api.example.co.uk -> example.co.uk ; IPs are returned unchanged."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SLD and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def target_slug(seeds: List[str]) -> str:
    """
    Folder name for the target of a run:
      one seed                       -> example.com
      many hosts of the same domain  -> example.com      (typical site: dorks)
      many unrelated hosts           -> first-host.com+23
    """
    hosts: List[str] = []
    for raw in seeds or []:
        v, _ = OsintGraphAgent.classify_seed(str(raw))
        if v and v not in hosts:
            hosts.append(v)
    if not hosts:
        return "unknown"
    if len(hosts) == 1:
        return _slug(hosts[0])
    bases = {_base_domain(h) for h in hosts}
    if len(bases) == 1:
        return _slug(bases.pop())
    return f"{_slug(hosts[0], 40)}+{len(hosts) - 1}"


def _chain_label(chain: str) -> str:
    """'recon-ip' stays as is; a custom 'chains/my_chain.json' becomes 'my_chain'."""
    return _slug(os.path.splitext(os.path.basename(str(chain)))[0], 32)


def run_dir(seeds: List[str], chain: str, dump_dir: str = "Dump",
            label: Optional[str] = None, when: Optional[datetime] = None) -> str:
    """
    Create and return a new, unique run folder:
        <dump_dir>/osint/<target>/<YYYY-MM-DD_HHMM>_<chain>[_<label>]
    Never reuses an existing folder (adds -2, -3 … within the same minute), so a
    run can never overwrite an earlier one.
    """
    when = when or datetime.now()
    name = f"{when:%Y-%m-%d_%H%M}_{_chain_label(chain)}"
    if label:
        lab = _slug(os.path.splitext(os.path.basename(str(label)))[0], 32)
        if lab and lab != "x":
            name += f"_{lab}"
    parent = os.path.join(dump_dir, OSINT_SUBDIR, target_slug(seeds))
    os.makedirs(parent, exist_ok=True)
    path, n = os.path.join(parent, name), 1
    while True:
        try:
            os.makedirs(path)
            return path
        except FileExistsError:
            n += 1
            path = os.path.join(parent, f"{name}-{n}")


def run_paths(rdir: str) -> Dict[str, str]:
    """Absolute-ish paths of every standard file of a run folder."""
    return {k: os.path.join(rdir, v) for k, v in RUN_FILES.items()}


def _duration(started: str, finished: str) -> Optional[float]:
    try:
        return round((datetime.fromisoformat(finished)
                      - datetime.fromisoformat(started)).total_seconds(), 1)
    except Exception:
        return None


def write_manifest(report: "OsintReport", graph: Dict[str, Any], rdir: str,
                   label: Optional[str] = None,
                   extra: Optional[Dict[str, Any]] = None) -> str:
    """
    run.json — what this folder is, readable without opening the DB:
    target, seeds, chain, label, timing, counts, key findings, file list.
    """
    f = graph.get("findings", {}) or {}
    counts = graph.get("counts", {}) or {}
    nodes = graph.get("nodes", []) or []
    trunc = {n["label"]: n["data"]["crtsh_truncated"] for n in nodes
             if isinstance(n.get("data"), dict) and n["data"].get("crtsh_truncated")}
    data: Dict[str, Any] = {
        "tool": "DorkEye OSINT",
        "version": __version__,
        "target": os.path.basename(os.path.dirname(os.path.abspath(rdir))),
        "label": label or "",
        "seeds": list(report.seeds),
        "chain": report.chain,
        "started": report.started,
        "finished": report.finished,
        "duration_s": _duration(report.started, report.finished),
        "nodes": report.total,
        "counts": dict(sorted(counts.items())),
        "summary": {
            "hosts": counts.get("host", 0),
            "ips": counts.get("ip", 0),
            "vulnerable_ips": len(f.get("vulnerable_ips", []) or []),
            "cves": len({c for v in f.get("vulnerable_ips", []) or []
                         for c in v.get("vulns", [])}),
            "interesting_hosts": len(f.get("interesting_hosts", []) or []),
            "shared_ip_pivots": len((graph.get("clusters", {}) or {}).get("shared_ip", [])),
            "emails": counts.get("email", 0),
            "phones": counts.get("phone", 0),
            "wallets": counts.get("wallet", 0),
        },
        "crtsh_truncated": trunc,
    }
    if extra:
        data.update(extra)
    path = os.path.join(rdir, RUN_FILES["manifest"])
    # List the files after deciding the manifest path, so it lists itself too.
    names = set(os.listdir(rdir)) | {RUN_FILES["manifest"]}
    order = {v: i for i, v in enumerate(RUN_FILES.values())}
    data["files"] = sorted(names, key=lambda x: (order.get(x, 99), x))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    return path


def _fmt_local(ts: str) -> str:
    """ISO timestamp -> local '2026-12-03 21:29', same clock as the folder names."""
    try:
        return datetime.fromisoformat(ts).astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(ts)


def list_runs(dump_dir: str = "Dump") -> List[Dict[str, Any]]:
    """Every run folder that has a run.json, newest first."""
    root = os.path.join(dump_dir, OSINT_SUBDIR)
    runs: List[Dict[str, Any]] = []
    if not os.path.isdir(root):
        return runs
    for target in sorted(os.listdir(root)):
        tdir = os.path.join(root, target)
        if not os.path.isdir(tdir):
            continue
        for name in os.listdir(tdir):
            mpath = os.path.join(tdir, name, RUN_FILES["manifest"])
            try:
                with open(mpath, encoding="utf-8") as fh:
                    m = json.load(fh)
            except Exception:
                continue
            m["_rel"] = f"{target}/{name}"
            runs.append(m)
    runs.sort(key=lambda m: str(m.get("finished", "")), reverse=True)
    return runs


def update_index(dump_dir: str = "Dump") -> Optional[str]:
    """(Re)write Dump/osint/index.html — one row per run, linking its report."""
    runs = list_runs(dump_dir)
    root = os.path.join(dump_dir, OSINT_SUBDIR)
    if not os.path.isdir(root):
        return None
    rows = []
    for m in runs:
        s = m.get("summary", {}) or {}
        rel = m["_rel"]
        has_html = RUN_FILES["html"] in (m.get("files") or [])
        link = (f'<a href="{_h(rel)}/{RUN_FILES["html"]}">open</a>' if has_html
                else '<span class="dim">—</span>')
        seeds = m.get("seeds", []) or []
        seeds_txt = ", ".join(seeds[:3]) + (f" +{len(seeds) - 3}" if len(seeds) > 3 else "")
        cves = s.get("cves", 0)
        search = " ".join([m.get("target", ""), m.get("chain", ""), m.get("label", ""),
                           " ".join(seeds), rel]).lower()
        rows.append(
            f'<tr data-s="{_h(search)}">'
            f'<td class="nw">{_h(_fmt_local(m.get("finished", "")))}</td>'
            f'<td><b>{_h(m.get("target", ""))}</b><br><span class="dim small">{_h(seeds_txt)}</span></td>'
            f'<td class="nw">{_h(m.get("chain", ""))}</td><td>{_h(m.get("label", "")) or "<span class=dim>—</span>"}</td>'
            f'<td class="r">{_h(m.get("nodes", 0))}</td><td class="r">{_h(s.get("hosts", 0))}</td>'
            f'<td class="r">{_h(s.get("ips", 0))}</td>'
            f'<td class="r">{f"<span class=crit>{cves}</span>" if cves else "0"}</td>'
            f'<td>{link}</td><td class="dim small">{_h(rel)}/</td></tr>'
        )
    body = "".join(rows) or '<tr><td colspan="10" class="dim">no runs yet</td></tr>'
    html = _INDEX_TEMPLATE.format(n=len(runs), rows=body,
                                  updated=_h(datetime.now().strftime("%Y-%m-%d %H:%M")))
    path = os.path.join(root, "index.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return path


def finalize_run(agent: "OsintGraphAgent", report: "OsintReport", graph: Dict[str, Any],
                 rdir: str, html: Optional[str] = None, export_spec: str = "",
                 label: Optional[str] = None, dump_dir: Optional[str] = None,
                 extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Write everything a run folder holds: report.html, the optional exports,
    run.json, then refresh Dump/osint/index.html. Returns the paths written.
    """
    paths = run_paths(rdir)
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(html if html is not None
                 else build_osint_html(report, graph, db_path=agent.db.path))
    extras = write_extra_exports(agent, report, graph, rdir, export_spec)
    manifest = write_manifest(report, graph, rdir, label=label, extra=extra)
    if dump_dir is None:
        # rdir = <dump>/osint/<target>/<run>
        dump_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(rdir))))
    try:
        index = update_index(dump_dir)
    except Exception as exc:          # the index is a convenience, never fatal
        _log(f"\\[osint] index not updated: {_re(str(exc))}", style="yellow")
        index = None
    return {"dir": rdir, "html": paths["html"], "db": paths["db"],
            "manifest": manifest, "extras": extras, "index": index}


_INDEX_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DorkEye OSINT — runs</title>
<style>
:root{{--bg:#000;--panel:rgba(0,12,0,0.85);--line:#00aa2a;--fg:#00ff41;--accent2:#00cc99;--crit:#ff3344;--dim:#009922}}
*{{box-sizing:border-box}}
body{{margin:0 auto;max-width:1400px;background:var(--bg);color:var(--fg);
font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:24px}}
h1{{font-size:20px;margin:0 0 2px}} .sub{{color:var(--dim);margin:0 0 14px}}
input{{width:100%;background:#000;color:var(--fg);border:1px solid var(--line);border-radius:7px;
padding:8px 10px;font:inherit;margin-bottom:10px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:4px 12px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid #0a3a14;vertical-align:top}}
th{{color:var(--dim);font-weight:600;position:sticky;top:0;background:#000}}
td.r,th.r{{text-align:right}} .nw{{white-space:nowrap}}
a{{color:var(--accent2)}} .dim{{color:var(--dim)}} .small{{font-size:12px}} .crit{{color:var(--crit)}}
tr:hover td{{background:#001a08}}
</style></head><body>
<h1>◢ DorkEye — OSINT runs</h1>
<p class="sub">{n} run(s) in this folder · updated {updated} · newest first</p>
<input id="q" type="search" placeholder="filter: target, seed, chain, label…" autocomplete="off">
<div class="card"><table>
<tr><th>Finished (local)</th><th>Target</th><th>Chain</th><th>Label</th><th class="r">Nodes</th>
<th class="r">Hosts</th><th class="r">IPs</th><th class="r">CVE</th><th>Report</th><th>Folder</th></tr>
{rows}</table></div>
<script>
document.getElementById('q').addEventListener('input',e=>{{
  const t=e.target.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  document.querySelectorAll('tr[data-s]').forEach(r=>{{
    r.style.display=t.every(x=>r.dataset.s.includes(x))?'':'none';}});
}});
</script>
</body></html>"""


# ══════════════════════════════════════════════════════════════════════════════
#  [12] Standalone entry point (for quick local testing).
#      In normal use this module is driven by the DorkEye dispatcher.
# ══════════════════════════════════════════════════════════════════════════════


def _cli() -> None:
    import argparse
    p = argparse.ArgumentParser(
        description="DorkEye OSINT Graph — passive, keyless recon (standalone test mode)."
    )
    p.add_argument("--seed", action="append", default=[],
                   help="Seed value (domain/host/ip/url). Repeatable.")
    p.add_argument("--chain", default="recon-basic",
                   help=f"Built-in ({', '.join(BUILTIN_CHAINS)}) or path to a .json chain.")
    p.add_argument("--out-dir", default="Dump",
                   help="Base output folder; each run gets its own sub-folder "
                        "<out-dir>/osint/<target>/<date>_<time>_<chain>[_<label>]/ (default: Dump).")
    p.add_argument("--label", default=None,
                   help="Optional name appended to the run folder (e.g. a client or ticket).")
    p.add_argument("--db", default=None,
                   help="[legacy] explicit SQLite path, recreated on every run; the other "
                        "files are written next to it as <name>.html/.csv/… (no run folder).")
    p.add_argument("--threads", type=int, default=2)
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--max-nodes", type=int, default=2000)
    p.add_argument("--crtsh-max", type=int, default=CRTSH_MAX_HOSTS,
                   help=f"Max subdomains kept from crt.sh per domain "
                        f"(default {CRTSH_MAX_HOSTS}, 0 = no limit).")
    p.add_argument("--html", default=None,
                   help="HTML report path (default: report.html in the run folder).")
    p.add_argument("--export", default="",
                   help="Extra files to also write: comma list of csv,json,graphml,txt.")
    args = p.parse_args()

    if not args.seed:
        p.error("at least one --seed is required in standalone mode")

    # Validate the chain before creating any folder.
    try:
        load_chain(args.chain)
    except ValueError as exc:
        p.error(str(exc))

    rdir = None
    if args.db:                                  # legacy: explicit DB path
        db_path = args.db
    else:
        rdir = run_dir(args.seed, args.chain, args.out_dir, args.label)
        db_path = run_paths(rdir)["db"]

    agent = OsintGraphAgent(
        db_path=db_path, chain=args.chain, threads=args.threads,
        timeout=args.timeout, max_nodes=args.max_nodes,
        crtsh_max=args.crtsh_max,
    )
    try:
        report = agent.run(args.seed)
        report.print_summary()
        graph = agent.build_graph()
        if rdir:
            html = build_osint_html(report, graph, db_path=db_path)
            fin = finalize_run(agent, report, graph, rdir, html=html,
                               export_spec=args.export, label=args.label,
                               dump_dir=args.out_dir)
            if args.html:
                with open(args.html, "w", encoding="utf-8") as fh:
                    fh.write(html)
            _log(f"\\[osint] run folder → {_re(rdir)}{os.sep}", style="bold green")
            files = sorted(os.listdir(rdir),
                           key=lambda x: (list(RUN_FILES.values()).index(x)
                                          if x in RUN_FILES.values() else 99, x))
            for i, name in enumerate(files):
                branch = "└─" if i == len(files) - 1 else "├─"
                note = "  ← open this" if name == RUN_FILES["html"] else ""
                _log(f"   {branch} {_re(name)}{note}", style="green")
            for line in fin["extras"]:
                if not line.startswith(("CSV", "JSON", "GraphML", "TXT")):
                    _log(f"\\[osint] {_re(line)}", style="yellow")
            if fin["index"]:
                _log(f"\\[osint] all runs → {_re(fin['index'])}", style="green")
        else:
            html_path = args.html or (os.path.splitext(db_path)[0] + ".html")
            write_html_report(report, graph, html_path, db_path=db_path)
            _log(f"\\[osint] report → {_re(html_path)}", style="green")
            for extra in write_extra_exports(agent, report, graph,
                                             os.path.splitext(db_path)[0], args.export):
                _log(f"\\[osint] {_re(extra)}", style="green")
    finally:
        agent.close()


def export_txt_summary(report: "OsintReport", graph: Dict[str, Any], path: str) -> str:
    """Plain-text run summary — same content as the report's "TXT summary" button."""
    f = graph.get("findings", {}) or {}
    cl = graph.get("clusters", {}) or {}
    lines = [
        "DorkEye OSINT report",
        "Seeds: " + ", ".join(report.seeds),
        "Chain: " + str(report.chain),
        "Nodes: " + str(report.total),
        "Started: " + str(report.started),
        "Finished: " + str(report.finished),
        "",
        "Counts:",
    ]
    lines += [f"  {k}: {v}" for k, v in sorted((graph.get("counts") or {}).items())]
    lines += ["", "Vulnerable IPs:"]
    lines += [f"  {v['ip']} -> {', '.join(v['vulns'])}" for v in f.get("vulnerable_ips", [])] \
        or ["  none"]
    lines += ["", "Interesting hosts:"]
    lines += [f"  {h}" for h in f.get("interesting_hosts", [])] or ["  none"]
    lines += ["", "Shared-IP pivots:"]
    lines += [f"  {c['ip']} <- {', '.join(c['hosts'])}" for c in cl.get("shared_ip", [])] \
        or ["  none"]
    contacts = sorted({n["label"] for n in graph.get("nodes", [])
                       if n.get("type") in ("email", "phone", "wallet")})
    lines += ["", "Contacts:"]
    lines += [f"  {c}" for c in contacts] or ["  none"]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def write_extra_exports(agent: "OsintGraphAgent", report: "OsintReport",
                        graph: Dict[str, Any], base: str, spec: str) -> List[str]:
    """
    Write optional extra files (csv/json/graphml/txt). Returns log lines.
    `base` is either a run folder (→ nodes.csv, graph.json, graph.graphml,
    summary.txt inside it) or, for an explicit --db/--osint-db, a path prefix
    (→ <base>.csv, <base>_graph.json, <base>.graphml, <base>_summary.txt).
    """
    if os.path.isdir(base):
        names = {k: os.path.join(base, RUN_FILES[k]) for k in ("csv", "json", "graphml", "txt")}
    else:
        names = {"csv": base + ".csv", "json": base + "_graph.json",
                 "graphml": base + ".graphml", "txt": base + "_summary.txt"}
    out: List[str] = []
    for fmt in [s.strip().lower() for s in (spec or "").split(",") if s.strip()]:
        try:
            if fmt == "csv":
                out.append("CSV → " + agent.export_csv(names["csv"]))
            elif fmt == "json":
                with open(names["json"], "w", encoding="utf-8") as fh:
                    json.dump(graph, fh, indent=2, ensure_ascii=False)
                out.append("JSON → " + names["json"])
            elif fmt == "graphml":
                out.append("GraphML → " + export_graphml(graph, names["graphml"]))
            elif fmt == "txt":
                out.append("TXT → " + export_txt_summary(report, graph, names["txt"]))
            else:
                out.append(f"[skip] unknown export '{fmt}'")
        except Exception as exc:
            out.append(f"[err] export '{fmt}': {exc}")
    return out


if __name__ == "__main__":
    _cli()
