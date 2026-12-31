# OSINT Graph — DorkEye Project

`--osint` builds a correlation graph around the hosts DorkEye finds (or the seeds you give it),
using public registries and archives only. No API keys are needed.

Requires `Tools/osint.py`. It uses only `requests` and the Python standard library, so there
is nothing extra to install.

---

<img width="1004" height="666" alt="image" src="https://github.com/user-attachments/assets/05279ee3-195f-48e6-af94-f995183fcd7e" />

## How it works

1. **Seeds** — the starting points: the hosts found by your dorks, the `-u` URL, or explicit
   `--osint-seed` values (domain, host, IP or URL).
2. **Chain** — an ordered list of steps. Each step runs one source on the nodes of a given type
   (for example, `crtsh` on every `domain`).
3. **Child nodes** — everything a source finds (subdomains, IPs, ASNs, emails…) is stored as a
   child of the node that produced it, so later steps can expand it further.
4. **Graph** — at the end the nodes are correlated (shared IPs, ASN clusters, known CVEs) and
   written to an HTML report with an embedded SQLite database.

Everything is stored in a small SQLite graph, created fresh for every run (see [Database](#database)).

---

## Sources

| Source | Expands | Finds |
|--------|---------|-------|
| `rdap` | domain | Registrar, creation/expiry dates, nameservers, registrant contacts (rdap.org) |
| `crtsh` | domain | Subdomains from Certificate Transparency logs (crt.sh) |
| `dns` | domain, host | A / AAAA / MX / NS / TXT records (Cloudflare DNS-over-HTTPS) |
| `wayback` | domain | Sample of archived URLs (Wayback Machine CDX, up to 40) |
| `http` | host, domain | Status code, `Server` header, `<title>`, `security.txt`, emails/phones and wallet payment links in the page |
| `internetdb` | IP | Open ports, CPEs, known CVEs, hostnames (Shodan InternetDB, keyless) |
| `ptr` | IP | Reverse-DNS hostname (Cloudflare DNS-over-HTTPS) |
| `ipmeta` | IP | ASN, organisation/ISP, country/city (ipwho.is, keyless) |

All sources except `http` query third-party services, never the target. The `http` step makes
one HTTPS request to each host it expands (plus `/.well-known/security.txt`), so it does touch
the target. It is only part of level 3 and of the `recon-contacts` chain.

Private, loopback and link-local addresses are never expanded.

---

## Intensity levels

| `--osint` | Chain | Steps | Touches the target |
|-----------|-------|-------|--------------------|
| `1` | `recon-basic` | rdap → crtsh → dns | No |
| `2` *(default)* | `recon-ip` | level 1 + internetdb, ptr, ipmeta on every IP | No |
| `3` | `recon-passive` | level 2 + wayback and http | Yes (`http` step) |

`--osint` with no value means level 2. Instead of a number you can pass a chain name or a JSON
file (see [Custom chains](#custom-chains)):

| Chain | Steps |
|-------|-------|
| `recon-contacts` | rdap, crtsh, dns, internetdb, ipmeta, http — focused on emails and phones |

---

<img width="1000" height="684" alt="image" src="https://github.com/user-attachments/assets/7ee7c061-f4a4-401a-9d78-27f1271350a3" />

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--osint [LEVEL]` | off (`2` when given without a value) | Run OSINT. `LEVEL` is `1`, `2`, `3`, a chain name or a `.json` chain file |
| `--osint-seed VALUE` | none | Extra seed (domain, host, IP or URL), added to the dork / `-u` hosts. Repeatable. On its own it runs OSINT only, at level 2 |
| `--osint-db PATH` | a new run folder (see [Where files go](#where-files-go)) | Explicit SQLite path, recreated on every run. Skips the run folder: the report and exports are named after the DB and written in `Dump/` |
| `--osint-threads N` | `2` | Worker threads per step. Kept low for small devices |
| `--osint-max-nodes N` | `2000` | Stop once this run has collected this many nodes (seeds included) |
| `--osint-export LIST` | none | Extra files in the run folder, comma-separated: `csv`, `json`, `graphml`, `txt` |

Each worker waits 0.5 s before every source call, and each request times out after 15 s.

---

## Where seeds come from

| Command | Seeds |
|---------|-------|
| `-d` / `--dg` / `-f` + `--osint` | Every `--osint-seed`, then every unique host in the results (private hosts skipped) |
| `-u URL --osint` | The URL's host, plus any `--osint-seed` |
| `--osint-seed VALUE` alone | Only the given seeds — no dork search is run |

A URL seed is reduced to its host. An IPv4 address is treated as an IP; anything else as a domain.

---

## Output

**With dork results** (`-d`, `--dg`, `-f`): OSINT becomes the **OSINT** tab of the single
tabbed report, next to Dorks (and Analyze, DBScan or Crawl when those ran too).
The report is `Dump/<-o name>.html`. When `-o` is `.json`, `.csv` or `.txt`, that file keeps
the results and the tabbed report is written beside it with the same name and `.html`.
The OSINT data of the run is also saved in its own run folder (below).

**Standalone** (`--osint-seed` only, `-u --osint`, wizard): the report is the `report.html`
of the run folder.

### Where files go

Every OSINT run gets its **own folder**, so nothing is ever overwritten and the name alone
tells you what it is:

```
Dump/osint/
├── index.html                                  ← every run, newest first (open this)
└── example.com/                                ← target
    ├── 2026-12-03_2129_recon-ip/               ← date_time_chain
    │   ├── report.html                         ← the OSINT report
    │   ├── graph.sqlite                        ← the graph database
    │   ├── run.json                            ← what this run is (see below)
    │   └── nodes.csv · graph.json · graph.graphml · summary.txt   (--osint-export)
    └── 2026-12-03_2135_recon-basic_cliente_x/  ← …_<-o name> when -o is given
```

| Part of the name | Value |
|------------------|-------|
| Target folder | The seed (`example.com`). Many hosts of one domain — the usual `site:` dorks — use that domain. Unrelated hosts: `<first host>+<others>`, e.g. `site-one.com+2` |
| Date and time | Local time when the run started, `YYYY-MM-DD_HHMM` |
| Chain | `recon-basic`, `recon-ip`, `recon-passive`, `recon-contacts`, or the name of your `.json` chain |
| Label | The `-o` name without extension (`-o cliente_x.html` → `_cliente_x`). In standalone mode, `--label` |

Two runs in the same minute with the same name get `-2`, `-3`… at the end.

**`run.json`** describes the run without opening the database: target, seeds, chain, label,
start / end time and duration, node counts, a summary (hosts, IPs, vulnerable IPs, CVEs,
interesting hosts, shared-IP pivots, emails, phones, wallets), whether crt.sh results were capped, and
the list of files in the folder.

**`Dump/osint/index.html`** is rewritten after every run: one row per run with date, target,
chain, label, counts and a link to its report, plus a filter box. The Web Console lists it and
every `report.html` in its result files.

### Report sections

| Section | Content |
|---------|---------|
| Graph | Interactive node/edge view, coloured by type |
| Findings | IPs with known CVEs (with ports), hosts with telling names (`admin`, `dev`, `staging`, `vpn`, `jenkins`, `backup`…), most common open ports |
| Contacts (MetaByte) | Emails from RDAP records, pages (`mailto:` included) and `security.txt`. Phone numbers only from RDAP, `tel:` links and `security.txt`. Wallets only from payment links (`bitcoin:`, `litecoin:`, `monero:`, `ethereum:`, `nano:`), written as `scheme:address` without the amount |
| All IPs | Every IP, grouped by ASN in collapsible blocks, with the hosts that resolve to it, ports, CVE count, country and PTR. A filter box searches IP, host, ASN, organisation, country, port and CVE |
| Pivots — shared IP | IPs that serve more than one host |
| ASN clusters | IPs grouped by autonomous system |

The page works offline and can download the graph as JSON, CSV (nodes and edges), a TXT
summary, GraphML and the SQLite database (embedded when it is 3 MB or smaller; larger
databases stay as `graph.sqlite` in the run folder).

### `--osint-export`

| Value | File written in the run folder |
|-------|--------------------------------|
| `csv` | `nodes.csv` — all nodes |
| `json` | `graph.json` — nodes, edges, clusters, findings |
| `graphml` | `graph.graphml` — for Gephi, yEd, Cytoscape |
| `txt` | `summary.txt` — plain-text summary: seeds, chain, counts, vulnerable IPs, interesting hosts, shared-IP pivots, contacts |

With `--osint-db PATH` the files keep the old names in `Dump/`: `<name>.csv`,
`<name>_graph.json`, `<name>.graphml`, `<name>_summary.txt`.

---

## Database

Every run starts from an empty graph, so each report shows only the targets of that run and
every seed is always queried again.

| Run | Database | Notes |
|-----|----------|-------|
| Default (any mode) | `graph.sqlite` in the run's own folder | A new folder every run — earlier runs are always kept |
| `--osint-db PATH` | `PATH` | Recreated from scratch at the start of the run; report and exports named after it in `Dump/` |

```bash
python dorkeye.py --osint-seed example.com --osint-db Dump/example_osint.sqlite
```

---

## Custom chains

A chain is a JSON list of steps. Each step names a source and the node types it expands:

```json
{
  "chain": [
    {"source": "crtsh",      "on": ["domain"]},
    {"source": "dns",        "on": ["domain", "host"]},
    {"source": "internetdb", "on": ["ip"]}
  ]
}
```

A bare list (without the `"chain"` key) also works. Pass the file to `--osint`:

```bash
python dorkeye.py --osint-seed example.com --osint=my_chain.json
```

Node types a step can expand: `domain`, `host`, `ip`, `asn`, `url`, `email`, `phone`, `wallet`, `whois`, `meta`.

---

## Wizard and Web Console

- **Wizard** — after the search options it asks `Enable OSINT? 0=no 1=basic 2=medium 3=full`.
  OSINT then runs on the hosts in the results and writes its own run folder in
  `Dump/osint/` (labelled with the output name you gave, if any).
- **Web Console** — the **OSINT (--osint)** selector in the scan form (`Off`, `1 — basic`,
  `2 — medium`, `3 — full`) adds `--osint=N` to the job.

---

## Standalone (`python Tools/osint.py`)

| Flag | Default | Description |
|------|---------|-------------|
| `--seed VALUE` | *(required)* | Seed (domain, host, IP or URL). Repeatable |
| `--chain NAME` | `recon-basic` | Built-in chain name or path to a `.json` chain |
| `--out-dir DIR` | `Dump` | Base folder; the run goes in `DIR/osint/<target>/<date>_<time>_<chain>[_<label>]/` |
| `--label NAME` | none | Name added to the run folder (client, ticket…) |
| `--crtsh-max N` | `300` | Max subdomains kept from crt.sh per domain (`0` = no limit) |
| `--db PATH` | none | Legacy: explicit SQLite path, no run folder; other files named after it |
| `--threads N` | `2` | Worker threads |
| `--timeout S` | `15` | Request timeout in seconds |
| `--max-nodes N` | `2000` | Node cap |
| `--html PATH` | `report.html` in the run folder | Extra copy of the HTML report |
| `--export LIST` | none | `csv`, `json`, `graphml`, `txt` |

---

## Examples

```bash
# Dorks + OSINT on every host found (level 2), one tabbed report
python dorkeye.py -d "site:example.com" --osint -o example.html

# Quick registry/CT-only pass on saved results
python dorkeye.py -f Dump/results.json --osint=1 -o results.html

# Full pass with exports, separate database for this target
python dorkeye.py -d dorks.txt --osint=3 --osint-db Dump/target.sqlite --osint-export csv,graphml -o target.html

# OSINT only, no dork search
python dorkeye.py --osint-seed example.com --osint-seed 203.0.113.10

# Dorks + OSINT, with an extra seed that the dorks may not find
python dorkeye.py -d "site:example.com" --osint --osint-seed 203.0.113.10 -o example.html

# Single URL: OSINT only, or OSINT + SQLi/XSS test
python dorkeye.py -u "https://example.com/page.php?id=1" --osint
python dorkeye.py -u "https://example.com/page.php?id=1" --osint --sqli --xss -o test.json

# Standalone module
python Tools/osint.py --seed example.com --chain recon-ip --export csv
```

---

> Use OSINT only on domains you own or are authorized to assess.
