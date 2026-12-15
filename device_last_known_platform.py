#!/usr/bin/env python3
"""
device_last_known_platform.py

Takes the results.csv written by connectivity_log_search.py and, for every
device in it, finds the MOST RECENT processed snapshot in which that device
was SUCCESSFULLY COLLECTED, then reports its vendor, model, OS family and OS
version from that snapshot - even if that snapshot is a year or two old.

Walks the processed snapshots newest first and stops as soon as every device
has been found (or the snapshots run out / reach OLDEST_SNAPSHOT_DATE).

Each output row keeps the columns that matter from results.csv (group,
string_found, configured/discovered type, current collection error), so the
OS versions of devices that hit the search string can be compared with those
that did not.

READ ONLY. The script only issues GET requests. Nothing is changed.

Standard library only (Python 3.8+). Works on Windows, macOS and Linux.
Nothing environment-specific is stored in this file; it is safe to publish.


ENDPOINTS (all in the published Forward OpenAPI spec)
-----------------------------------------------------
  GET  /api/networks/{networkId}/snapshots?state=PROCESSED
       -> {"snapshots": [{"id", "createdAt", "state", ...}]}
          archived snapshots are not included (they cannot be queried
          without restoring them first)
  GET  /api/networks/{networkId}/devices?snapshotId={id}&collectionError=
          &skip=N&limit=M
       -> [{"name", "vendor", "model", "platform", "osVersion", "type", ...}]
          "collectionError=" (empty) returns only devices whose collection
          SUCCEEDED in that snapshot, so data backfilled from an earlier
          snapshot after a failed collection is never used.

"platform" in the REST API is the same field as device.platform.os in NQE,
spelled differently (REST: cisco_ios_xe, NQE: OS.IOS_XE).


CREDENTIALS
-----------
Same as connectivity_log_search.py. You need a Forward API token (Forward
UI: Settings -> API Tokens). The script reads it from environment variables:

    FWD_ACCESS_KEY    API token access key          (required)
    FWD_SECRET_KEY    API token secret key          (required)
    FWD_NETWORK_ID    network id                    (or set NETWORK_ID below)
    FWD_BASE_URL      e.g. https://fwd.app          (optional, default below)
    FWD_CA_BUNDLE     path to a PEM CA bundle       (optional, see TLS below)

API_ACCESS_KEY / API_SECRET_KEY are accepted as alternate names. If anything
is not set, the script prompts for it (the secret is not echoed).

--- Windows PowerShell: current window only (simplest) -----------------------

    $env:FWD_ACCESS_KEY = Read-Host -Prompt "Forward access key"
    $cred = Get-Credential -UserName "forward" -Message "Forward secret key"
    $env:FWD_SECRET_KEY = $cred.GetNetworkCredential().Password
    $env:FWD_NETWORK_ID = "123456"
    $env:FWD_BASE_URL   = "https://fwd.app"      # only if not fwd.app
    python .\\device_last_known_platform.py

To clear the secret early:  Remove-Item Env:FWD_SECRET_KEY
For the encrypted, reuse-across-sessions method see the CREDENTIALS section
of copy_device_tags_between_snapshots.py.

--- macOS / Linux (bash or zsh) ------------------------------------------------

    read -rs -p "access key: " FWD_ACCESS_KEY && export FWD_ACCESS_KEY; echo
    read -rs -p "secret key: " FWD_SECRET_KEY && export FWD_SECRET_KEY; echo
    export FWD_NETWORK_ID=123456
    python3 device_last_known_platform.py


TLS AND PROXIES
---------------
* "CERTIFICATE_VERIFY_FAILED": point FWD_CA_BUNDLE at your organisation's root
  CA (PEM file). VERIFY_TLS = False below also works but disables
  verification.
* Proxies: Python honours the HTTPS_PROXY environment variable automatically.


RUN TIME AND RESUMING
---------------------
Each snapshot costs one device-list read (a few pages for ~11K devices).
Devices still collected today are found in the first snapshot; the run only
goes deep for devices that have not collected successfully for a long time.
Devices that NEVER collected successfully in any retained snapshot force a
walk through every snapshot - use OLDEST_SNAPSHOT_DATE or MAX_SNAPSHOTS to
bound that.

Progress is saved after every snapshot to progress.json in the output base
folder. If a run is interrupted, run the script again with the same input and
settings and it carries on where it stopped (snapshots that errored are tried
again). progress.json is deleted when a run finishes. Delete it by hand to
start an interrupted run over.


INPUT
-----
RESULTS_CSV: the results.csv from connectivity_log_search.py. "" = the newest
one in connectivity_log_search_output next to this script. A full path also
works (use a raw string on Windows, e.g. r"C:\\path\\results.csv").

INCLUDE_ROWS picks which rows of it to use:
  "all"        every row (failed + control group)  -- best for comparison
  "failed"     only FAILED_COLLECTION rows
  "hits"       only rows where string_found = YES


OUTPUT (folder next to this script, timestamped)
------------------------------------------------
  device_platforms.csv  one row per device:
                          device_name, source_name, group, string_found,
                          current_collection_errors, configured_type,
                          discovered_type, found (YES/NO), snapshot_id,
                          snapshot_created_at, snapshot_age_days, vendor,
                          model, os, os_version, device_type
  summary.txt           OS / OS version counts, split by string_found
  snapshot_errors.csv   snapshots that could not be read (skipped)


USAGE
-----
1. Run connectivity_log_search.py first.
2. Set the credentials (above).
3. Edit the CONFIG block if needed.
4. Run:  python device_last_known_platform.py      (Windows)
         python3 device_last_known_platform.py     (macOS / Linux)
"""

import base64
import csv
import getpass
import glob
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# =============================================================================
# CONFIG -- edit these values. Credentials come from environment variables.
# =============================================================================
DEFAULT_BASE_URL = "https://fwd.app"   # used when FWD_BASE_URL is not set
NETWORK_ID = ""                        # used when FWD_NETWORK_ID is not set

RESULTS_CSV = ""                       # "" = newest connectivity_log_search
                                       # results.csv next to this script
INCLUDE_ROWS = "all"                   # "all", "failed" or "hits"

OLDEST_SNAPSHOT_DATE = ""              # e.g. "2024-01-01"; "" = no limit
MAX_SNAPSHOTS = 0                      # stop after this many; 0 = no limit

DEVICE_PAGE_SIZE = 5000                # device-list page size
MAX_RETRIES = 3                        # retries on HTTP 429 / 5xx / timeouts
VERIFY_TLS = True                      # False only as a last resort
TIMEOUT_SECONDS = 300

# "" = a folder next to this script named device_last_known_platform_output
OUTPUT_DIR = ""
# =============================================================================

HERE = os.path.dirname(os.path.abspath(__file__))
RETRY_CODES = (429, 500, 502, 503, 504)


# -----------------------------------------------------------------------------
# Credentials and HTTP  (same as connectivity_log_search.py)
# -----------------------------------------------------------------------------

def env_first(*names):
    for n in names:
        v = os.environ.get(n, "").strip()
        if v:
            return v
    return ""


def load_settings():
    base_url = env_first("FWD_BASE_URL") or DEFAULT_BASE_URL
    access = env_first("FWD_ACCESS_KEY", "API_ACCESS_KEY")
    secret = env_first("FWD_SECRET_KEY", "API_SECRET_KEY")
    network = env_first("FWD_NETWORK_ID") or NETWORK_ID.strip()

    missing = [n for n, v in (("FWD_ACCESS_KEY", access),
                              ("FWD_SECRET_KEY", secret),
                              ("FWD_NETWORK_ID", network)) if not v]
    if missing:
        if not sys.stdin.isatty():
            sys.exit(f"Not set: {', '.join(missing)}. "
                     "See the CREDENTIALS section at the top of this file.")
        print(f"Not set: {', '.join(missing)}; prompting "
              "(see the top of this file to set them once).")
        if not access:
            access = input("Forward access key: ").strip()
        if not secret:
            secret = getpass.getpass("Forward secret key: ").strip()
        if not network:
            network = input("Forward network id: ").strip()
    if not access or not secret or not network:
        sys.exit("Missing credentials or network id.")
    return base_url.rstrip("/"), access, secret, network


def make_ssl_context():
    ctx = ssl.create_default_context()
    ca_bundle = env_first("FWD_CA_BUNDLE")
    if ca_bundle:
        if not os.path.isfile(ca_bundle):
            sys.exit(f"FWD_CA_BUNDLE points to a missing file: {ca_bundle}")
        ctx.load_verify_locations(cafile=ca_bundle)
    if not VERIFY_TLS:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Client:
    def __init__(self, base_url, access, secret):
        self.base_url = base_url
        token = base64.b64encode(f"{access}:{secret}".encode()).decode()
        self.auth = "Basic " + token
        self.ctx = make_ssl_context()

    def _send_once(self, path, params):
        """Return (data, error_string, http_status). data or error is None."""
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", self.auth)
        req.add_header("Accept", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS,
                                        context=self.ctx) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return (json.loads(raw) if raw.strip() else {}), None, resp.status
        except urllib.error.HTTPError as e:
            hint = {400: "bad request",
                    401: "auth failed - check the API keys",
                    403: "no permission on this network",
                    404: "not found",
                    409: "snapshot is still processing"}.get(e.code, "")
            detail = " ".join(e.read().decode("utf-8", "replace").split())[:500]
            return None, (f"HTTP {e.code}{' (' + hint + ')' if hint else ''}"
                          f"{': ' + detail if detail else ''}"), e.code
        except urllib.error.URLError as e:
            reason = str(e.reason)
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                reason += " (set FWD_CA_BUNDLE - see TLS AND PROXIES)"
            return None, f"connection error: {reason}", 0
        except (json.JSONDecodeError, TimeoutError, OSError) as e:
            return None, f"request failed: {e}", 0

    def get(self, path, params=None):
        """GET with retries on 429 / 5xx / connection errors."""
        for attempt in range(MAX_RETRIES + 1):
            data, err, status = self._send_once(path, params)
            if err is None or (status not in RETRY_CODES and status != 0):
                break
            if attempt < MAX_RETRIES:
                time.sleep(2 ** (attempt + 1))
        if status in (401, 403):
            sys.exit(f"Stopping: {err}")
        return data, err, status


def must(result, what):
    data, err, _ = result
    if err:
        sys.exit(f"Could not {what}: {err}")
    return data


# -----------------------------------------------------------------------------
# Input
# -----------------------------------------------------------------------------

def resolve_results_csv():
    if RESULTS_CSV:
        p = os.path.expanduser(RESULTS_CSV)
        if not os.path.isabs(p):
            p = os.path.join(HERE, p)
        if not os.path.isfile(p):
            sys.exit(f"RESULTS_CSV not found: {p}")
        return p
    pattern = os.path.join(HERE, "connectivity_log_search_output",
                           "log_search_*", "results.csv")
    found = sorted(glob.glob(pattern))
    if not found:
        sys.exit("No results.csv found under connectivity_log_search_output "
                 "next to this script. Run connectivity_log_search.py first, "
                 "or set RESULTS_CSV.")
    return found[-1]          # folder names are timestamps: last = newest


def read_devices(path):
    """lowercase device name -> carried-over columns from results.csv."""
    mode = INCLUDE_ROWS.strip().lower()
    if mode not in ("all", "failed", "hits"):
        sys.exit('INCLUDE_ROWS must be "all", "failed" or "hits".')
    devices = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            if mode == "failed" and r.get("group") != "FAILED_COLLECTION":
                continue
            if mode == "hits" and r.get("string_found") != "YES":
                continue
            for name in (r.get("device_names") or "").split(";"):
                name = name.strip().lstrip("'")
                if not name:
                    continue
                prev = devices.get(name.lower())
                # A source can appear once per log type; keep any YES.
                if prev and prev["string_found"] == "YES":
                    continue
                devices[name.lower()] = {
                    "device_name": name,
                    "source_name": r.get("source_name", ""),
                    "group": r.get("group", ""),
                    "string_found": r.get("string_found", ""),
                    "current_collection_errors": r.get("collection_errors", ""),
                    "configured_type": r.get("configured_type", ""),
                    "discovered_type": r.get("discovered_type", ""),
                }
    if not devices:
        sys.exit(f"No devices selected from {path} (INCLUDE_ROWS = {INCLUDE_ROWS}).")
    return devices


# -----------------------------------------------------------------------------
# Snapshots
# -----------------------------------------------------------------------------

def parse_time(text):
    """'2026-12-15T15:28:35.471843327Z' -> aware datetime (None if unparsable)."""
    try:
        return datetime.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S") \
            .replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def processed_snapshots(client, network):
    res = must(client.get(f"/api/networks/{network}/snapshots",
                          {"state": "PROCESSED"}),
               "list snapshots")
    snaps = [s for s in res.get("snapshots") or [] if s.get("id")]
    snaps.sort(key=lambda s: s.get("createdAt") or "", reverse=True)
    if OLDEST_SNAPSHOT_DATE:
        snaps = [s for s in snaps
                 if (s.get("createdAt") or "")[:10] >= OLDEST_SNAPSHOT_DATE]
    if MAX_SNAPSHOTS:
        snaps = snaps[:MAX_SNAPSHOTS]
    return snaps


def collected_devices(client, network, snap_id):
    """All devices successfully collected in the snapshot, or (None, error)."""
    out, skip = [], 0
    while True:
        page, err, _ = client.get(f"/api/networks/{network}/devices",
                                  {"snapshotId": snap_id, "collectionError": "",
                                   "skip": skip, "limit": DEVICE_PAGE_SIZE})
        if err:
            return None, err
        if not isinstance(page, list) or not page:
            break
        out.extend(page)
        if len(page) < DEVICE_PAGE_SIZE:
            break
        skip += len(page)
    return out, None


# -----------------------------------------------------------------------------
# Progress (resume after an interruption)
# -----------------------------------------------------------------------------

def progress_key(network, results_path):
    return {"network": network, "results_csv": os.path.abspath(results_path),
            "include_rows": INCLUDE_ROWS, "oldest": OLDEST_SNAPSHOT_DATE,
            "max_snapshots": MAX_SNAPSHOTS}


def load_progress(path, key):
    if not os.path.isfile(path):
        return {}, set()
    try:
        with open(path, encoding="utf-8") as fh:
            p = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}, set()
    if p.get("key") != key:
        print("  progress.json is from a different input or settings; "
              "starting over.")
        return {}, set()
    return p.get("found", {}), set(p.get("scanned", []))


def save_progress(path, key, found, scanned):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"key": key, "found": found, "scanned": sorted(scanned)}, fh)
    os.replace(tmp, path)


# -----------------------------------------------------------------------------
# Output
# -----------------------------------------------------------------------------

COLUMNS = ["device_name", "source_name", "group", "string_found",
           "current_collection_errors", "configured_type", "discovered_type",
           "found", "snapshot_id", "snapshot_created_at", "snapshot_age_days",
           "vendor", "model", "os", "os_version", "device_type"]


def write_csv(path, cols, rows):
    # utf-8-sig so Excel on Windows opens non-ASCII names correctly
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            out = dict(r)
            for c in cols:
                if isinstance(out.get(c), str) and out[c][:1] in ("=", "+", "-", "@"):
                    out[c] = "'" + out[c]
            w.writerow(out)


def tally(rows, *fields):
    counts = {}
    for r in rows:
        key = " / ".join((r.get(f) or "(blank)") for f in fields)
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts.items(), key=lambda x: (-x[1], x[0]))


def build_summary(rows, header):
    lines = list(header)
    found = [r for r in rows if r["found"] == "YES"]
    lines.append("")
    lines.append(f"  devices                    {len(rows)}")
    lines.append(f"  found in a snapshot        {len(found)}")
    lines.append(f"  never collected (in range) {len(rows) - len(found)}")
    for label, subset in (("string_found = YES", "YES"),
                          ("string_found = NO", "NO"),
                          ("no log (string_found blank)", "")):
        g = [r for r in found if (r.get("string_found") or "") == subset]
        if not g:
            continue
        lines.append("")
        lines.append(f"  {label}: {len(g)} device(s) with platform data")
        lines.append("    by os:")
        for value, n in tally(g, "os"):
            lines.append(f"      {value:<50} {n}")
        lines.append("    by os / os_version:")
        for value, n in tally(g, "os", "os_version"):
            lines.append(f"      {value:<50} {n}")
    return lines


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

def main():
    base_url, access, secret, network = load_settings()
    client = Client(base_url, access, secret)

    results_path = resolve_results_csv()
    wanted = read_devices(results_path)

    base_dir = OUTPUT_DIR or os.path.join(HERE, "device_last_known_platform_output")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(base_dir, f"platforms_{stamp}")
    os.makedirs(out_dir, exist_ok=True)
    progress_path = os.path.join(base_dir, "progress.json")
    key = progress_key(network, results_path)

    header = [
        "",
        "  device_last_known_platform.py -- read only",
        f"  network   {network} @ {base_url}",
        f"  input     {results_path}",
        f"            {len(wanted)} device(s), INCLUDE_ROWS = {INCLUDE_ROWS}",
        f"  output    {out_dir}",
    ]
    print("\n".join(header))

    snaps = processed_snapshots(client, network)
    print(f"\n  {len(snaps)} processed snapshot(s) in range "
          f"(newest {snaps[0].get('createdAt', '?')[:10] if snaps else '-'}, "
          f"oldest {snaps[-1].get('createdAt', '?')[:10] if snaps else '-'})")

    found, scanned = load_progress(progress_path, key)
    errors = []
    if scanned:
        print(f"  resuming: {len(scanned)} snapshot(s) already read, "
              f"{len(found)} device(s) already found")

    now = datetime.now(timezone.utc)
    for i, s in enumerate(snaps, 1):
        remaining = [k for k in wanted if k not in found]
        if not remaining:
            break
        sid = str(s["id"])
        if sid in scanned:
            continue
        created = s.get("createdAt", "")
        devices, err = collected_devices(client, network, sid)
        if err:
            errors.append({"snapshot_id": sid, "snapshot_created_at": created,
                           "error": err})
            print(f"    [{i}/{len(snaps)}] {sid} {created[:10]}  SKIPPED: {err[:120]}")
            continue          # not marked as read: retried if the run is resumed
        else:
            by_name = {d["name"].lower(): d for d in devices if d.get("name")}
            created_dt = parse_time(created)
            age = (now - created_dt).days if created_dt else ""
            new = 0
            for k in remaining:
                d = by_name.get(k)
                if not d:
                    continue
                found[k] = {"snapshot_id": sid, "snapshot_created_at": created,
                            "snapshot_age_days": age,
                            "vendor": d.get("vendor", ""),
                            "model": d.get("model", ""),
                            "os": d.get("platform", ""),
                            "os_version": d.get("osVersion", ""),
                            "device_type": d.get("type", "")}
                new += 1
            print(f"    [{i}/{len(snaps)}] {sid} {created[:10]}  "
                  f"+{new} found, {len(remaining) - new} still to find")
        scanned.add(sid)
        save_progress(progress_path, key, found, scanned)

    rows = []
    for k, info in sorted(wanted.items()):
        row = dict(info)
        hit = found.get(k)
        row["found"] = "YES" if hit else "NO"
        if hit:
            row.update(hit)
        rows.append(row)

    csv_path = os.path.join(out_dir, "device_platforms.csv")
    write_csv(csv_path, COLUMNS, rows)
    if errors:
        write_csv(os.path.join(out_dir, "snapshot_errors.csv"),
                  ["snapshot_id", "snapshot_created_at", "error"], errors)
    summary = build_summary(rows, header)
    with open(os.path.join(out_dir, "summary.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(summary) + "\n")
    print("\n".join(summary[len(header):]))
    if errors:
        print(f"\n  {len(errors)} snapshot(s) could not be read; "
              "see snapshot_errors.csv")
    # Finished: clear progress so the next run reads the newest snapshots.
    if os.path.isfile(progress_path):
        os.remove(progress_path)
    print(f"\n  Review: {csv_path}\n")


if __name__ == "__main__":
    main()
