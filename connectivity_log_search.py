#!/usr/bin/env python3
"""
connectivity_log_search.py

For every device that FAILED COLLECTION in a snapshot, fetch the device's most
recent connectivity-test log and report whether it contains SEARCH_TEXT
(default: the SSH "expected packet type 61, got 50" protocol error).

Each row also shows the device's configured type ("auto" if not set), the type
the connectivity test discovered, the collection error, and the last test
result, so a hit can be judged in context.

CONTROL GROUP. The same search is run on a random sample of devices that
collected SUCCESSFULLY (CONTROL_SAMPLE_SIZE). In lab testing this message was
seen in a connectivity test that PASSED: it is logged by the SSH reachability
probe in the CONNECTION phase, and the test went on to authenticate fine. If
the string shows up about as often in the control group, it is probably not
the cause of the failures.

READ ONLY. The script only issues GET requests. Nothing is changed.

Standard library only (Python 3.8+). Works on Windows, macOS and Linux.
Nothing environment-specific is stored in this file; it is safe to publish.


ENDPOINTS
---------
Published (in the Forward OpenAPI spec):
  GET  /api/networks/{networkId}/snapshots/latestProcessed
       -> {"id", ...}                           when SNAPSHOT_ID = "latest"
  GET  /api/networks/{networkId}/devices?snapshotId={id}&collectionError=*
       -> [{"name", "sourceName"?, "type", "platform", "collectionError"}]
          devices whose collection failed (collectionError= gives successes)
  GET  /api/networks/{networkId}/classic-devices?with=testResult
       -> {"devices": [{"name", "type"?, "testResult"?: {"error"?,
          "errorPhase"?, "discoveredType"?, "endTime", ...}}]}
          "type" is absent when the device is set to auto-detect.

NOT published (the endpoint the UI uses for "View log"):
  GET  /api/networks/{networkId}/logs/completed/{sourceName}
       ?operationType=PHASED_CONNECTIVITY_TEST
       -> plain text (the log lines; no Content-Type header). Accepts API
          token Basic auth. Returns the most recent completed test. Being
          unpublished, it may change without notice.


CREDENTIALS
-----------
You need a Forward API token (Forward UI: Settings -> API Tokens). It has an
access key and a secret key. The script reads them from environment variables:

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
    python .\\connectivity_log_search.py

The values disappear when the window closes. To clear the secret early:
Remove-Item Env:FWD_SECRET_KEY

--- Windows PowerShell: reuse across sessions (encrypted at rest) -------------

Once: save both keys encrypted with DPAPI. Only your Windows account on this
machine can decrypt the files.

    Read-Host -AsSecureString -Prompt "Forward access key" |
        ConvertFrom-SecureString | Set-Content "$HOME\\.fwd_access_key"
    Read-Host -AsSecureString -Prompt "Forward secret key" |
        ConvertFrom-SecureString | Set-Content "$HOME\\.fwd_secret_key"

Each session (or add these lines to your profile: notepad $PROFILE):

    $a = Get-Content "$HOME\\.fwd_access_key" | ConvertTo-SecureString
    $s = Get-Content "$HOME\\.fwd_secret_key" | ConvertTo-SecureString
    $env:FWD_ACCESS_KEY = [System.Net.NetworkCredential]::new("", $a).Password
    $env:FWD_SECRET_KEY = [System.Net.NetworkCredential]::new("", $s).Password

Avoid  setx FWD_SECRET_KEY ...  -- setx stores the value in plain text.

--- macOS / Linux (bash or zsh) ------------------------------------------------

    read -rs -p "access key: " FWD_ACCESS_KEY && export FWD_ACCESS_KEY; echo
    read -rs -p "secret key: " FWD_SECRET_KEY && export FWD_SECRET_KEY; echo
    export FWD_NETWORK_ID=123456
    python3 connectivity_log_search.py


TLS AND PROXIES
---------------
* Corporate networks that inspect TLS often cause "CERTIFICATE_VERIFY_FAILED".
  Fix it properly by pointing FWD_CA_BUNDLE at your organisation's root CA
  (PEM file). VERIFY_TLS = False below also works but disables verification.
* Proxies: Python honours the HTTPS_PROXY environment variable automatically.


RUN TIME
--------
One log request per failed collection source (virtual contexts that share a
source are fetched once), plus CONTROL_SAMPLE_SIZE more. About 1,000 sources
takes roughly 10-20 minutes. Use MAX_SOURCES for a quick trial run first.


OUTPUT (folder next to this script, timestamped)
------------------------------------------------
  results.csv     one row per collection source (and operation type):
                    group              FAILED_COLLECTION or CONTROL_COLLECTED
                    source_name        name used for the log lookup
                    device_names       device(s) collected from that source
                    collection_errors  e.g. AUTHENTICATION_FAILED
                    platforms          e.g. cisco_ios_xe
                    configured_type    classic device type, or "auto"
                    discovered_type    type found by the last connectivity test
                    test_result        PASSED / FAILED / NOT_TESTED /
                                       NOT_A_CLASSIC_DEVICE
                    test_error, test_error_phase, test_end_time
                    log_status         FOUND / NO_LOG / ERROR / SKIPPED
                    log_task_result    last word of the "ConnectivityTask ..."
                                       line, e.g. succeeded / failed
                    log_start          first timestamp in the log
                    string_found       YES / NO (blank if no log)
                    match_count, match_phase (test phase of the first match),
                    first_match_line
  summary.txt     the counts printed at the end of the run
  logs\\          full logs that contain the string (SAVE_MATCHING_LOGS)

NOTE: the log is the device's MOST RECENT connectivity test, which may be
newer or older than the snapshot's collection. Compare test_end_time with
the snapshot time when it matters.


USAGE
-----
1. Set the credentials (above).
2. Edit the CONFIG block if needed (defaults: latest processed snapshot).
3. Optional: set MAX_SOURCES = 20 for a quick trial.
4. Run:  python connectivity_log_search.py      (Windows)
         python3 connectivity_log_search.py     (macOS / Linux)
"""

import base64
import csv
import getpass
import json
import os
import random
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# =============================================================================
# CONFIG -- edit these values. Credentials come from environment variables.
# =============================================================================
DEFAULT_BASE_URL = "https://fwd.app"   # used when FWD_BASE_URL is not set
NETWORK_ID = ""                        # used when FWD_NETWORK_ID is not set

SNAPSHOT_ID = "latest"                 # snapshot id, or "latest" processed

SEARCH_TEXT = "expected packet type 61, got 50"   # case-insensitive substring
LOG_OPERATION_TYPES = ["PHASED_CONNECTIVITY_TEST"]  # log type(s) to search

CONTROL_SAMPLE_SIZE = 50               # successfully collected sources to also
                                       # check; 0 = no control group
MAX_SOURCES = 0                        # cap failed sources checked; 0 = all
SAVE_MATCHING_LOGS = True              # save full logs that contain the string

REQUEST_DELAY_SECONDS = 0.1            # pause between log requests
MAX_RETRIES = 3                        # retries on HTTP 429 / 5xx / timeouts
DEVICE_PAGE_SIZE = 5000                # device-list page size
VERIFY_TLS = True                      # False only as a last resort
TIMEOUT_SECONDS = 120

# "" = a folder next to this script named connectivity_log_search_output
OUTPUT_DIR = ""
# =============================================================================

HERE = os.path.dirname(os.path.abspath(__file__))
TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) Z")
PHASE_RE = re.compile(r"Connectivity Test Phase (\w+) starting")
TASK_RE = re.compile(r"ConnectivityTask \S+ (\w+)\s*$")
RETRY_CODES = (429, 500, 502, 503, 504)


# -----------------------------------------------------------------------------
# Credentials and HTTP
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

    def _send_once(self, path, params, as_text):
        """Return (data, error_string, http_status). data or error is None."""
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", self.auth)
        if not as_text:
            req.add_header("Accept", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS,
                                        context=self.ctx) as resp:
                raw = resp.read().decode("utf-8", "replace")
                if as_text:
                    return raw, None, resp.status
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

    def get(self, path, params=None, as_text=False):
        """GET with retries on 429 / 5xx / connection errors."""
        for attempt in range(MAX_RETRIES + 1):
            data, err, status = self._send_once(path, params, as_text)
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
# Fetching
# -----------------------------------------------------------------------------

def devices_page_loop(client, network, snap_id, extra):
    out, skip = [], 0
    while True:
        params = {"snapshotId": snap_id, "skip": skip, "limit": DEVICE_PAGE_SIZE}
        params.update(extra)
        page = must(client.get(f"/api/networks/{network}/devices", params),
                    f"list devices in snapshot {snap_id}")
        if not isinstance(page, list) or not page:
            break
        out.extend(page)
        if len(page) < DEVICE_PAGE_SIZE:
            break
        skip += len(page)
    return out


def group_by_source(devices):
    """lowercase source -> {source_name, device_names, errors, platforms, types}."""
    sources = {}
    for d in devices:
        name = d.get("name") or ""
        src = d.get("sourceName") or name
        if not src:
            continue
        s = sources.setdefault(src.lower(), {
            "source_name": src, "device_names": [], "collection_errors": set(),
            "platforms": set(), "device_types": set()})
        s["device_names"].append(name)
        for key, field in (("collectionError", "collection_errors"),
                           ("platform", "platforms"), ("type", "device_types")):
            if d.get(key):
                s[field].add(str(d[key]))
    return sources


def classic_devices(client, network):
    """lowercase name -> classic device record (with testResult)."""
    res = must(client.get(f"/api/networks/{network}/classic-devices",
                          {"with": "testResult"}),
               "read classic devices")
    return {d["name"].lower(): d for d in res.get("devices") or [] if d.get("name")}


def fetch_log(client, network, source_name, op_type):
    path = (f"/api/networks/{network}/logs/completed/"
            f"{urllib.parse.quote(source_name, safe='')}")
    return client.get(path, {"operationType": op_type}, as_text=True)


# -----------------------------------------------------------------------------
# Analysis (no API calls)
# -----------------------------------------------------------------------------

def scan_log(text):
    needle = SEARCH_TEXT.lower()
    matches, match_phase, phase = [], "", ""
    log_start, task_result = "", ""
    for line in text.splitlines():
        if not log_start:
            m = TIMESTAMP_RE.match(line)
            if m:
                log_start = m.group(1)
        m = PHASE_RE.search(line)
        if m:
            phase = m.group(1)
        m = TASK_RE.search(line)
        if m:
            task_result = m.group(1)
        if needle in line.lower():
            if not matches:
                match_phase = phase
            matches.append(line.strip())
    return {
        "log_start": log_start,
        "log_task_result": task_result,
        "string_found": "YES" if matches else "NO",
        "match_count": len(matches),
        "match_phase": match_phase,
        "first_match_line": matches[0][:400] if matches else "",
    }


def classic_fields(cd):
    if cd is None:
        return {"configured_type": "", "discovered_type": "",
                "test_result": "NOT_A_CLASSIC_DEVICE", "test_error": "",
                "test_error_phase": "", "test_end_time": ""}
    tr = cd.get("testResult")
    if not tr:
        result = "NOT_TESTED"
    elif tr.get("error"):
        result = "FAILED"
    else:
        result = "PASSED"
    tr = tr or {}
    return {"configured_type": cd.get("type") or "auto",
            "discovered_type": tr.get("discoveredType", ""),
            "test_result": result,
            "test_error": tr.get("error", ""),
            "test_error_phase": tr.get("errorPhase", ""),
            "test_end_time": tr.get("endTime", "")}


# -----------------------------------------------------------------------------
# Output
# -----------------------------------------------------------------------------

COLUMNS = ["group", "source_name", "device_names", "collection_errors",
           "platforms", "device_types", "configured_type", "discovered_type",
           "test_result", "test_error", "test_error_phase", "test_end_time",
           "operation_type", "log_status", "log_task_result", "log_start",
           "string_found", "match_count", "match_phase", "first_match_line",
           "detail"]


def write_csv(path, rows):
    # utf-8-sig so Excel on Windows opens non-ASCII names correctly
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            out = dict(r)
            for c in COLUMNS:
                v = out.get(c)
                if isinstance(v, (list, set)):
                    out[c] = "; ".join(sorted(v, key=str.lower))
                # keep spreadsheets from treating text as a formula
                if isinstance(out.get(c), str) and out[c][:1] in ("=", "+", "-", "@"):
                    out[c] = "'" + out[c]
            w.writerow(out)


def safe_filename(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:150] or "device"


def tally(rows, field):
    counts = {}
    for r in rows:
        v = r.get(field)
        if isinstance(v, (list, set)):
            v = "; ".join(sorted(v, key=str.lower))
        v = v or "(blank)"
        counts[v] = counts.get(v, 0) + 1
    return sorted(counts.items(), key=lambda x: (-x[1], x[0]))


def build_summary(rows, header_lines):
    lines = list(header_lines)
    for group in ("FAILED_COLLECTION", "CONTROL_COLLECTED"):
        g = [r for r in rows if r["group"] == group]
        if not g:
            continue
        with_log = [r for r in g if r["log_status"] == "FOUND"]
        hits = [r for r in with_log if r["string_found"] == "YES"]
        pct = f" ({100 * len(hits) / len(with_log):.1f}%)" if with_log else ""
        lines.append("")
        lines.append(f"  {group}")
        lines.append(f"    source/log rows          {len(g)}")
        for status, n in tally(g, "log_status"):
            lines.append(f"      log {status:<20} {n}")
        lines.append(f"    string found             {len(hits)} of "
                     f"{len(with_log)} logs{pct}")
        if hits:
            for field, label in (("configured_type", "by configured type"),
                                 ("discovered_type", "by discovered type"),
                                 ("collection_errors", "by collection error"),
                                 ("test_result", "by last test result"),
                                 ("match_phase", "by test phase of match")):
                if group == "CONTROL_COLLECTED" and field == "collection_errors":
                    continue
                lines.append(f"    {label}:")
                for value, n in tally(hits, field):
                    lines.append(f"      {value:<38} {n}")
    return lines


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

def check_sources(client, network, group, sources, classic, out_rows, log_dir):
    total = len(sources)
    for i, s in enumerate(sources, 1):
        cd = classic.get(s["source_name"].lower())
        base = {"group": group, "source_name": s["source_name"],
                "device_names": s["device_names"],
                "collection_errors": s["collection_errors"],
                "platforms": s["platforms"], "device_types": s["device_types"]}
        base.update(classic_fields(cd))
        for op in LOG_OPERATION_TYPES:
            row = dict(base, operation_type=op)
            if cd is None:
                row["log_status"] = "SKIPPED"
                row["detail"] = "not a classic device (no connectivity test)"
                out_rows.append(row)
                continue
            text, err, status = fetch_log(client, network, s["source_name"], op)
            if REQUEST_DELAY_SECONDS:
                time.sleep(REQUEST_DELAY_SECONDS)
            if err:
                row["log_status"] = "NO_LOG" if status == 404 else "ERROR"
                row["detail"] = err
            elif not text.strip():
                row["log_status"] = "NO_LOG"
                row["detail"] = "empty log"
            else:
                row["log_status"] = "FOUND"
                row.update(scan_log(text))
                if row["string_found"] == "YES" and SAVE_MATCHING_LOGS:
                    fname = f"{safe_filename(s['source_name'])}__{op}.log"
                    with open(os.path.join(log_dir, fname), "w",
                              encoding="utf-8") as fh:
                        fh.write(text)
            out_rows.append(row)
        if i % 25 == 0 or i == total:
            hits = sum(1 for r in out_rows
                       if r["group"] == group and r.get("string_found") == "YES")
            print(f"    {group}: {i}/{total} sources checked, {hits} hit(s)")


def main():
    if not SEARCH_TEXT.strip():
        sys.exit("Set SEARCH_TEXT in the CONFIG block.")
    if not LOG_OPERATION_TYPES:
        sys.exit("Set LOG_OPERATION_TYPES in the CONFIG block.")

    base_url, access, secret, network = load_settings()
    client = Client(base_url, access, secret)

    snap_id = SNAPSHOT_ID.strip()
    is_latest = snap_id.lower() in ("", "latest")
    if is_latest:
        snap = must(client.get(
            f"/api/networks/{network}/snapshots/latestProcessed"),
            "find the latest processed snapshot")
        snap_id = str(snap["id"])

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(
        OUTPUT_DIR or os.path.join(HERE, "connectivity_log_search_output"),
        f"log_search_{stamp}")
    log_dir = os.path.join(out_dir, "logs")
    os.makedirs(log_dir if SAVE_MATCHING_LOGS else out_dir, exist_ok=True)

    header = [
        "",
        "  connectivity_log_search.py -- read only",
        f"  network   {network} @ {base_url}",
        f"  snapshot  {snap_id}" + ("  (latest processed)" if is_latest else ""),
        f"  search    \"{SEARCH_TEXT}\" in {', '.join(LOG_OPERATION_TYPES)} logs",
        f"  output    {out_dir}",
    ]
    print("\n".join(header))

    print("\n  reading devices that failed collection ...")
    failed_devices = devices_page_loop(client, network, snap_id,
                                       {"collectionError": "*"})
    failed = group_by_source(failed_devices)
    print(f"    {len(failed_devices)} device(s) from {len(failed)} source(s)")

    print("  reading classic devices and last test results ...")
    classic = classic_devices(client, network)
    print(f"    {len(classic)} classic device(s)")

    failed_list = sorted(failed.values(), key=lambda s: s["source_name"].lower())
    if MAX_SOURCES and len(failed_list) > MAX_SOURCES:
        print(f"    MAX_SOURCES = {MAX_SOURCES}: checking only the first "
              f"{MAX_SOURCES} source(s)")
        failed_list = failed_list[:MAX_SOURCES]

    control_list = []
    if CONTROL_SAMPLE_SIZE:
        print("  picking the control group (collected successfully) ...")
        params = {"snapshotId": snap_id, "collectionError": "", "limit": 2000}
        ok_devices = must(client.get(f"/api/networks/{network}/devices", params),
                          "list successfully collected devices")
        ok = group_by_source(ok_devices if isinstance(ok_devices, list) else [])
        candidates = [s for k, s in ok.items()
                      if k in classic and k not in failed]
        rng = random.Random(0)       # fixed seed: same sample on a re-run
        control_list = rng.sample(candidates,
                                  min(CONTROL_SAMPLE_SIZE, len(candidates)))
        control_list.sort(key=lambda s: s["source_name"].lower())
        print(f"    {len(control_list)} control source(s)")

    rows = []
    print("\n  fetching logs ...")
    check_sources(client, network, "FAILED_COLLECTION", failed_list,
                  classic, rows, log_dir)
    if control_list:
        check_sources(client, network, "CONTROL_COLLECTED", control_list,
                      classic, rows, log_dir)

    csv_path = os.path.join(out_dir, "results.csv")
    write_csv(csv_path, rows)
    summary = build_summary(rows, header)
    with open(os.path.join(out_dir, "summary.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(summary) + "\n")
    print("\n".join(summary[len(header):]))
    print(f"\n  Review: {csv_path}\n")


if __name__ == "__main__":
    main()
