#!/usr/bin/env python3
"""
copy_device_tags_between_snapshots.py

For a list of in-scope devices, take each device's tags in a MODEL snapshot and
ADD any that are missing to the same device in a TARGET snapshot.

ADDITIVE ONLY. The script only ever calls `addBatchTo`. It never removes or
replaces a tag, so a tag a device gained after the model snapshot is left
alone. If a tag was removed on purpose between the two snapshots and the model
snapshot still has it, it WILL be put back.

DRY RUN BY DEFAULT. With DRY_RUN = True nothing is written; you get a plan CSV
showing exactly what would be added. Set DRY_RUN = False to apply. Applying
asks you to type APPLY first.

Standard library only (Python 3.8+). Works on Windows, macOS and Linux.
Nothing environment-specific is stored in this file; it is safe to publish.
(Reading an .xlsx device list also needs openpyxl; a .csv needs nothing.)


ENDPOINTS (all in the published Forward OpenAPI spec)
-----------------------------------------------------
  GET  /api/networks/{networkId}/device-tags
       -> {"tags": [{"name", "color"}]}         tag definitions (network-wide)
  GET  /api/networks/{networkId}/device-tags?with=devices&snapshotId={id}
       -> {"tags": [{"name", "color", "devices": [names]}]}
          the devices associated with each tag AS OF that snapshot
  GET  /api/networks/{networkId}/devices?snapshotId={id}&skip=N&limit=M
       -> [{"name", ...}]                       presence check
  GET  /api/networks/{networkId}/snapshots/latestProcessed
       -> {"id", ...}                           when TARGET_SNAPSHOT_ID = "latest"
  POST /api/networks/{networkId}/device-tags?action=addBatchTo&snapshotId={id}
       body {"devices": [names], "tags": [names]}  -> 204 No Content
       A change made with a snapshotId takes effect STARTING FROM that
       snapshot, so the tags also carry into later snapshots.

Devices that are missing exactly the same set of tags are sent together in one
call (chunked by BATCH_SIZE). Each device keeps whatever else it already has,
so devices in one call do not need to end up identical.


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
    python .\\copy_device_tags_between_snapshots.py

The values disappear when the window closes. Prompting (rather than typing
$env:FWD_SECRET_KEY = "abc...") keeps the secret out of PowerShell's history
file. To clear it early:  Remove-Item Env:FWD_SECRET_KEY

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

If ConvertTo-SecureString fails with a key error, the file was created by a
different Windows account or machine; redo the "once" step.

Avoid  setx FWD_SECRET_KEY ...  -- setx stores the value in plain text in
HKCU\\Environment, readable by any process running as you, until deleted.

--- Windows Command Prompt (cmd.exe), current window only ---------------------

    set FWD_ACCESS_KEY=your-access-key
    set FWD_SECRET_KEY=your-secret-key
    set FWD_NETWORK_ID=123456
    python copy_device_tags_between_snapshots.py

Note cmd.exe shows the secret on screen. PowerShell's prompt method is better.

--- macOS / Linux (bash or zsh) ------------------------------------------------

    read -rs -p "access key: " FWD_ACCESS_KEY && export FWD_ACCESS_KEY; echo
    read -rs -p "secret key: " FWD_SECRET_KEY && export FWD_SECRET_KEY; echo
    export FWD_NETWORK_ID=123456
    python3 copy_device_tags_between_snapshots.py


TLS AND PROXIES
---------------
* Corporate networks that inspect TLS often cause "CERTIFICATE_VERIFY_FAILED".
  Fix it properly by pointing FWD_CA_BUNDLE at your organisation's root CA
  (PEM file). VERIFY_TLS = False below also works but disables verification.
* Proxies: Python honours the HTTPS_PROXY environment variable automatically,
  e.g.  $env:HTTPS_PROXY = "http://proxy.example.com:8080"


INPUT
-----
DEVICES_FILE: a .csv or .xlsx of device names. A bare file name is looked for
next to this script; a full path also works (use a raw string on Windows,
e.g. r"C:\\Users\\me\\Desktop\\devices.csv"). The device column is found by
header name (device / device name / hostname / host / name), or set
DEVICE_COLUMN. A file with no recognised header is read as a one-column list.
Device names are matched case-insensitively to the snapshot's own names.


OUTPUT (folder next to this script, timestamped)
------------------------------------------------
  plan.csv                    one row per in-scope device: status, tags in the
                              model snapshot, tags in the target before, tags
                              to add, and after an apply the verify result
  model_tags.json             verbatim GET, model snapshot
  target_tags_before.json     verbatim GET, target snapshot, before any write
  requests.json               every addBatchTo body (planned or sent)
  target_tags_after.json      verbatim GET after the write (apply only)

Status values in plan.csv:
  WILL_ADD / ADDED / ADD_FAILED    tags were (or would be) added
  VERIFIED / VERIFY_MISSING        after apply: re-read confirms / does not
  ALREADY_COMPLETE                 target already has every model tag
  NO_TAGS_IN_MODEL                 device had no tags in the model snapshot
  NOT_IN_MODEL_SNAPSHOT            device name not found in the model snapshot
  NOT_IN_TARGET_SNAPSHOT           device name not found in the target snapshot
  TAGS_NOT_DEFINED                 every missing tag has since been deleted
                                   from the network; nothing to add


USAGE
-----
1. Set the credentials (above).
2. Put the device list next to this script (or give a full path below).
3. Edit the CONFIG block: MODEL_SNAPSHOT_ID at minimum.
4. Run with DRY_RUN = True and review plan.csv.
5. Set DRY_RUN = False, run again, type APPLY when asked.
6. Run:  python copy_device_tags_between_snapshots.py      (Windows)
         python3 copy_device_tags_between_snapshots.py     (macOS / Linux)
"""

import base64
import csv
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# =============================================================================
# CONFIG -- edit these values. Credentials come from environment variables.
# =============================================================================
DEFAULT_BASE_URL = "https://fwd.app"   # used when FWD_BASE_URL is not set
NETWORK_ID = ""                        # used when FWD_NETWORK_ID is not set

MODEL_SNAPSHOT_ID = ""                 # snapshot whose tags are the source
TARGET_SNAPSHOT_ID = "latest"          # snapshot id, or "latest" processed

DEVICES_FILE = "devices.csv"           # .csv or .xlsx; bare name = next to script
DEVICE_COLUMN = ""                     # header of device column; "" = auto
XLSX_SHEET = ""                        # sheet for .xlsx; "" = first sheet

DRY_RUN = True                         # True = plan only, no writes
CONFIRM_BEFORE_APPLY = True            # when applying, require typing APPLY

BATCH_SIZE = 100                       # devices per addBatchTo call
DEVICE_PAGE_SIZE = 5000                # device-list page size
VERIFY_TLS = True                      # False only as a last resort
TIMEOUT_SECONDS = 120

# "" = a folder next to this script named copy_device_tags_output
OUTPUT_DIR = ""
# =============================================================================

HERE = os.path.dirname(os.path.abspath(__file__))
DEVICE_HEADER_CANDIDATES = ("device", "device name", "devicename", "device_name",
                            "hostname", "host name", "host", "name")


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

    def _send(self, method, path, params=None, body=None):
        """Return (data, error_string). Exactly one is None."""
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", self.auth)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS,
                                        context=self.ctx) as resp:
                raw = resp.read().decode("utf-8")
                return (json.loads(raw) if raw.strip() else {}), None
        except urllib.error.HTTPError as e:
            hint = {400: "bad request",
                    401: "auth failed - check the API keys",
                    403: "no permission on this network",
                    404: "not found",
                    409: "snapshot is still processing"}.get(e.code, "")
            detail = " ".join(e.read().decode("utf-8", "replace").split())[:500]
            return None, (f"HTTP {e.code}{' (' + hint + ')' if hint else ''}"
                          f"{': ' + detail if detail else ''}")
        except urllib.error.URLError as e:
            reason = str(e.reason)
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                reason += " (set FWD_CA_BUNDLE - see TLS AND PROXIES)"
            return None, f"connection error: {reason}"
        except (json.JSONDecodeError, TimeoutError, OSError) as e:
            return None, f"request failed: {e}"

    def get(self, path, params=None):
        return self._send("GET", path, params)

    def post(self, path, params, body):
        return self._send("POST", path, params, body)


def must(result, what):
    data, err = result
    if err:
        sys.exit(f"Could not {what}: {err}")
    return data


# -----------------------------------------------------------------------------
# Fetching
# -----------------------------------------------------------------------------

def tag_definitions(client, network):
    """lowercase tag name -> tag name as defined in the network."""
    res = must(client.get(f"/api/networks/{network}/device-tags"),
               "read tag definitions")
    return {t["name"].lower(): t["name"] for t in res.get("tags") or []}


def tags_with_devices(client, network, snap_id):
    return must(client.get(f"/api/networks/{network}/device-tags",
                           {"with": "devices", "snapshotId": snap_id}),
                f"read tags for snapshot {snap_id}")


def tags_by_device(raw):
    """From a with=devices response: lowercase device -> {lowercase tag: tag}."""
    out = {}
    for t in raw.get("tags") or []:
        for dev in t.get("devices") or []:
            out.setdefault(dev.lower(), {})[t["name"].lower()] = t["name"]
    return out


def device_names(client, network, snap_id):
    """lowercase name -> name for every device in the snapshot."""
    names, skip = {}, 0
    while True:
        page = must(client.get(f"/api/networks/{network}/devices",
                               {"snapshotId": snap_id, "skip": skip,
                                "limit": DEVICE_PAGE_SIZE}),
                    f"list devices in snapshot {snap_id}")
        if not isinstance(page, list) or not page:
            break
        for d in page:
            if d.get("name"):
                names[d["name"].lower()] = d["name"]
        skip += len(page)
    return names


# -----------------------------------------------------------------------------
# Input
# -----------------------------------------------------------------------------

def resolve_input(path):
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(HERE, p)
    if not os.path.isfile(p):
        sys.exit(f"Device list not found: {p}\n"
                 "Put it next to this script or set DEVICES_FILE to a full path.")
    return p


def read_rows(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in (".xlsx", ".xlsm"):
        try:
            import openpyxl
        except ImportError:
            sys.exit("Reading .xlsx needs openpyxl (pip install openpyxl), "
                     "or save the sheet as .csv instead.")
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        ws = wb[XLSX_SHEET] if XLSX_SHEET else wb.worksheets[0]
        return [["" if c is None else str(c) for c in row]
                for row in ws.iter_rows(values_only=True)]
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [row for row in csv.reader(fh)]


def read_devices(path):
    rows = [[c.strip() for c in r] for r in read_rows(path)]
    rows = [r for r in rows if any(r)]
    if not rows:
        sys.exit(f"No rows in {path}")
    header = [c.lower() for c in rows[0]]

    if DEVICE_COLUMN:
        want = DEVICE_COLUMN.strip().lower()
        if want not in header:
            sys.exit(f"DEVICE_COLUMN '{DEVICE_COLUMN}' not in header: {rows[0]}")
        col = header.index(want)
        body, how = rows[1:], f"column '{rows[0][col]}'"
    else:
        hit = next((c for c in DEVICE_HEADER_CANDIDATES if c in header), None)
        if hit:
            col = header.index(hit)
            body, how = rows[1:], f"column '{rows[0][col]}'"
        elif all(len(r) == 1 or not any(r[1:]) for r in rows):
            col, body, how = 0, rows, "single-column list, no header"
        else:
            sys.exit(f"Cannot tell which column holds device names. Header: "
                     f"{rows[0]}\nSet DEVICE_COLUMN in the CONFIG block.")

    seen, devices, dupes = set(), [], 0
    for r in body:
        name = r[col].strip() if col < len(r) else ""
        if not name:
            continue
        if name.lower() in seen:
            dupes += 1
            continue
        seen.add(name.lower())
        devices.append(name)
    return devices, how, dupes


# -----------------------------------------------------------------------------
# Plan (no API calls)
# -----------------------------------------------------------------------------

def build_plan(devices, model_present, model_tags, target_present,
               target_tags, defined):
    rows = []
    for name in devices:
        key = name.lower()
        m = model_tags.get(key, {})
        t = target_tags.get(key, {})
        row = {
            "input_name": name,
            "device": target_present.get(key) or model_present.get(key) or name,
            "model_tags": sorted(m.values(), key=str.lower),
            "target_tags_before": sorted(t.values(), key=str.lower),
            "target_tags_after": [],
            "tags_to_add": [],
            "tags_skipped_undefined": [],
            "status": "",
            "detail": "",
        }
        if key not in model_present:
            row["status"] = "NOT_IN_MODEL_SNAPSHOT"
        elif not m:
            row["status"] = "NO_TAGS_IN_MODEL"
        elif key not in target_present:
            row["status"] = "NOT_IN_TARGET_SNAPSHOT"
        else:
            missing = [k for k in m if k not in t]
            row["tags_to_add"] = sorted(
                (defined[k] for k in missing if k in defined), key=str.lower)
            row["tags_skipped_undefined"] = sorted(
                (m[k] for k in missing if k not in defined), key=str.lower)
            if row["tags_to_add"]:
                row["status"] = "WILL_ADD"
            elif row["tags_skipped_undefined"]:
                row["status"] = "TAGS_NOT_DEFINED"
            else:
                row["status"] = "ALREADY_COMPLETE"
        rows.append(row)
    return rows


def build_requests(rows):
    """Group WILL_ADD devices by identical missing-tag set, chunked."""
    groups = {}
    for r in rows:
        if r["status"] == "WILL_ADD":
            groups.setdefault(tuple(r["tags_to_add"]), []).append(r["device"])
    reqs = []
    for tags, devs in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        for i in range(0, len(devs), BATCH_SIZE):
            reqs.append({"devices": devs[i:i + BATCH_SIZE], "tags": list(tags)})
    return reqs


# -----------------------------------------------------------------------------
# Output
# -----------------------------------------------------------------------------

def dump_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)


def write_plan(path, rows):
    cols = ["device", "input_name", "status", "tags_to_add", "model_tags",
            "target_tags_before", "target_tags_after",
            "tags_skipped_undefined", "detail"]
    # utf-8-sig so Excel on Windows opens non-ASCII names correctly
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            out = dict(r)
            for c in cols:
                if isinstance(out.get(c), list):
                    out[c] = "; ".join(out[c])
            w.writerow(out)


def print_counts(title, rows):
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print(f"\n  {title}")
    for status, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"    {status:<24} {n}")


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

def main():
    if not MODEL_SNAPSHOT_ID.strip():
        sys.exit("Set MODEL_SNAPSHOT_ID in the CONFIG block.")

    base_url, access, secret, network = load_settings()
    client = Client(base_url, access, secret)

    in_path = resolve_input(DEVICES_FILE)
    devices, how, dupes = read_devices(in_path)

    model_sid = MODEL_SNAPSHOT_ID.strip()
    target_sid = TARGET_SNAPSHOT_ID.strip()
    is_latest = target_sid.lower() in ("", "latest")
    if is_latest:
        snap = must(client.get(
            f"/api/networks/{network}/snapshots/latestProcessed"),
            "find the latest processed snapshot")
        target_sid = str(snap["id"])
    if target_sid == model_sid:
        sys.exit("Model and target snapshot are the same.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(OUTPUT_DIR or os.path.join(HERE, "copy_device_tags_output"),
                           f"tag_copy_{stamp}")
    os.makedirs(out_dir, exist_ok=True)

    print()
    print("  copy_device_tags_between_snapshots.py -- "
          + ("DRY RUN (no writes)" if DRY_RUN else "APPLY MODE (will write)"))
    print(f"  network  {network} @ {base_url}")
    print(f"  model    snapshot {model_sid}")
    print(f"  target   snapshot {target_sid}"
          + ("  (latest processed)" if is_latest else ""))
    print(f"  input    {in_path}")
    print(f"           {len(devices)} device(s), {how}"
          + (f", {dupes} duplicate row(s) ignored" if dupes else ""))
    print(f"  output   {out_dir}")

    print("\n  reading tags and device lists ...")
    defined = tag_definitions(client, network)
    model_raw = tags_with_devices(client, network, model_sid)
    target_raw = tags_with_devices(client, network, target_sid)
    dump_json(os.path.join(out_dir, "model_tags.json"), model_raw)
    dump_json(os.path.join(out_dir, "target_tags_before.json"), target_raw)
    model_tags = tags_by_device(model_raw)
    target_tags = tags_by_device(target_raw)

    # Present = in the device list, or named on any tag in that snapshot
    # (tags also apply to endpoints, which may not be in the device list).
    model_present = device_names(client, network, model_sid)
    target_present = device_names(client, network, target_sid)
    for raw, present in ((model_raw, model_present),
                         (target_raw, target_present)):
        for t in raw.get("tags") or []:
            for d in t.get("devices") or []:
                present.setdefault(d.lower(), d)

    rows = build_plan(devices, model_present, model_tags,
                      target_present, target_tags, defined)
    reqs = build_requests(rows)
    dump_json(os.path.join(out_dir, "requests.json"), reqs)
    plan_path = os.path.join(out_dir, "plan.csv")
    write_plan(plan_path, rows)

    print_counts("plan", rows)
    adds = sum(len(r["devices"]) * len(r["tags"]) for r in reqs)
    print(f"    {len(reqs)} addBatchTo call(s), {adds} device-tag assignment(s)")
    undefined = sorted({t for r in rows for t in r["tags_skipped_undefined"]},
                       key=str.lower)
    if undefined:
        print("    tags in the model snapshot that no longer exist in the "
              f"network (skipped): {', '.join(undefined)}")

    if DRY_RUN or not reqs:
        print(f"\n  {'DRY RUN, nothing written.' if DRY_RUN else 'Nothing to add.'}"
              f"  Review: {plan_path}\n")
        return

    if CONFIRM_BEFORE_APPLY:
        if not sys.stdin.isatty():
            sys.exit("CONFIRM_BEFORE_APPLY is on but there is no console to "
                     "confirm in.")
        n_dev = sum(len(r["devices"]) for r in reqs)
        ans = input(f"\n  Add tags to {n_dev} device(s) in snapshot "
                    f"{target_sid}? Type APPLY: ")
        if ans.strip() != "APPLY":
            print("  Aborted, nothing written.\n")
            return

    failed = {}
    for i, body in enumerate(reqs, 1):
        _, err = client.post(f"/api/networks/{network}/device-tags",
                             {"action": "addBatchTo", "snapshotId": target_sid,
                              "validateDevices": "true"}, body)
        if err:
            print(f"    [{i}/{len(reqs)}] FAIL  {err}")
            for d in body["devices"]:
                failed[d.lower()] = err
        else:
            print(f"    [{i}/{len(reqs)}] ok    {len(body['devices'])} "
                  f"device(s) + {', '.join(body['tags'])}")

    # Verify by re-reading the target snapshot.
    after_raw = tags_with_devices(client, network, target_sid)
    dump_json(os.path.join(out_dir, "target_tags_after.json"), after_raw)
    after = tags_by_device(after_raw)
    for r in rows:
        key = r["device"].lower()
        now = after.get(key, {})
        r["target_tags_after"] = sorted(now.values(), key=str.lower)
        if r["status"] != "WILL_ADD":
            continue
        if key in failed:
            r["status"], r["detail"] = "ADD_FAILED", failed[key]
            continue
        missing = [t for t in r["tags_to_add"] if t.lower() not in now]
        lost = [t for t in r["target_tags_before"] if t.lower() not in now]
        if missing:
            r["status"] = "VERIFY_MISSING"
            r["detail"] = "missing: " + "; ".join(missing)
        else:
            r["status"] = "VERIFIED"
        if lost:   # should never happen with addBatchTo; flag it if it does
            r["detail"] = ((r["detail"] + " | ") if r["detail"] else "") + \
                "TAGS LOST SINCE BEFORE: " + "; ".join(lost)
    write_plan(plan_path, rows)

    print_counts("result", rows)
    print(f"\n  Review: {plan_path}\n")


if __name__ == "__main__":
    main()
