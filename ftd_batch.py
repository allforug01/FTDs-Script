#!/usr/bin/env python3
"""
ftd_batch.py - onboard a batch of new FTDv devices to cdFMC, straight from Python
(no Postman, no Newman, no device template).

For every FTD in the CSV, in parallel:
  1. Access policy  create the access control policy named in the CSV (reused if it already
                    exists; several FTDs can share one)
  2. Onboard        create the FTD in Security Cloud Control with that access policy and its
                    licenses; wait for the transaction; read the FTD's CLI registration key
  3. SSH            log in to mgmt_ip with the DEFAULT credentials from the CSV (or the
                    PERMANENT ones if the default no longer works). Day-0 is done on the FTDs, so
                    the FTD only forces the password change:
                        You must change the password for 'admin' to continue.
                        Enter new password / Confirm new password   -> permanent password
                    (if it doesn't force one, the password is changed with "configure password").
                    Then this FTD's own "configure manager add ..." is run
  4. Register       wait until the FTD is online in cdFMC and confirm it carries its access policy

  python ftd_batch.py -c devices.csv
  python ftd_batch.py -c devices.csv --dry-run          # check the CSV and settings only
  python ftd_batch.py -c devices.csv --no-ssh           # onboard + print CLI keys, no SSH

Day-0 must be complete on every FTD (EULA, network settings). An FTD that asks to accept the
EULA (unless --accept-eula) or starts the setup wizard is stopped and reported. Nothing is deployed;
cdFMC applies the access policy as part of registration.

CSV (one row per new FTDv)
  device_name            required
  mgmt_ip                required: FTDv management IP to SSH to
  access_control_policy  required: ACP to create (if missing) and onboard this FTD with
  default_username       first-login user (default "admin")
  default_password       first-login password, env:VARNAME, or empty for the factory default Admin123
  licenses               BASE;THREAT;MALWARE;URLFilter;CARRIER  (default: --licenses, BASE)
                         or MSLA: MSLA-CSF-ESS;MSLA-CSF-ADV;MSLA-CSF-AMP;MSLA-CSF-URL (don't mix)
  performance_tier       FTDv5|FTDv10|FTDv20|FTDv30|FTDv50|FTDv100|FTDv|FTDvU (default: --tier, FTDv30)
  virtual                true/false (default true)
  acp_default_action     BLOCK | TRUST | NETWORK_DISCOVERY, used only when the ACP is created
                         (default BLOCK)
  labels                 label1;label2

Environment (OS variables, or KEY=VALUE lines in a file given with --env-file)
  SCC_API_TOKEN          SCC API-only user token
  FTD_PERM_USERNAME      permanent FTD CLI user (default admin)
  FTD_PERM_PASSWORD      permanent FTD CLI password; must meet the FTD policy
                         (8+ characters, upper and lower case, a digit, a special character)

Passwords are never printed or written to the results.
Requires: Python 3.8+, requests, paramiko.
"""

import argparse
import concurrent.futures as cf
import csv
import json
import os
import re
import socket
import sys
import threading
import time

FACTORY_DEFAULT_PASSWORD = "Admin123"
IPV4 = re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$")
NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,47}$")
ACP_NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
SMART_LICENSES = {"BASE", "CARRIER", "THREAT", "MALWARE", "URLFilter"}
MSLA_LICENSES = {"MSLA-CSF-ADV", "MSLA-CSF-ESS", "MSLA-CSF-AMP", "MSLA-CSF-URL"}
PERF_TIERS = ["FTDv5", "FTDv10", "FTDv20", "FTDv30", "FTDv50", "FTDv100", "FTDv", "FTDvU"]
ACP_ACTIONS = ["BLOCK", "TRUST", "NETWORK_DISCOVERY"]
GLOBAL_DOMAIN = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
_print_lock = threading.Lock()


def log(msg):
    with _print_lock:
        print(time.strftime("%H:%M:%S"), msg, flush=True)


def load_env_file(path):
    """KEY=VALUE lines (# comments allowed); existing OS variables win."""
    if not os.path.isfile(path):
        folder = os.path.dirname(os.path.abspath(path)) or "."
        near = [f for f in os.listdir(folder) if f.lower().startswith("ftd.env") and ":" not in f]
        hint = (f" Found {', '.join(near)} - rename it: mv {near[0]} {os.path.basename(path)}") if near else \
               " Create it from ftd.env.example: cp ftd.env.example ftd.env"
        sys.exit(f"env file '{path}' not found.{hint}")
    with open(path, encoding="utf-8-sig") as f:              # utf-8-sig: ignore a Windows BOM
        for line in f:
            line = line.strip()                              # also drops Windows \r
            if line.startswith("export "):
                line = line[7:].strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            os.environ.setdefault(k, v)


# ------------------------------------------------------------------------------------------
# CSV
# ------------------------------------------------------------------------------------------

def truthy(v, default=True):
    return default if not v else v.strip().lower() in ("true", "yes", "y", "1")


def read_csv(path, args):
    """Read and validate the CSV. Returns (rows, problems_by_name)."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit(f"{path}: no devices")
    for col in ("device_name", "mgmt_ip", "access_control_policy"):
        if col not in rows[0]:
            sys.exit(f"{path}: missing column {col}")
    problems = {}
    seen = set()
    for i, r in enumerate(rows, 2):
        for k in list(r):
            r[k] = (r[k] or "").strip()
        n = r["device_name"] or f"(row {i})"
        r["device_name"] = n
        p = []
        if n in seen:
            p.append("duplicate device_name")
        seen.add(n)
        if not NAME_RX.match(n):
            p.append("device_name: use letters, digits, _ . - (max 48)")
        if not IPV4.match(r.get("mgmt_ip", "")):
            p.append(f"mgmt_ip '{r.get('mgmt_ip', '')}' is not an IPv4 address")
        if not ACP_NAME_RX.match(r.get("access_control_policy", "")):
            p.append("access_control_policy missing or has unsupported characters")
        lic = [x for x in (r.get("licenses") or args.licenses).replace(",", ";").split(";") if x.strip()]
        lic = [x.strip() for x in lic]
        bad = [x for x in lic if x not in SMART_LICENSES | MSLA_LICENSES]
        if bad:
            p.append(f"unknown license(s) {', '.join(bad)}")
        elif set(lic) & SMART_LICENSES and set(lic) & MSLA_LICENSES:
            p.append("licenses: don't mix Smart (BASE, THREAT, ...) and MSLA licenses")
        elif not lic:
            p.append("licenses: at least one is required")
        r["_licenses"] = lic
        r["_virtual"] = truthy(r.get("virtual"), True)
        r["_tier"] = r.get("performance_tier") or args.tier
        if r["_virtual"] and r["_tier"] not in PERF_TIERS:
            p.append(f"performance_tier must be one of {', '.join(PERF_TIERS)}")
        act = (r.get("acp_default_action") or "BLOCK").upper()
        if act not in ACP_ACTIONS:
            p.append(f"acp_default_action must be one of {', '.join(ACP_ACTIONS)}")
        r["_acp_action"] = act
        if p:
            problems[n] = "; ".join(p)
    return rows, problems


# ------------------------------------------------------------------------------------------
# Credentials
# ------------------------------------------------------------------------------------------

def resolve_secret(value, what):
    if value and value.startswith("env:"):
        var = value[4:]
        v = os.environ.get(var)
        if not v:
            raise ValueError(f"environment variable {var} ({what}) is not set")
        return v
    return value


def password_policy_problem(pw):
    if len(pw) < 8:
        return "shorter than 8 characters"
    missing = [n for n, rx in (("an upper-case letter", r"[A-Z]"), ("a lower-case letter", r"[a-z]"),
                               ("a digit", r"\d"), ("a special character", r"[^A-Za-z0-9]"))
               if not re.search(rx, pw)]
    return ("missing " + ", ".join(missing)) if missing else None



class Creds:
    """Default credentials per CSV row; permanent credentials from the environment."""

    def __init__(self):
        self.perm_user = os.environ.get("FTD_PERM_USERNAME") or "admin"
        self.perm_error = None
        try:
            self.perm_pw = resolve_secret(os.environ.get("FTD_PERM_PASSWORD", ""), "FTD_PERM_PASSWORD")
        except ValueError as e:
            self.perm_pw, self.perm_error = "", str(e)
        if not self.perm_pw and not self.perm_error:
            self.perm_error = "no permanent password: set FTD_PERM_PASSWORD (environment or --env-file)"
        elif self.perm_pw:
            p = password_policy_problem(self.perm_pw)
            if p:
                self.perm_error = f"FTD_PERM_PASSWORD does not meet the FTD policy ({p})"

    @staticmethod
    def default(row):
        user = row.get("default_username") or "admin"
        pw = resolve_secret(row.get("default_password") or "", "default_password")
        return user, (pw or FACTORY_DEFAULT_PASSWORD)

# ------------------------------------------------------------------------------------------
# Prompt-driven FTD SSH session
# ------------------------------------------------------------------------------------------

class FtdError(Exception):
    pass


class AuthFailed(Exception):
    pass


# Both are matched against right-stripped text.
CLI_PROMPT = re.compile(r"(?:^|\n)>$")                                   # FTD CLI prompt "> "
WAITING = re.compile(r"(>|:|\]|\(y/n\)|\(yes/no\)|--More--)$", re.I)       # device waits for input
FAILURES = re.compile(r"(does not meet|do not match|bad password|too short|too simple|"
                      r"password.*(rejected|invalid)|incorrect password|authentication failure)", re.I)


class FtdShell:
    def __init__(self, ip, port, timeout):
        self.ip, self.port, self.timeout = ip, port, timeout
        self.client = self.chan = None
        self.steps = []                       # what was answered (never the passwords themselves)

    def login(self, user, pw):
        import paramiko
        c = paramiko.SSHClient()
        # New FTDv: host keys are not known yet, so accept them (first-time onboarding).
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c.connect(self.ip, port=self.port, username=user, password=pw, timeout=self.timeout,
                      auth_timeout=self.timeout, banner_timeout=self.timeout,
                      look_for_keys=False, allow_agent=False)
        except paramiko.AuthenticationException:
            c.close()
            raise AuthFailed()
        except (socket.timeout, TimeoutError):
            raise FtdError(f"SSH to {self.ip} timed out")
        except (OSError, paramiko.SSHException) as e:
            raise FtdError(f"SSH to {self.ip} failed: {e}")
        self.client = c
        self.chan = c.invoke_shell(width=511, height=1000)
        self.chan.settimeout(1.0)

    def close(self):
        if self.client:
            self.client.close()

    def send(self, text):
        self.chan.send(text)

    def read(self, timeout=None, idle=1.0):
        """Read until the device waits for input (prompt-like ending, then silence)."""
        buf, last = "", time.time()
        end = time.time() + (timeout or self.timeout * 4)
        while time.time() < end:
            try:
                data = self.chan.recv(65535)
                if not data:
                    break
                buf += data.decode(errors="ignore")
                last = time.time()
            except socket.timeout:
                if buf and WAITING.search(buf.rstrip()) and time.time() - last >= idle:
                    break
        return buf.replace("\r", "")

    def drive(self, answers, first_output="", max_steps=60):
        """Answer prompts until the FTD CLI prompt '>' appears."""
        out = first_output or self.read()
        for _ in range(max_steps):
            if FAILURES.search(out):
                raise FtdError(f"FTD said: {FAILURES.search(out).group(0)} - "
                               f"{' '.join(out.split())[-200:]}")
            if CLI_PROMPT.search(out.rstrip()):
                return out
            line = out.rstrip().split("\n")[-1] if out.strip() else ""
            reply = None
            for rx, value, label in answers:
                if re.search(rx, line, re.I):
                    if value is None:
                        raise FtdError(label)
                    reply = value
                    self.steps.append(label if label else line.strip()[:80])
                    break
            if reply is None:
                if not WAITING.search(line.rstrip()):
                    # status text, not a question ("System initialization in progress..."): wait
                    more = self.read()
                    if not more:
                        self.send("\n")                              # nothing came: nudge once
                        more = self.read()
                    out = more
                    continue
                else:
                    # e.g. the setup wizard ("Do you want to configure IPv4? (y/n) [y]:"): not answered
                    # by design; the FTDv's network setup must come from its day-0 configuration.
                    raise FtdError(f"FTD asked a question this runner does not answer (setup wizard?): "
                                   f"'{line.strip()[:120]}'. Complete the FTD setup (day-0 config) first.")
            self.send(reply)
            out = self.read()
        raise FtdError("too many prompts without reaching the CLI")

    def cmd(self, command, timeout=None):
        self.send(command + "\n")
        out = self.read(timeout=timeout)
        # drop the echoed command and the trailing prompt
        lines = [l for l in out.split("\n") if l.strip() != command.strip() and not re.match(r"^>\s?$", l)]
        return "\n".join(lines).strip(), out


EULA_NOT_DONE = ("FTD asks to accept the EULA, so its day-0 setup is not complete; finish day-0, "
                 "or re-run with --accept-eula to let the script accept it")


def first_login_answers(perm_pw, current_pw=None, accept_eula=False):
    """Prompt regex -> reply. Day-0 is done on the FTDs, so the first login with the default
    credentials only shows the forced password change:
        You must change the password for 'admin' to continue.
        Enter new password:        -> permanent password
        Confirm new password:      -> permanent password
    An EULA prompt means day-0 did not finish: the device is stopped unless --accept-eula.
    A reply of None stops the device with the label as the reason.
    Order matters (first match wins). Labels never contain secrets."""
    eula = [
        (r"--More--", " ", "EULA: next page"),
        (r"press <enter> to display the eula", "\n", "EULA: display"),
        (r"agree to the eula", "YES\n", "EULA: accepted"),
    ] if accept_eula else [
        (r"--More--|press <enter> to display the eula|agree to the eula", None, EULA_NOT_DONE),
    ]
    pw = [
        (r"(confirm|re-?enter|retype)\s+(the\s+)?new password", perm_pw + "\n", "password: confirmed new"),
        (r"(enter|type)\s+(a\s+)?new password", perm_pw + "\n", "password: set permanent"),
    ]
    if current_pw:
        pw.insert(0, (r"(enter\s+)?(current|old) password", current_pw + "\n", "password: current"))
    return eula + pw


def manager_host(cli_key):
    # configure manager add <host> <reg_key> <nat_id> [<display_name>]
    t = (cli_key or "").split()
    return t[3] if len(t) > 3 and t[:3] == ["configure", "manager", "add"] else None


def push_key(row, cli_key, creds, args):
    """SSH to the FTDv, finish first-login setup, register it to cdFMC. Returns (ok, message)."""
    ip = row.get("mgmt_ip", "")
    if not IPV4.match(ip):
        return False, f"mgmt_ip '{ip}' missing or invalid"
    host = manager_host(cli_key)
    if not host:
        return False, "no valid CLI key for this device (run the create step first)"
    if creds.perm_error:
        return False, creds.perm_error
    default_note = None
    try:
        d_user, d_pw = creds.default(row)
    except ValueError as e:                          # e.g. env:VAR not set: try the permanent creds
        d_user, d_pw, default_note = None, None, f"default password unavailable ({e})"
    if args.dry_run:
        return True, f"dry run: would SSH {d_user}@{ip} (default creds, then permanent) and register to {host}"

    notes = [default_note] if default_note else []
    sh = FtdShell(ip, args.ssh_port, args.ssh_timeout)
    try:
        # 1. log in: default credentials first, permanent credentials if the default no longer works
        try:
            if d_user is None:
                raise AuthFailed()
            sh.login(d_user, d_pw)
            used = "default"
        except AuthFailed:
            try:
                sh.login(creds.perm_user, creds.perm_pw)
                used = "permanent"
            except AuthFailed:
                return False, "; ".join(notes + [f"SSH login failed for {ip} with "
                                                 + ("the permanent credentials" if d_user is None
                                                    else "both the default and the permanent credentials")])
        notes.append(f"logged in with {used} credentials")

        # 2. first-login prompts (EULA, forced password change) until the CLI prompt
        sh.drive(first_login_answers(creds.perm_pw, accept_eula=args.accept_eula))
        changed = any(s.startswith("password: set permanent") for s in sh.steps)
        eula = [x for x in dict.fromkeys(sh.steps) if x.startswith("EULA")]
        if eula:
            notes.append("EULA accepted (--accept-eula)")

        # 3. still on the default password? change it to the permanent one
        if used == "default" and not changed and d_pw != creds.perm_pw:
            if d_user != creds.perm_user:
                notes.append(f"password not rotated: default user {d_user} differs from permanent user "
                             f"{creds.perm_user}")
            elif args.no_rotate:
                notes.append("password not rotated (--no-rotate)")
            else:
                sh.steps = []
                sh.send("configure password\n")
                sh.drive(first_login_answers(creds.perm_pw, current_pw=d_pw, accept_eula=args.accept_eula))
                notes.append("password changed to the permanent one (configure password)")
        elif changed:
            notes.append("forced first-login password change: set to the permanent password")

        # 4. register to cdFMC
        before, _ = sh.cmd("show managers")
        if host in before:
            notes.append(f"already pointing to {host}")
            return True, "; ".join(notes)
        m = re.search(r"Host\s*:\s*(\S+)", before)
        if m and "no managers configured" not in before.lower():
            if not args.replace_manager:
                return False, "; ".join(notes + [f"FTD already has manager {m.group(1)}; use --replace-manager "
                                                 "to run 'configure manager delete' first"])
            _, raw = sh.cmd("configure manager delete", timeout=90)
            if re.search(r"\((yes/no|y/n)\)", raw, re.I):
                sh.cmd("yes", timeout=90)
            notes.append(f"removed manager {m.group(1)}")
        out, _ = sh.cmd(cli_key, timeout=120)
        if re.search(r"error|invalid|failed|not allowed", out, re.I) and "success" not in out.lower():
            return False, "; ".join(notes + [f"configure manager add rejected: {' '.join(out.split())[:200]}"])
        after, _ = sh.cmd("show managers")
        if host not in after:
            return False, "; ".join(notes + [f"manager {host} not listed after configure manager add"])
        st = re.search(r"Registration\s*:\s*(\S+)", after)
        notes.append(f"configure manager add done (registration {st.group(1) if st else 'pending'})")
        return True, "; ".join(notes)
    except FtdError as e:
        return False, "; ".join(notes + [str(e)])
    except Exception as e:                          # noqa: BLE001 - report anything per device
        return False, "; ".join(notes + [f"{type(e).__name__}: {e}"])
    finally:
        sh.close()




# ------------------------------------------------------------------------------------------
# Security Cloud Control / cdFMC API
# ------------------------------------------------------------------------------------------

class ApiError(Exception):
    pass


def error_text(r):
    """The useful part of an API error: message/detail fields if JSON, else the text."""
    try:
        j = r.json()
    except ValueError:
        return " ".join(r.text.split())[:1500] or "(empty body)"
    if isinstance(j, dict):
        parts = []
        for k in ("message", "error", "detail", "description", "errorMessage", "errorCode", "path", "requestId"):
            v = j.get(k)
            if v:
                parts.append(f"{k}={v}" if k in ("errorCode", "path", "requestId") else str(v))
        err = j.get("error") if isinstance(j.get("error"), dict) else None
        for m in (err or {}).get("messages", []) or []:
            parts.append(str(m.get("description") or m))
        if parts:
            return " | ".join(dict.fromkeys(parts))[:1500]
    return json.dumps(j)[:1500]


class SccApi:
    def __init__(self, base_url, token, domain_uuid=None, verify=True):
        import requests
        self.s = requests.Session()
        self.s.verify = verify
        self.s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})
        self.base = base_url.rstrip("/")
        self.inventory = f"{self.base}/v1/inventory"
        self._lock = threading.Lock()
        self._last = 0.0
        self.cdfmc_name = None
        self.domain = domain_uuid or self._domain()
        self.fmc_root = f"{self.base}/v1/cdfmc/api/fmc_config/v1/domain/{self.domain}"

    def _req(self, method, url, body=None, params=None):
        for attempt in range(6):
            with self._lock:                                  # shared pacing, ~110 calls/min
                wait = 0.55 - (time.time() - self._last)
                if wait > 0:
                    time.sleep(wait)
                self._last = time.time()
            try:
                hdr = {"Content-Type": "application/json"} if body is not None else None
                r = self.s.request(method, url, json=body, params=params, headers=hdr, timeout=120)
            except Exception as e:                            # noqa: BLE001 - network hiccup
                if attempt == 5:
                    raise ApiError(f"{method} {url}: {e}")
                time.sleep(2 ** attempt)
                continue
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            if r.status_code >= 400:
                raise ApiError(f"{method} {url.split('?')[0].replace(self.base, '')} -> HTTP {r.status_code}: "
                               f"{error_text(r)}")
            return r.json() if r.text else {}
        raise ApiError(f"{method} {url}: gave up after retries")

    def _domain(self):
        """cdFMC domain, as Cisco documents it: fmcDomainUid of the tenant's CDFMC manager."""
        d = self._req("GET", f"{self.inventory}/managers", params={"q": "deviceType:CDFMC"})
        items = d.get("items", [])
        if not items:
            raise ApiError("this SCC tenant has no cloud-delivered FMC in this region (GET /v1/inventory/"
                           "managers?q=deviceType:CDFMC returned nothing): check --region and the token's tenant")
        m = items[0]
        self.cdfmc_name = f"{m.get('name')} ({m.get('connectivityState', '?')}, {m.get('softwareVersion', '?')})"
        return m.get("fmcDomainUid") or GLOBAL_DOMAIN

    def fmc(self, method, path, body=None, params=None):
        return self._req(method, f"{self.fmc_root}/{path}", body, params)

    def fmc_all(self, path, expanded=False):
        out, off = [], 0
        while True:
            d = self.fmc("GET", path, params={"offset": off, "limit": 1000, "expanded": str(expanded).lower()})
            items = d.get("items", [])
            out += items
            if not items or off + len(items) >= d.get("paging", {}).get("count", 0):
                return out
            off += len(items)

    # inventory
    def find_device(self, name):
        d = self._req("GET", f"{self.inventory}/devices", params={"q": f'name:"{name}"', "limit": 200})
        return next((x for x in d.get("items", []) if x.get("name") == name), None)

    def get_device(self, uid):
        return self._req("GET", f"{self.inventory}/devices/{uid}")

    def create_ftd(self, body):
        return self._req("POST", f"{self.inventory}/devices/ftds", body)

    def get_url(self, url):
        return self._req("GET", url)


class AccessPolicies:
    """Creates each ACP named in the CSV once, and reuses existing ones (thread-safe)."""

    def __init__(self, api):
        self.api = api
        self.lock = threading.Lock()
        self.by_name = {p["name"]: p for p in api.fmc_all("policy/accesspolicies")}
        self.created = set()

    def ensure(self, name, action):
        with self.lock:
            if name in self.by_name:
                return self.by_name[name], False
            body = {"type": "AccessPolicy", "name": name,
                    "description": "Created by ftd_batch.py for FTD onboarding",
                    "defaultAction": {"action": action, "logBegin": action == "BLOCK",
                                      "sendEventsToFMC": action == "BLOCK"}}
            try:
                p = self.api.fmc("POST", "policy/accesspolicies", body)
            except ApiError:
                # created meanwhile by someone else? reload once before giving up
                self.by_name = {x["name"]: x for x in self.api.fmc_all("policy/accesspolicies")}
                if name in self.by_name:
                    return self.by_name[name], False
                raise
            self.by_name[name] = p
            self.created.add(name)
            return p, True


# ------------------------------------------------------------------------------------------
# One FTD, end to end
# ------------------------------------------------------------------------------------------

def poll(what, fn, timeout, interval):
    end = time.time() + timeout
    while True:
        v = fn()
        if v is not None:
            return v
        if time.time() > end:
            raise TimeoutError(f"timed out waiting for {what}")
        time.sleep(interval)


def onboard_one(row, api, acps, creds, args):
    name = row["device_name"]
    res = {"device": name, "mgmt_ip": row["mgmt_ip"], "access_policy": row["access_control_policy"],
           "acp": "", "onboard": "", "ssh": "", "register": "", "status": "", "detail": "", "cli_key": ""}

    def step(key, value, msg=""):
        res[key] = value
        log(f"  {name:<22} {key:<9} {value:<8} {msg}")

    try:
        # 1. access policy
        acp, made = acps.ensure(row["access_control_policy"], row["_acp_action"])
        step("acp", "CREATED" if made else "EXISTS", f"{acp['name']} ({acp['id']})")

        # 2. onboard (or resume an earlier, unfinished run)
        dev = api.find_device(name)
        if dev and (dev.get("connectivityState") == "ONLINE" or (dev.get("deviceRecordOnFmc") or {}).get("uid")):
            step("onboard", "SKIPPED", f"already onboarded ({dev.get('connectivityState')})")
            res["status"], res["detail"] = "SKIPPED", "already onboarded; nothing changed"
            return res
        if dev:
            uid = dev["uid"]
            step("onboard", "RESUMED", f"created earlier, not registered yet (uid {uid})")
        else:
            body = {"deviceType": "CDFMC_MANAGED_FTD", "name": name,
                    "fmcAccessPolicyUid": acp["id"], "licenses": row["_licenses"],
                    "virtual": row["_virtual"]}
            if row["_virtual"]:
                body["performanceTier"] = row["_tier"]
            labels = [x.strip() for x in (row.get("labels") or "").split(";") if x.strip()]
            if labels:
                body["labels"] = {"ungroupedLabels": labels}
            txn = api.create_ftd(body)
            url = txn.get("transactionPollingUrl")

            def txn_done():
                t = api.get_url(url) if url else txn
                st = t.get("cdoTransactionStatus")
                if st in ("ERROR", "CANCELLED"):
                    raise ApiError(f"onboarding {st}: {t.get('errorMessage') or ''} {t.get('errorDetails') or ''}".strip())
                return t if st == "DONE" else None
            t = poll("onboarding transaction", txn_done, 600, args.poll_interval)
            uid = t.get("entityUid") or txn.get("entityUid") or (api.find_device(name) or {}).get("uid")
            if not uid:
                raise ApiError("device created but its uid was not returned")
            step("onboard", "OK", f"created with ACP {acp['name']}, licenses {';'.join(row['_licenses'])}")

        key = poll("CLI registration key",
                   lambda: (api.get_device(uid).get("cdFmcInfo") or {}).get("cliKey") or None, 300, args.poll_interval)

        # 3. SSH: permanent password + this FTD's configure manager add
        if args.no_ssh:
            res["cli_key"] = key
            step("ssh", "SKIPPED", "--no-ssh: paste this on the FTD CLI:")
            with _print_lock:
                print(f"      {name}: {key}", flush=True)
            res["status"], res["detail"] = "PENDING", "onboarded; CLI key not applied (--no-ssh)"
            return res
        ok, msg = push_key(row, key, creds, args)
        step("ssh", "OK" if ok else "FAILED", msg)
        if not ok:
            res["status"], res["detail"] = "FAILED", f"ssh: {msg}"
            return res

        # 4. registration + access policy check
        if args.no_wait:
            step("register", "SKIPPED", "--no-wait")
            res["status"], res["detail"] = "OK", "manager configured; registration not awaited"
            return res

        def registered():
            d = api.get_device(uid)
            rid = (d.get("deviceRecordOnFmc") or {}).get("uid") or d.get("uidOnFmc")
            return rid if d.get("connectivityState") == "ONLINE" and rid else None
        rid = poll("registration", registered, args.register_timeout, args.poll_interval)
        rec = api.fmc("GET", f"devices/devicerecords/{rid}")
        got = rec.get("accessPolicy") or {}
        if got.get("id") != acp["id"]:
            step("register", "WARN", f"online, but ACP is {got.get('name') or 'none'} (expected {acp['name']})")
            res["status"], res["detail"] = "FAILED", f"registered with ACP {got.get('name')}, expected {acp['name']}"
            return res
        step("register", "OK", f"online in cdFMC with ACP {acp['name']}")
        res["status"], res["detail"] = "OK", "onboarded, permanent password set, registered"
        return res
    except (ApiError, TimeoutError, ValueError) as e:
        res["status"], res["detail"] = "FAILED", str(e)
        log(f"  {name:<22} error     {e}")
        return res
    except Exception as e:                                    # noqa: BLE001 - keep the batch going
        res["status"], res["detail"] = "FAILED", f"{type(e).__name__}: {e}"
        log(f"  {name:<22} error     {type(e).__name__}: {e}")
        return res


# ------------------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------------------

def check_api(args):
    """Each API call the script depends on, one at a time, with the full answer on failure."""
    import requests
    token = os.environ.get("SCC_API_TOKEN")
    base = (args.base_url or f"https://api.{args.region}.security.cisco.com/firewall").rstrip("/")
    print(f"\nSCC API: {base}")
    if not token:
        print("  FAIL  SCC_API_TOKEN is not set (environment or --env-file)")
        return 1
    print(f"  token: {len(token)} characters" + ("  <- contains spaces or quotes" if re.search(r"[\s'\"]", token) else ""))
    s = requests.Session()
    s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})

    def call(label, path, params=None):
        try:
            r = s.get(base + path, params=params, timeout=60)
        except Exception as e:                            # noqa: BLE001
            print(f"  FAIL  {label}: {e}")
            return None
        if r.status_code >= 400:
            print(f"  FAIL  {label}: HTTP {r.status_code}: {error_text(r)}")
            return None
        print(f"  OK    {label}")
        return r.json() if r.text else {}

    ok = call("token works (GET /v1/inventory/devices)", "/v1/inventory/devices", {"limit": 1})
    if ok is None:
        print("        -> check the token (API-only user, not expired) and --region")
        return 1
    mgr = call("tenant has a cdFMC (GET /v1/inventory/managers?q=deviceType:CDFMC)", "/v1/inventory/managers",
               {"q": "deviceType:CDFMC"})
    if mgr is None:
        return 1
    items = mgr.get("items", [])
    if not items:
        print("  FAIL  no cdFMC in this tenant/region: check --region and which tenant the token belongs to")
        return 1
    m = items[0]
    dom = args.domain_uuid or m.get("fmcDomainUid") or GLOBAL_DOMAIN
    print(f"        cdFMC {m.get('name')}: {m.get('connectivityState')}, {m.get('softwareVersion')}, domain {dom}")
    acp = call("list access policies (GET .../policy/accesspolicies)",
               f"/v1/cdfmc/api/fmc_config/v1/domain/{dom}/policy/accesspolicies", {"limit": 5})
    if acp is None:
        print("        -> the API user needs at least Edit-only rights on cdFMC (Admin for some calls)")
        return 1
    names = [a.get("name") for a in acp.get("items", [])]
    print(f"        {acp.get('paging', {}).get('count', len(names))} policies, e.g. {', '.join(names[:5]) or '-'}")
    print("\nAll checks passed: the API calls the script needs work.")
    return 0


def write_results(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    keep_keys = any(r.get("cli_key") for r in results)        # only with --no-ssh
    cols = ["device", "mgmt_ip", "access_policy", "acp", "onboard", "ssh", "register", "status", "detail"]
    if keep_keys:
        cols.append("cli_key")
    with open(os.path.join(outdir, "results.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    with open(os.path.join(outdir, "results.json"), "w") as f:
        json.dump([{k: r.get(k, "") for k in cols} for r in results], f, indent=2)
    fmt = "{:<22} {:<16} {:<20} {:<8} {}"
    print("\n" + fmt.format("DEVICE", "MGMT IP", "ACCESS POLICY", "STATUS", "DETAIL"))
    for r in results:
        print(fmt.format(r["device"], r["mgmt_ip"], r["access_policy"][:20], r["status"], r["detail"][:110]))
    print(f"\nResults: {os.path.join(outdir, 'results.csv')}")


def main():
    ap = argparse.ArgumentParser(description="Onboard new FTDv devices to cdFMC (access policy + SSH)",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("-c", "--csv", required=True, help="CSV of new FTDv devices")
    ap.add_argument("--env-file", help="KEY=VALUE file with SCC_API_TOKEN, FTD_PERM_PASSWORD, ...")
    ap.add_argument("--region", default="us", help="SCC region for the API host (us, eu, apj, ...)")
    ap.add_argument("--base-url", help="SCC API base (default https://api.<region>.security.cisco.com/firewall)")
    ap.add_argument("--domain-uuid", help="cdFMC domain UUID (default: discovered)")
    ap.add_argument("--licenses", default="BASE", help="default licenses when the CSV cell is empty")
    ap.add_argument("--tier", default="FTDv30", help="default performance tier when the CSV cell is empty")
    ap.add_argument("--workers", type=int, default=5, help="FTDs processed in parallel")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-timeout", type=int, default=30)
    ap.add_argument("--accept-eula", action="store_true",
                    help="accept the EULA if an FTD asks (day-0 normally did this already)")
    ap.add_argument("--no-rotate", action="store_true",
                    help="don't change a default password the FTD didn't force to change")
    ap.add_argument("--replace-manager", action="store_true",
                    help="if an FTD already has another manager, run 'configure manager delete' first")
    ap.add_argument("--no-ssh", action="store_true", help="onboard only; print the CLI keys")
    ap.add_argument("--no-wait", action="store_true", help="don't wait for registration")
    ap.add_argument("--register-timeout", type=int, default=1800, help="seconds per FTD (default 30 min)")
    ap.add_argument("--poll-interval", type=float, default=15, help="seconds between status checks")
    ap.add_argument("--out", default="ftd_batch_results", help="folder for results.csv/json")
    ap.add_argument("--dry-run", action="store_true", help="validate the CSV and settings; no API or SSH")
    ap.add_argument("--check", action="store_true",
                    help="test the token, the cdFMC and access policy lookup step by step; changes nothing")
    ap.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    args = ap.parse_args()

    if args.env_file:
        load_env_file(args.env_file)
    if args.check:
        return check_api(args)
    rows, problems = read_csv(args.csv, args)
    creds = Creds()
    token = os.environ.get("SCC_API_TOKEN")
    base = args.base_url or f"https://api.{args.region}.security.cisco.com/firewall"

    print(f"\n{len(rows)} FTD(s) in {args.csv}")
    for r in rows:
        print(f"  {r['device_name']:<22} {r.get('mgmt_ip', ''):<16} ACP {r.get('access_control_policy', ''):<22} "
              f"{';'.join(r['_licenses'])}" + (f"   <- {problems[r['device_name']]}" if r["device_name"] in problems else ""))
    print(f"  permanent credentials: user {creds.perm_user}, password "
          f"{'set' if creds.perm_pw and not creds.perm_error else 'NOT OK - ' + str(creds.perm_error)}")
    print(f"  SCC API: {base}  token {'set' if token else 'NOT SET'}")
    fatal = []
    if not token:
        fatal.append("SCC_API_TOKEN is not set")
    if creds.perm_error and not args.no_ssh:
        fatal.append(creds.perm_error)
    if args.dry_run:
        print("\nDry run: " + ("; ".join(fatal) if fatal else "settings OK") +
              (f"; {len(problems)} row(s) with problems" if problems else "; all rows OK"))
        return 1 if fatal or problems else 0
    if fatal:
        sys.exit("cannot start: " + "; ".join(fatal))
    good = [r for r in rows if r["device_name"] not in problems]
    if not good:
        sys.exit("no valid rows to process")
    if not args.yes and sys.stdin.isatty() and input(f"\nOnboard {len(good)} FTD(s)? [y/N] ").lower() != "y":
        return 1

    try:
        api = SccApi(base, token, args.domain_uuid)
        log(f"cdFMC: {api.cdfmc_name or 'domain given'}; domain {api.domain}")
        acps = AccessPolicies(api)
    except ApiError as e:
        sys.exit(f"\ncannot reach cdFMC: {e}\nRun with --check to test the API step by step.")
    results = {r["device_name"]: {"device": r["device_name"], "mgmt_ip": r.get("mgmt_ip", ""),
                                  "access_policy": r.get("access_control_policy", ""),
                                  "status": "FAILED", "detail": f"CSV: {problems[r['device_name']]}"}
               for r in rows if r["device_name"] in problems}
    log(f"processing {len(good)} FTD(s), {args.workers} at a time")
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(lambda r: onboard_one(r, api, acps, creds, args), good):
            results[res["device"]] = res
    ordered = [results[r["device_name"]] for r in rows]
    if acps.created:
        log(f"access policies created: {', '.join(sorted(acps.created))}")
    write_results(ordered, args.out)
    return 0 if all(r["status"] in ("OK", "SKIPPED") for r in ordered) else 1


if __name__ == "__main__":
    sys.exit(main())
