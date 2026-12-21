import hashlib
import json
import os
import sqlite3
import threading
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

DB_PATH = os.environ.get("STATE_DB", "/data/state.db")

app = FastAPI()

_db_lock = threading.Lock()
_db: sqlite3.Connection | None = None


def get_db() -> sqlite3.Connection:
    global _db
    if _db is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        _db.execute("PRAGMA journal_mode=WAL")
        _db.execute("PRAGMA synchronous=FULL")
        _db.execute(
            "CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id=1), doc TEXT NOT NULL)"
        )
        _db.execute(
            """
            CREATE TABLE IF NOT EXISTS idempotency (
                caller TEXT NOT NULL,
                idem_key TEXT NOT NULL,
                path TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                status INTEGER NOT NULL,
                body TEXT NOT NULL,
                PRIMARY KEY (caller, idem_key)
            )
            """
        )
        row = _db.execute("SELECT doc FROM state WHERE id=1").fetchone()
        if row is None:
            _db.execute("INSERT INTO state (id, doc) VALUES (1, ?)", (json.dumps(initial_state()),))
    return _db


def initial_state() -> dict[str, Any]:
    return {
        "version": 1,
        "highest_day": 0,
        "teams": {},
        "deployments": {},
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "releases": [],  # [{package, version, day}]
        "advisories": {},  # advisory_id -> advisory record
        "plans": {},  # day(str/int key as stored json) -> plan
        "scans": [],
        "token_history": [],
        "exposures": [],  # open exposures
    }


def load_state() -> dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT doc FROM state WHERE id=1").fetchone()
    state = json.loads(row[0])
    state.setdefault("version", 1)
    state.setdefault("highest_day", 0)
    state.setdefault("teams", {})
    state.setdefault("deployments", {})
    state.setdefault("releases", [])
    state.setdefault("advisories", {})
    state.setdefault("plans", {})
    state.setdefault("scans", [])
    state.setdefault("token_history", [])
    state.setdefault("exposures", [])
    # normalize deployment fields
    for dep in state.get("deployments", {}).values():
        dep.setdefault("packages", [])
        dep.setdefault("last_scan_day", None)
        dep.setdefault("criticality", 1)
        dep.setdefault("windows", [])
        dep.setdefault("team_id", None)
        dep.setdefault("deployment_id", None)
    return state


def save_state_conn(db: sqlite3.Connection, state: dict[str, Any]) -> None:
    db.execute("UPDATE state SET doc=? WHERE id=1", (json.dumps(state, separators=(",", ":")),))


def err(code: str, message: str, status: int) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


def err_body(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def is_non_empty_string(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def is_id_string(v: Any) -> bool:
    if not isinstance(v, str) or not (1 <= len(v) <= 64):
        return False
    for c in v:
        if not (c.isascii() and (c.isalnum() or c in "_.:-")):
            return False
    return True


def is_pkg_name(v: Any) -> bool:
    if not isinstance(v, str) or not (1 <= len(v) <= 64):
        return False
    if not (v[0].islower() or v[0].isdigit()):
        return False
    for c in v:
        if not (c.islower() or c.isdigit() or c == "-"):
            return False
    return True


def parse_version(v: Any) -> tuple[int, int, int] | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    parts = v.split(".")
    if len(parts) != 3:
        return None
    nums: list[int] = []
    for p in parts:
        if p == "" or not p.isdigit() or len(p) > 9:
            return None
        if len(p) > 1 and p[0] == "0":
            return None
        nums.append(int(p))
    return (nums[0], nums[1], nums[2])


def is_version(v: Any) -> bool:
    return parse_version(v) is not None


def version_cmp(a: str, b: str) -> int:
    pa = parse_version(a)
    pb = parse_version(b)
    assert pa is not None and pb is not None
    return (pa > pb) - (pa < pb)


def parse_int(v: Any, min_v: int | None = None, max_v: int | None = None) -> bool:
    if not isinstance(v, int) or isinstance(v, bool):
        return False
    if min_v is not None and v < min_v:
        return False
    if max_v is not None and v > max_v:
        return False
    return True


def validate_no_unknown(obj: Any, allowed: set[str]) -> bool:
    if not isinstance(obj, dict):
        return False
    return set(obj.keys()).issubset(allowed)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


async def read_json_body(request: Request) -> tuple[Any, str | None]:
    raw = await request.body()
    if raw == b"":
        return None, "missing"
    try:
        obj = json.loads(raw)
    except Exception:
        return None, "malformed"
    return obj, None


def get_bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization")
    if not auth:
        return None
    if not auth.lower().startswith("bearer "):
        return None
    return auth[7:]


def caller_for_token(state: dict[str, Any], token: str | None) -> dict[str, Any] | None:
    if token is None or token == "":
        return None
    if state.get("feed_token") is not None and token == state["feed_token"]:
        return {"kind": "feed", "scope": "feed"}
    if state.get("scanner_token") is not None and token == state["scanner_token"]:
        return {"kind": "scanner", "scope": "scanner"}
    if state.get("ops_token") is not None and token == state["ops_token"]:
        return {"kind": "ops", "scope": "ops"}
    for team_id, team in state.get("teams", {}).items():
        if token == team.get("token"):
            return {"kind": "team", "team_id": team_id, "scope": f"team:{team_id}"}
    return None


def require_auth(state: dict[str, Any], request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    token = get_bearer(request)
    caller = caller_for_token(state, token)
    if caller is None:
        return None, err("unauthenticated", "missing or unknown token", 401)
    return caller, None


def check_permission(caller: dict[str, Any], allowed: set[str]) -> JSONResponse | None:
    if caller["kind"] not in allowed:
        return err("forbidden", "caller not allowed", 403)
    return None


def get_idem_key(request: Request) -> tuple[str | None, JSONResponse | None]:
    key = request.headers.get("idempotency-key")
    if key is None:
        return None, err("validation_failed", "Idempotency-Key header required", 422)
    if not (1 <= len(key) <= 200):
        return None, err("validation_failed", "Idempotency-Key must be 1-200 characters", 422)
    return key, None


def lookup_idempotency(db: sqlite3.Connection, caller_scope: str, key: str) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT path, fingerprint, status, body FROM idempotency WHERE caller=? AND idem_key=?",
        (caller_scope, key),
    ).fetchone()
    if row is None:
        return None
    return {"path": row[0], "fingerprint": row[1], "status": row[2], "body": row[3]}


def store_idempotency(db: sqlite3.Connection, caller_scope: str, key: str, path: str, fingerprint: str, status: int, body: Any) -> None:
    db.execute(
        "INSERT OR REPLACE INTO idempotency (caller, idem_key, path, fingerprint, status, body) VALUES (?, ?, ?, ?, ?, ?)",
        (caller_scope, key, path, fingerprint, status, json.dumps(body, separators=(",", ":"))),
    )


def idem_response(rec: dict[str, Any]) -> JSONResponse:
    return JSONResponse(status_code=rec["status"], content=json.loads(rec["body"]))


def check_idempotency(db: sqlite3.Connection, caller_scope: str, key: str, path: str, fingerprint: str) -> tuple[JSONResponse | None, dict[str, Any] | None]:
    rec = lookup_idempotency(db, caller_scope, key)
    if rec is None:
        return None, None
    if rec["path"] != path or rec["fingerprint"] != fingerprint:
        return err("idempotency_key_reuse", "same key used with different body or path", 409), rec
    return idem_response(rec), rec


def ensure_token_history(state: dict[str, Any]) -> None:
    if "token_history" not in state:
        hist = []
        for k in ("feed_token", "scanner_token", "ops_token"):
            v = state.get(k)
            if v:
                hist.append(v)
        for t in state.get("teams", {}).values():
            if t.get("token"):
                hist.append(t["token"])
        state["token_history"] = hist


def token_is_used_anywhere(state: dict[str, Any], token: str) -> bool:
    ensure_token_history(state)
    if token == state.get("feed_token"):
        return True
    if token == state.get("scanner_token"):
        return True
    if token == state.get("ops_token"):
        return True
    for t in state.get("teams", {}).values():
        if token == t.get("token"):
            return True
    for t in state.get("token_history", []):
        if t == token:
            return True
    return False


def record_token_history(state: dict[str, Any], token: str | None) -> None:
    if not token:
        return
    ensure_token_history(state)
    if token not in state["token_history"]:
        state["token_history"].append(token)

def validate_reset_body(obj: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(obj, dict):
        return None, "body must be object"
    allowed = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if not validate_no_unknown(obj, allowed):
        return None, "unknown/missing fields"
    if not all(k in obj for k in allowed):
        return None, "missing fields"
    teams = obj["teams"]
    deployments = obj["deployments"]
    feed_token = obj["feed_token"]
    scanner_token = obj["scanner_token"]
    ops_token = obj["ops_token"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        return None, "teams/deployments must be lists"
    if not all(is_non_empty_string(t) for t in [feed_token, scanner_token, ops_token]):
        return None, "tokens must be non-empty strings"
    seen_tokens: set[str] = set()
    for t in [feed_token, scanner_token, ops_token]:
        if t in seen_tokens:
            return None, "duplicate token"
        seen_tokens.add(t)
    seen_team_ids: set[str] = set()
    norm_teams = {}
    for t in teams:
        if not isinstance(t, dict) or not validate_no_unknown(t, {"team_id", "token"}):
            return None, "invalid team"
        if "team_id" not in t or "token" not in t:
            return None, "invalid team"
        team_id = t["team_id"]
        token = t["token"]
        if not is_id_string(team_id) or not is_non_empty_string(token):
            return None, "invalid team id/token"
        if team_id in seen_team_ids:
            return None, "duplicate team_id"
        if token in seen_tokens:
            return None, "duplicate token"
        seen_team_ids.add(team_id)
        seen_tokens.add(token)
        norm_teams[team_id] = {"team_id": team_id, "token": token}
    seen_dep_ids: set[str] = set()
    norm_deps = {}
    for d in deployments:
        if not isinstance(d, dict) or not validate_no_unknown(d, {"deployment_id", "team_id", "criticality", "windows"}):
            return None, "invalid deployment"
        if not all(k in d for k in ("deployment_id", "team_id", "criticality", "windows")):
            return None, "invalid deployment"
        dep_id = d["deployment_id"]
        team_id = d["team_id"]
        crit = d["criticality"]
        windows = d["windows"]
        if not is_id_string(dep_id) or not is_id_string(team_id):
            return None, "invalid deployment/team id"
        if dep_id in seen_dep_ids:
            return None, "duplicate deployment_id"
        if team_id not in norm_teams:
            return None, "unknown team"
        if not parse_int(crit, 1, 5):
            return None, "invalid criticality"
        if not isinstance(windows, list) or len(windows) == 0:
            return None, "invalid windows"
        seen_w: set[int] = set()
        for w in windows:
            if not parse_int(w, 0, 6):
                return None, "invalid window"
            if w in seen_w:
                return None, "duplicate window"
            seen_w.add(w)
        seen_dep_ids.add(dep_id)
        norm_deps[dep_id] = {
            "deployment_id": dep_id,
            "team_id": team_id,
            "criticality": crit,
            "windows": list(windows),
            "packages": [],
            "last_scan_day": None,
        }
    state = initial_state()
    state["teams"] = norm_teams
    state["deployments"] = norm_deps
    state["feed_token"] = feed_token
    state["scanner_token"] = scanner_token
    state["ops_token"] = ops_token
    state["token_history"] = [feed_token, scanner_token, ops_token] + [t["token"] for t in norm_teams.values()]
    return state, None


def validate_token_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    allowed = {"role", "feed", "scanner", "team_id", "token", "day"}
    if not validate_no_unknown(obj, allowed):
        return None, err("validation_failed", "unknown field", 422)
    if "token" not in obj or "day" not in obj:
        return None, err("validation_failed", "missing field", 422)
    role_keys = [k for k in ("role", "feed", "scanner") if k in obj]
    if len(role_keys) != 1:
        return None, err("validation_failed", "must name exactly one of role, feed or scanner, and team_id", 422)
    rk = role_keys[0]
    rv = obj[rk]
    if rk == "role":
        if rv not in ("feed", "scanner", "team"):
            return None, err("validation_failed", "invalid role", 422)
        role = rv
    else:
        if rv is True:
            role = rk
        elif isinstance(rv, str) and rv in ("feed", "scanner"):
            role = rv
        else:
            return None, err("validation_failed", "invalid role selector", 422)
    token = obj["token"]
    day = obj["day"]
    team_id = obj.get("team_id")  # optional in stage 1
    if not is_non_empty_string(token):
        return None, err("validation_failed", "token must be non-empty string", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "day must be integer >= 0", 422)
    if team_id is not None and not is_id_string(team_id):
        return None, err("validation_failed", "invalid team_id", 422)
    return {"role": role, "team_id": team_id, "token": token, "day": day}, None


def normalize_release(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"package", "version", "day"}):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in ("package", "version", "day")):
        return None, err("validation_failed", "missing field", 422)
    pkg = obj["package"]
    ver = obj["version"]
    day = obj["day"]
    if not is_pkg_name(pkg):
        return None, err("validation_failed", "invalid package name", 422)
    if not is_version(ver):
        return None, err("validation_failed", "invalid version", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    return {"package": pkg, "version": ver, "day": day}, None


def normalize_range(r: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(r, dict):
        return None, "range must be object"
    if not validate_no_unknown(r, {"introduced", "fixed"}):
        return None, "unknown field in range"
    if "introduced" not in r or "fixed" not in r:
        return None, "missing range field"
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and not is_version(intro):
        return None, "invalid introduced"
    if fixed is not None and not is_version(fixed):
        return None, "invalid fixed"
    if intro is not None and fixed is not None and version_cmp(intro, fixed) >= 0:
        return None, "introduced must be older than fixed"
    return {"introduced": intro, "fixed": fixed}, None


def normalize_advisory(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    allowed = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
    if not validate_no_unknown(obj, allowed):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in allowed):
        return None, err("validation_failed", "missing field", 422)
    adv_id = obj["advisory_id"]
    pkg = obj["package"]
    ranges = obj["ranges"]
    severity = obj["severity"]
    likelihood = obj["likelihood"]
    day = obj["day"]
    if not is_id_string(adv_id):
        return None, err("validation_failed", "invalid advisory_id", 422)
    if not is_pkg_name(pkg):
        return None, err("validation_failed", "invalid package name", 422)
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return None, err("validation_failed", "ranges must have 1-10 items", 422)
    norm_ranges = []
    for r in ranges:
        nr, msg = normalize_range(r)
        if msg is not None:
            return None, err("validation_failed", msg, 422)
        norm_ranges.append(nr)
    if not parse_int(severity, 0, 100):
        return None, err("validation_failed", "invalid severity", 422)
    if not parse_int(likelihood, 0, 1000):
        return None, err("validation_failed", "invalid likelihood", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    return {
        "advisory_id": adv_id,
        "package": pkg,
        "ranges": norm_ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }, None


def normalize_exploited_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj:
        return None, err("validation_failed", "missing field", 422)
    if not parse_int(obj["day"], 0, None):
        return None, err("validation_failed", "invalid day", 422)
    return {"day": obj["day"]}, None


def has_release(state: dict[str, Any], package: str, version: str) -> bool:
    for r in state.get("releases", []):
        if r["package"] == package and r["version"] == version:
            return True
    return False


def advisory_response_record(adv: dict[str, Any]) -> dict[str, Any]:
    return {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv.get("exploited_day"),
    }


def version_in_ranges(v: str, ranges: list[dict[str, Any]]) -> bool:
    pv = parse_version(v)
    if pv is None:
        return False
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        ok = True
        if intro is not None:
            pi = parse_version(intro)
            if pi is None or pv < pi:
                ok = False
        if ok and fixed is not None:
            pf = parse_version(fixed)
            if pf is None or not (pv < pf):
                ok = False
        if ok:
            return True
    return False


def fix_by_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def make_exposure_record(dep: dict[str, Any], adv: dict[str, Any], version: str, opened_day: int) -> dict[str, Any]:
    return {
        "deployment_id": dep["deployment_id"],
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "version": version,
        "opened_day": opened_day,
        "fix_by": opened_day + fix_by_days(int(adv["severity"])),
        "exploited": adv.get("exploited_day") is not None,
    }


def exposure_key(e: dict[str, Any]) -> tuple[str, str]:
    return (e["deployment_id"], e["advisory_id"])


def recompute_exposures_for_deployment(state: dict[str, Any], deployment_id: str, event_day: int) -> None:
    dep = state["deployments"].get(deployment_id)
    if dep is None:
        return
    pkgs = {p["package"]: p["version"] for p in dep.get("packages", []) if isinstance(p, dict) and "package" in p and "version" in p}
    existing = {exposure_key(e): e for e in state.get("exposures", []) if e.get("deployment_id") == deployment_id}
    keep_other = [e for e in state.get("exposures", []) if e.get("deployment_id") != deployment_id]
    new_list: list[dict[str, Any]] = []
    # evaluate all advisories
    for adv_id, adv in state.get("advisories", {}).items():
        pkg = adv.get("package")
        if pkg not in pkgs:
            # if there was an open exposure, it closes
            continue
        ver = pkgs[pkg]
        if version_in_ranges(ver, adv.get("ranges", [])):
            k = (deployment_id, adv_id)
            if k in existing:
                ex = existing[k]
                # keep opened_day/fix_by; update version/exploited
                ex["version"] = ver
                ex["package"] = pkg
                ex["exploited"] = adv.get("exploited_day") is not None
                new_list.append(ex)
            else:
                new_list.append(make_exposure_record(dep, adv, ver, event_day))
        else:
            # not exposed
            pass
    # also keep none for advisories not matching; we removed closed ones
    state["exposures"] = keep_other + new_list


def recompute_exposures_for_advisory(state: dict[str, Any], advisory_id: str, event_day: int) -> None:
    adv = state.get("advisories", {}).get(advisory_id)
    if adv is None:
        return
    pkg = adv.get("package")
    existing = {exposure_key(e): e for e in state.get("exposures", []) if e.get("advisory_id") == advisory_id}
    keep_other = [e for e in state.get("exposures", []) if e.get("advisory_id") != advisory_id]
    new_list: list[dict[str, Any]] = []
    for dep_id, dep in state.get("deployments", {}).items():
        pkgs = {p["package"]: p["version"] for p in dep.get("packages", []) if isinstance(p, dict) and "package" in p and "version" in p}
        if pkg not in pkgs:
            continue
        ver = pkgs[pkg]
        if version_in_ranges(ver, adv.get("ranges", [])):
            k = (dep_id, advisory_id)
            if k in existing:
                ex = existing[k]
                ex["version"] = ver
                ex["package"] = pkg
                ex["exploited"] = adv.get("exploited_day") is not None
                new_list.append(ex)
            else:
                new_list.append(make_exposure_record(dep, adv, ver, event_day))
    state["exposures"] = keep_other + new_list


def sync_exploited_flags(state: dict[str, Any], advisory_id: str) -> None:
    adv = state.get("advisories", {}).get(advisory_id)
    if adv is None:
        return
    exploited = adv.get("exploited_day") is not None
    for ex in state.get("exposures", []):
        if ex.get("advisory_id") == advisory_id:
            ex["exploited"] = exploited

# -------------------------
# common handlers
# -------------------------

@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


def deployment_record(dep: dict[str, Any]) -> dict[str, Any]:
    pkgs = dep.get("packages", [])
    norm = []
    for p in pkgs:
        if isinstance(p, dict) and "package" in p and "version" in p:
            norm.append({"package": p["package"], "version": p["version"]})
    norm.sort(key=lambda x: x["package"])
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep.get("windows", [])),
        "packages": norm,
        "last_scan_day": dep.get("last_scan_day"),
    }


def normalize_scan_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day", "packages"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj or "packages" not in obj:
        return None, err("validation_failed", "missing field", 422)
    day = obj["day"]
    packages = obj["packages"]
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    if not isinstance(packages, list):
        return None, err("validation_failed", "packages must be list", 422)
    seen: set[str] = set()
    norm_pkgs = []
    for p in packages:
        if not isinstance(p, dict) or not validate_no_unknown(p, {"package", "version"}):
            return None, err("validation_failed", "invalid package entry", 422)
        if "package" not in p or "version" not in p:
            return None, err("validation_failed", "missing package/version", 422)
        name = p["package"]
        ver = p["version"]
        if not is_pkg_name(name):
            return None, err("validation_failed", "invalid package name", 422)
        if not is_version(ver):
            return None, err("validation_failed", "invalid version", 422)
        if name in seen:
            return None, err("validation_failed", "duplicate package", 422)
        seen.add(name)
        norm_pkgs.append({"package": name, "version": ver})
    # sort for stable storage/response
    norm_pkgs.sort(key=lambda x: x["package"])
    return {"day": day, "packages": norm_pkgs}, None


@app.get("/deployments/{deployment_id}")
async def get_deployment(deployment_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        # permission: team (own) or ops
        if caller["kind"] not in ("team", "ops"):
            return err("forbidden", "caller not allowed", 403)
        if not is_id_string(deployment_id):
            return err("validation_failed", "invalid deployment_id", 422)
        deployment = state.get("deployments", {}).get(deployment_id)
        if deployment is None:
            return err("not_found", "deployment not found", 404)
        if caller["kind"] == "team" and caller.get("team_id") != deployment.get("team_id"):
            return err("not_found", "deployment not found", 404)
        return JSONResponse(status_code=200, content={"deployment": deployment_record(deployment)})


@app.post("/deployments/{deployment_id}/scans")
async def post_scan(deployment_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"scanner"})
        if perm_err:
            return perm_err
        path = f"/deployments/{deployment_id}/scans"
        if not is_id_string(deployment_id):
            return err("validation_failed", "invalid deployment_id", 422)
        deployment = state.get("deployments", {}).get(deployment_id)
        if deployment is None:
            # path id check before body per order? spec says "ids in the path..." before body.
            return err("not_found", "deployment not found", 404)

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_scan_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, path, raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        # unknown release check (state needed)
        for pkg in parsed["packages"]:
            if not has_release(state, pkg["package"], pkg["version"]):
                return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "unknown_release", "package version not released")

        # apply
        deployment["packages"] = parsed["packages"]
        deployment["last_scan_day"] = parsed["day"]
        recompute_exposures_for_deployment(state, deployment_id, parsed["day"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"deployment": deployment_record(deployment)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


def exposure_response(e: dict[str, Any], highest_day: int) -> dict[str, Any]:
    return {
        "deployment_id": e["deployment_id"],
        "advisory_id": e["advisory_id"],
        "package": e["package"],
        "version": e["version"],
        "opened_day": e["opened_day"],
        "fix_by": e["fix_by"],
        "exploited": bool(e.get("exploited")),
        "overdue": highest_day > e["fix_by"],
    }


@app.get("/exposures")
async def get_exposures(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        if caller["kind"] not in ("team", "ops"):
            return err("forbidden", "caller not allowed", 403)

        q = request.query_params
        allowed_q = {"deployment_id", "limit", "after"}
        for k in q.keys():
            if k not in allowed_q:
                return err("validation_failed", "unknown query parameter", 422)
        deployment_id = q.get("deployment_id")
        limit_raw = q.get("limit")
        after = q.get("after")
        limit = 100
        if limit_raw is not None:
            try:
                # reject non-integer forms like 1.0 by strict parse
                if not isinstance(limit_raw, str) or not limit_raw.strip().lstrip("-").isdigit():
                    return err("validation_failed", "invalid limit", 422)
                limit = int(limit_raw)
            except Exception:
                return err("validation_failed", "invalid limit", 422)
            if limit < 1 or limit > 500:
                return err("validation_failed", "invalid limit", 422)
        after_key = None
        if after is not None:
            if not isinstance(after, str) or "/" not in after:
                return err("validation_failed", "invalid after", 422)
            dep_part, adv_part = after.split("/", 1)
            if not is_id_string(dep_part) or not is_id_string(adv_part):
                return err("validation_failed", "invalid after", 422)
            after_key = (dep_part, adv_part)

        if deployment_id is not None:
            if not is_id_string(deployment_id):
                return err("validation_failed", "invalid deployment_id", 422)
            dep = state.get("deployments", {}).get(deployment_id)
            if dep is None:
                return err("not_found", "deployment not found", 404)
            if caller["kind"] == "team" and caller.get("team_id") != dep.get("team_id"):
                return err("not_found", "deployment not found", 404)

        exposures = list(state.get("exposures", []))
        # visibility
        if caller["kind"] == "team":
            team_id = caller.get("team_id")
            own = {d["deployment_id"] for d in state.get("deployments", {}).values() if d.get("team_id") == team_id}
            exposures = [e for e in exposures if e.get("deployment_id") in own]
        if deployment_id is not None:
            exposures = [e for e in exposures if e.get("deployment_id") == deployment_id]

        exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        if after_key is not None:
            exposures = [e for e in exposures if (e["deployment_id"], e["advisory_id"]) > after_key]

        page = exposures[:limit]
        has_more = len(exposures) > limit
        highest_day = state.get("highest_day", 0)
        return JSONResponse(status_code=200, content={"exposures": [exposure_response(e, highest_day) for e in page], "has_more": has_more})


def normalize_plan_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day", "slots"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj or "slots" not in obj:
        return None, err("validation_failed", "missing field", 422)
    day = obj["day"]
    slots = obj["slots"]
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    if not parse_int(slots, 0, 1000):
        return None, err("validation_failed", "invalid slots", 422)
    return {"day": day, "slots": slots}, None


def deployment_windows_include(dep: dict[str, Any], day: int) -> bool:
    return (day % 7) in set(dep.get("windows", []))


def exposure_weight(state: dict[str, Any], exposure: dict[str, Any], day: int) -> int:
    dep = state.get("deployments", {}).get(exposure["deployment_id"], {})
    adv = state.get("advisories", {}).get(exposure["advisory_id"], {})
    criticality = int(dep.get("criticality", 1))
    severity = int(adv.get("severity", exposure.get("severity", 0)))
    exploited_day = adv.get("exploited_day")
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > int(exposure["fix_by"]) else 1
    return criticality * severity * exploited_mult * overdue_mult


def released_versions_for_package(state: dict[str, Any], package: str) -> list[str]:
    vers = []
    seen = set()
    for r in state.get("releases", []):
        if r.get("package") == package:
            v = r.get("version")
            if isinstance(v, str) and v not in seen:
                seen.add(v)
                vers.append(v)
    vers.sort(key=lambda x: parse_version(x) or (0,0,0))
    return vers


def plan_upgrades(state: dict[str, Any], day: int, slots: int) -> list[dict[str, str]]:
    # §14 starting policy
    candidates = []
    for ex in state.get("exposures", []):
        dep = state.get("deployments", {}).get(ex["deployment_id"])
        adv = state.get("advisories", {}).get(ex["advisory_id"])
        if dep is None or adv is None:
            continue
        if not deployment_windows_include(dep, day):
            continue
        pkg = ex["package"]
        # package must be run by deployment (it is, since exposure exists) but be safe
        running = {p["package"]: p["version"] for p in dep.get("packages", []) if isinstance(p, dict) and "package" in p and "version" in p}
        if pkg not in running:
            continue
        current = running[pkg]
        # some released version newer than current would close exposure?
        closing = None
        for v in released_versions_for_package(state, pkg):
            if version_cmp(v, current) <= 0:
                continue
            if not version_in_ranges(v, adv.get("ranges", [])):
                closing = v  # oldest because sorted ascending
                break
        if closing is None:
            continue
        candidates.append({
            "weight": exposure_weight(state, ex, day),
            "deployment_id": ex["deployment_id"],
            "advisory_id": ex["advisory_id"],
            "package": pkg,
            "upgrade_to": closing,
        })
    candidates.sort(key=lambda c: (-c["weight"], c["deployment_id"], c["advisory_id"]))
    upgrades: list[dict[str, str]] = []
    used_dep_pkg: set[tuple[str, str]] = set()
    for c in candidates:
        if len(upgrades) >= slots:
            break
        key = (c["deployment_id"], c["package"])
        if key in used_dep_pkg:
            continue
        upgrades.append({"deployment_id": c["deployment_id"], "package": c["package"], "version": c["upgrade_to"]})
        used_dep_pkg.add(key)
    return upgrades


@app.post("/plans")
async def post_plan(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"ops"})
        if perm_err:
            return perm_err

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_plan_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/plans", raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/plans", fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/plans", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        plans = state.setdefault("plans", {})
        day_key = str(parsed["day"])
        # plans stored as dict; keys may be strings from JSON
        if day_key in plans or parsed["day"] in plans:
            return _store_err_and_return(db, caller["scope"], idem_key, "/plans", fingerprint, 409, "already_planned", "plan for this day already exists")

        upgrades = plan_upgrades(state, parsed["day"], parsed["slots"])
        plan = {"day": parsed["day"], "slots": parsed["slots"], "upgrades": upgrades}
        plans[day_key] = plan
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"plan": plan}
        return _store_and_return(db, state, caller["scope"], idem_key, "/plans", fingerprint, 201, body, True)


@app.get("/summary")
async def get_summary(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        if caller["kind"] != "ops":
            return err("forbidden", "caller not allowed", 403)

        highest_day = int(state.get("highest_day", 0))
        exposures = list(state.get("exposures", []))
        open_exposures = len(exposures)
        overdue = sum(1 for e in exposures if highest_day > int(e.get("fix_by", 0)))
        exploited_open = 0
        risk = 0
        for e in exposures:
            adv = state.get("advisories", {}).get(e.get("advisory_id"), {})
            dep = state.get("deployments", {}).get(e.get("deployment_id"), {})
            exploited_day = adv.get("exploited_day")
            is_exploited = exploited_day is not None
            if is_exploited:
                exploited_open += 1
            criticality = int(dep.get("criticality", 1))
            severity = int(adv.get("severity", 0))
            exploited_mult = 10 if (is_exploited and int(exploited_day) <= highest_day) else 1
            overdue_mult = 5 if highest_day > int(e.get("fix_by", 0)) else 1
            risk += criticality * severity * exploited_mult * overdue_mult

        return JSONResponse(status_code=200, content={
            "day": highest_day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        })


def normalize_change_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day", "criticality", "windows"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj:
        return None, err("validation_failed", "missing day", 422)
    if "criticality" not in obj and "windows" not in obj:
        return None, err("validation_failed", "must include criticality or windows", 422)
    day = obj["day"]
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    out: dict[str, Any] = {"day": day}
    if "criticality" in obj:
        crit = obj["criticality"]
        if not parse_int(crit, 1, 5):
            return None, err("validation_failed", "invalid criticality", 422)
        out["criticality"] = crit
    if "windows" in obj:
        windows = obj["windows"]
        if not isinstance(windows, list) or len(windows) == 0:
            return None, err("validation_failed", "invalid windows", 422)
        seen: set[int] = set()
        for w in windows:
            if not parse_int(w, 0, 6):
                return None, err("validation_failed", "invalid window", 422)
            if w in seen:
                return None, err("validation_failed", "duplicate window", 422)
            seen.add(w)
        out["windows"] = list(windows)
    return out, None


@app.post("/deployments/{deployment_id}/changes")
async def post_change(deployment_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"ops"})
        if perm_err:
            return perm_err
        path = f"/deployments/{deployment_id}/changes"
        if not is_id_string(deployment_id):
            return err("validation_failed", "invalid deployment_id", 422)
        deployment = state.get("deployments", {}).get(deployment_id)
        if deployment is None:
            return err("not_found", "deployment not found", 404)

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_change_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, path, raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        if "criticality" in parsed:
            deployment["criticality"] = parsed["criticality"]
        if "windows" in parsed:
            deployment["windows"] = list(parsed["windows"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"deployment": deployment_record(deployment)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


@app.post("/_test/reset")
async def reset(request: Request) -> Response:
    obj, body_err = await read_json_body(request)
    if body_err is not None:
        return err("validation_failed", f"invalid body: {body_err}", 422)
    new_state, msg = validate_reset_body(obj)
    if msg is not None:
        return err("validation_failed", msg, 422)
    with _db_lock:
        db = get_db()
        db.execute("BEGIN")
        try:
            db.execute("DELETE FROM idempotency")
            save_state_conn(db, new_state)
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
    return Response(status_code=204)


def _idem_begin(db: sqlite3.Connection, caller_scope: str, idem_key: str, path: str, fingerprint: str):
    prior, _ = check_idempotency(db, caller_scope, idem_key, path, fingerprint)
    return prior


def _store_and_return(db: sqlite3.Connection, state: dict[str, Any], caller_scope: str, idem_key: str, path: str, fingerprint: str, status: int, body: dict[str, Any], mutate: bool) -> JSONResponse:
    db.execute("BEGIN")
    try:
        if mutate:
            save_state_conn(db, state)
        store_idempotency(db, caller_scope, idem_key, path, fingerprint, status, body)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return JSONResponse(status_code=status, content=body)


def _store_err_and_return(db: sqlite3.Connection, caller_scope: str, idem_key: str, path: str, fingerprint: str, status: int, code: str, message: str) -> JSONResponse:
    body = err_body(code, message)
    db.execute("BEGIN")
    try:
        store_idempotency(db, caller_scope, idem_key, path, fingerprint, status, body)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return JSONResponse(status_code=status, content=body)


def _store_validation_failure(db: sqlite3.Connection, caller_scope: str, idem_key: str, path: str, raw_fingerprint: str, v_err: JSONResponse) -> JSONResponse:
    prior = _idem_begin(db, caller_scope, idem_key, path, raw_fingerprint)
    if prior is not None:
        return prior
    body = json.loads(v_err.body)
    db.execute("BEGIN")
    try:
        store_idempotency(db, caller_scope, idem_key, path, raw_fingerprint, v_err.status_code, body)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return v_err


@app.post("/tokens")
async def post_tokens(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"ops"})
        if perm_err:
            return perm_err

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = validate_token_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/tokens", raw_fingerprint, v_err)

        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/tokens", fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/tokens", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        team_id = parsed["team_id"]
        # team_id is optional for feed/scanner roles in stage 1
        if team_id is not None and team_id not in state["teams"]:
            return _store_err_and_return(db, caller["scope"], idem_key, "/tokens", fingerprint, 404, "not_found", "unknown team")

        new_token = parsed["token"]
        if token_is_used_anywhere(state, new_token):
            return _store_err_and_return(db, caller["scope"], idem_key, "/tokens", fingerprint, 409, "token_taken", "token already used")

        role = parsed["role"]
        if role == "feed":
            record_token_history(state, state.get("feed_token"))
            state["feed_token"] = new_token
        elif role == "scanner":
            record_token_history(state, state.get("scanner_token"))
            state["scanner_token"] = new_token
        elif role == "team":
            record_token_history(state, state["teams"][team_id].get("token"))
            state["teams"][team_id]["token"] = new_token
        else:
            return _store_err_and_return(db, caller["scope"], idem_key, "/tokens", fingerprint, 422, "validation_failed", "invalid role")

        record_token_history(state, new_token)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        response_body = {"token": {"team_id": team_id, "day": parsed["day"]}}
        return _store_and_return(db, state, caller["scope"], idem_key, "/tokens", fingerprint, 200, response_body, True)

@app.post("/releases")
async def post_releases(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_release(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/releases", raw_fingerprint, v_err)

        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/releases", fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/releases", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        if has_release(state, parsed["package"], parsed["version"]):
            return _store_err_and_return(db, caller["scope"], idem_key, "/releases", fingerprint, 409, "already_released", "release already exists")

        state.setdefault("releases", []).append({
            "package": parsed["package"],
            "version": parsed["version"],
            "day": parsed["day"],
        })
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"release": {"package": parsed["package"], "version": parsed["version"], "day": parsed["day"]}}
        return _store_and_return(db, state, caller["scope"], idem_key, "/releases", fingerprint, 201, body, True)


@app.post("/advisories")
async def post_advisories(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_advisory(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/advisories", raw_fingerprint, v_err)

        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/advisories", fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/advisories", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        advs = state.setdefault("advisories", {})
        if parsed["advisory_id"] in advs:
            return _store_err_and_return(db, caller["scope"], idem_key, "/advisories", fingerprint, 409, "already_exists", "advisory already exists")

        adv = {
            "advisory_id": parsed["advisory_id"],
            "package": parsed["package"],
            "ranges": parsed["ranges"],
            "severity": parsed["severity"],
            "likelihood": parsed["likelihood"],
            "published_day": parsed["day"],
            "exploited_day": None,
        }
        advs[parsed["advisory_id"]] = adv
        recompute_exposures_for_advisory(state, parsed["advisory_id"], parsed["day"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"advisory": advisory_response_record(adv)}
        return _store_and_return(db, state, caller["scope"], idem_key, "/advisories", fingerprint, 201, body, True)


@app.post("/advisories/{advisory_id}/exploited")
async def post_advisory_exploited(advisory_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        # 1 token
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        # 2 permission
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err
        path = f"/advisories/{advisory_id}/exploited"

        # 3 path ids
        if not is_id_string(advisory_id):
            return err("validation_failed", "invalid advisory_id", 422)
        advs = state.setdefault("advisories", {})
        if advisory_id not in advs:
            # need to check body/idempotency? order says path ids before body/repeated key.
            # But unknown id in path is 404 not_found per spec; return 404.
            # Must still require idempotency header/body? order means check those after path ids.
            # So check them, but path-id-missing wins over body? We'll follow stated order:
            # token, permission, path ids, body, repeated key, stale_time, then state needed.
            # Unknown path id => 404 at path-id step.
            return err("not_found", "unknown advisory", 404)

        # 4 body
        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_exploited_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, path, raw_fingerprint, v_err)

        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        # 5 repeated key
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior

        # 6 stale_time
        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        # 7 state needed
        adv = advs.get(advisory_id)
        if adv is None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 404, "not_found", "unknown advisory")
        if adv.get("exploited_day") is not None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "already_exploited", "advisory already exploited")

        adv["exploited_day"] = parsed["day"]
        sync_exploited_flags(state, advisory_id)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"advisory": advisory_response_record(adv)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


@app.get("/advisories/{advisory_id}")
async def get_advisory(advisory_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"ops"})
        if perm_err:
            return perm_err
        if not is_id_string(advisory_id):
            return err("validation_failed", "invalid advisory_id", 422)
        adv = state.get("advisories", {}).get(advisory_id)
        if adv is None:
            return err("not_found", "unknown advisory", 404)
        return JSONResponse(status_code=200, content={"advisory": advisory_response_record(adv)})

@app.get("/_test/export")
async def export_state() -> Response:
    with _db_lock:
        state = load_state()
        db = get_db()
        rows = db.execute(
            "SELECT caller, idem_key, path, fingerprint, status, body FROM idempotency ORDER BY caller, idem_key"
        ).fetchall()
        idem = [
            {
                "caller": r[0],
                "idem_key": r[1],
                "path": r[2],
                "fingerprint": r[3],
                "status": r[4],
                "body": json.loads(r[5]),
            }
            for r in rows
        ]
        doc = {"format": "exposure-stage1", "state": state, "idempotency": idem}
        return JSONResponse(status_code=200, content=doc)


@app.post("/_test/import")
async def import_state(request: Request) -> Response:
    obj, body_err = await read_json_body(request)
    if body_err is not None:
        return err("validation_failed", f"invalid body: {body_err}", 422)
    if not isinstance(obj, dict):
        return err("validation_failed", "import document must be object", 422)
    if obj.get("format") != "exposure-stage1":
        return err("validation_failed", "unknown import format", 422)
    if not validate_no_unknown(obj, {"format", "state", "idempotency"}):
        return err("validation_failed", "unknown field", 422)
    state = obj.get("state")
    idem = obj.get("idempotency")
    if not isinstance(state, dict) or not isinstance(idem, list):
        return err("validation_failed", "invalid import document", 422)
    required_state_keys = {
        "version", "highest_day", "teams", "deployments", "feed_token", "scanner_token", "ops_token",
        "releases", "advisories", "plans", "scans"
    }
    if not required_state_keys.issubset(set(state.keys())):
        return err("validation_failed", "invalid state", 422)
    state.setdefault("exposures", [])
    state.setdefault("token_history", [])
    if not parse_int(state.get("highest_day"), 0, None):
        return err("validation_failed", "invalid highest_day", 422)
    norm_idem = []
    for rec in idem:
        if not isinstance(rec, dict):
            return err("validation_failed", "invalid idempotency record", 422)
        if not validate_no_unknown(rec, {"caller", "idem_key", "path", "fingerprint", "status", "body"}):
            return err("validation_failed", "invalid idempotency record", 422)
        for k in ("caller", "idem_key", "path", "fingerprint", "status", "body"):
            if k not in rec:
                return err("validation_failed", "invalid idempotency record", 422)
        if not isinstance(rec["caller"], str) or not isinstance(rec["idem_key"], str):
            return err("validation_failed", "invalid idempotency record", 422)
        if not isinstance(rec["path"], str) or not isinstance(rec["fingerprint"], str):
            return err("validation_failed", "invalid idempotency record", 422)
        if not parse_int(rec["status"], 100, 599):
            return err("validation_failed", "invalid idempotency record", 422)
        norm_idem.append(rec)

    with _db_lock:
        db = get_db()
        try:
            db.execute("BEGIN")
            db.execute("DELETE FROM idempotency")
            for rec in norm_idem:
                db.execute(
                    "INSERT INTO idempotency (caller, idem_key, path, fingerprint, status, body) VALUES (?, ?, ?, ?, ?, ?)",
                    (rec["caller"], rec["idem_key"], rec["path"], rec["fingerprint"], rec["status"], json.dumps(rec["body"], separators=(",", ":"))),
                )
            save_state_conn(db, state)
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            return err("validation_failed", "failed to import", 422)
    return Response(status_code=204)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(request: Request, path: str) -> Response:
    p = "/" + path
    if p == "/health" or p.startswith("/_test/"):
        return err("not_found", "not found", 404)
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
    return err("not_found", "not found", 404)
