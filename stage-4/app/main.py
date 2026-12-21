import hashlib
import html
import json
import os
import re
import sqlite3
import threading
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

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
        "version": 4,
        "min_as_of": 0,
        "highest_day": 0,
        "teams": {},
        "deployments": {},
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "releases": [],  # [{ecosystem, package, version, day, requires}]
        "advisories": {},  # advisory_id -> advisory record
        "plans": {},  # day(str/int key as stored json) -> plan
        "scans": [],
        "scan_history": [],
        "change_history": [],
        "initial_deployments": {},
        "token_history": [],
        "exposures": [],  # open exposures
        "yanks": [],  # [{ecosystem, package, version, day}]
        "freezes": [],  # [{deployment_id, from, until, day}]
        "acceptances": [],  # [{deployment_id, advisory_id, from, until, day}]
        "events": [],  # accepted request log: {seq, day, kind, ...}
        "seq": 0,
    }


def load_state() -> dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT doc FROM state WHERE id=1").fetchone()
    state = json.loads(row[0])
    state.setdefault("version", 4)
    state.setdefault("min_as_of", 0)
    state.setdefault("highest_day", 0)
    state.setdefault("teams", {})
    state.setdefault("deployments", {})
    state.setdefault("releases", [])
    state.setdefault("advisories", {})
    state.setdefault("plans", {})
    state.setdefault("scans", [])
    state.setdefault("scan_history", [])
    state.setdefault("change_history", [])
    state.setdefault("initial_deployments", {})
    state.setdefault("token_history", [])
    state.setdefault("exposures", [])
    state.setdefault("yanks", [])
    state.setdefault("freezes", [])
    state.setdefault("acceptances", [])
    state.setdefault("events", [])
    state.setdefault("seq", 0)
    for dep in state.get("deployments", {}).values():
        dep.setdefault("packages", [])
        dep.setdefault("last_scan_day", None)
        dep.setdefault("criticality", 1)
        dep.setdefault("windows", [])
        dep.setdefault("team_id", None)
        dep.setdefault("deployment_id", None)
    for r in state.get("releases", []):
        r.setdefault("ecosystem", "plain")
        r.setdefault("requires", [])
    for a in state.get("advisories", {}).values():
        a.setdefault("ecosystem", "plain")
        a.setdefault("exploited_day", None)
        a.setdefault("amended_day", None)
        a.setdefault("withdrawn_day", None)
    for srec in state.get("scan_history", []):
        srec.setdefault("seq", 0)
    for ch in state.get("change_history", []):
        ch.setdefault("seq", 0)
    for fr in state.get("freezes", []):
        fr.setdefault("seq", 0)
    for y in state.get("yanks", []):
        y.setdefault("seq", 0)
    for ac in state.get("acceptances", []):
        ac.setdefault("seq", 0)
    init = state.setdefault("initial_deployments", {})
    for dep_id, dep in state.get("deployments", {}).items():
        if dep_id not in init:
            init[dep_id] = {"deployment_id": dep_id, "team_id": dep.get("team_id"), "criticality": dep.get("criticality",1), "windows": list(dep.get("windows",[]))}
    # migration: build event log from existing records if missing (stage-3 import path sets it; direct state may not)
    if not state.get("events"):
        evs=[]
        seq=0
        def bump():
            nonlocal seq; seq+=1; return seq
        for r in state.get("releases", []):
            evs.append({"seq":bump(),"kind":"release","day":int(r.get("day",0)),"data":r})
        for adv in state.get("advisories", {}).values():
            evs.append({"seq":bump(),"kind":"advisory","day":int(adv.get("published_day",0)),"advisory_id":adv.get("advisory_id")})
            if adv.get("exploited_day") is not None:
                evs.append({"seq":bump(),"kind":"exploited","day":int(adv.get("exploited_day")),"advisory_id":adv.get("advisory_id"),"since":int(adv.get("exploited_day"))})
        for y in state.get("yanks", []):
            evs.append({"seq":bump(),"kind":"yank","day":int(y.get("day",0)),"data":y})
        for sc in state.get("scan_history", []):
            sc.setdefault("seq",0); s=bump(); sc["seq"]=s
            evs.append({"seq":s,"kind":"scan","day":int(sc.get("day",0)),"deployment_id":sc.get("deployment_id"),"packages":sc.get("packages",[])})
        for ch in state.get("change_history", []):
            ch.setdefault("seq",0); s=bump(); ch["seq"]=s
            evs.append({"seq":s,"kind":"change","day":int(ch.get("day",0)),"deployment_id":ch.get("deployment_id"),"criticality":ch.get("criticality"),"windows":ch.get("windows")})
        for fr in state.get("freezes", []):
            fr.setdefault("seq",0); s=bump(); fr["seq"]=s
            evs.append({"seq":s,"kind":"freeze","day":int(fr.get("day",0)),"data":fr})
        for dk, plan in (state.get("plans", {}) or {}).items():
            evs.append({"seq":bump(),"kind":"plan","day":int(plan.get("day", int(dk))),"data":plan})
        for ac in state.get("acceptances", []):
            ac.setdefault("seq",0); s=bump(); ac["seq"]=s
            evs.append({"seq":s,"kind":"acceptance","day":int(ac.get("day",0)),"data":ac})
        evs.sort(key=lambda e:(int(e.get("day",0)), int(e.get("seq",0))))
        # renumber seq to match order
        for i,e in enumerate(evs,1): e["seq"]=i
        state["events"]=evs
        state["seq"]=len(evs)
    else:
        state["seq"]=max([int(e.get("seq",0)) for e in state.get("events",[])] + [int(state.get("seq",0))])
    return state


def save_state_conn(db: sqlite3.Connection, state: dict[str, Any]) -> None:
    db.execute("UPDATE state SET doc=? WHERE id=1", (json.dumps(state, separators=(",", ":")),))


def next_seq(state: dict[str, Any]) -> int:
    state["seq"] = int(state.get("seq", 0)) + 1
    return int(state["seq"])


def record_event(state: dict[str, Any], kind: str, day: int, **extra: Any) -> int:
    seq = next_seq(state)
    ev = {"seq": seq, "kind": kind, "day": int(day)}
    ev.update(extra)
    state.setdefault("events", []).append(ev)
    return seq


def first_day_gt(state: dict[str, Any], known: int) -> int | None:
    # first accepted request day > known in acceptance order = events order
    for ev in state.get("events", []):
        d = int(ev.get("day", 0))
        if d > known:
            return d
    return None


def events_up_to_known(state: dict[str, Any], known: int) -> list[dict[str, Any]]:
    cut = first_day_gt(state, known)
    out = []
    for ev in state.get("events", []):
        if cut is None or int(ev.get("seq", 0)) < 10**18:
            pass
        # include events accepted before first accepted request with day > known
        # i.e. all events until (but not including) that first event whose day>known
        pass
    # simpler: iterate in order and stop at first event with day>known
    res = []
    for ev in state.get("events", []):
        if int(ev.get("day", 0)) > known:
            break
        res.append(ev)
    return res


def state_view_at_known(state: dict[str, Any], known: int) -> dict[str, Any]:
    # Reconstruct view as if only requests accepted before first request with day>known existed.
    # Preserve identity/config from state.
    base = initial_state()
    base["teams"] = json.loads(json.dumps(state.get("teams", {})))
    base["deployments"] = json.loads(json.dumps(state.get("initial_deployments", {})))
    # ensure deployment runtime fields
    deps = {}
    for dep_id, dep in (state.get("deployments", {}) or {}).items():
        init = (state.get("initial_deployments", {}) or {}).get(dep_id, {})
        deps[dep_id] = {
            "deployment_id": dep_id,
            "team_id": dep.get("team_id"),
            "criticality": init.get("criticality", dep.get("criticality", 1)),
            "windows": list(init.get("windows", dep.get("windows", []))),
            "packages": [],
            "last_scan_day": None,
        }
    base["deployments"] = deps
    base["initial_deployments"] = json.loads(json.dumps(state.get("initial_deployments", {})))
    base["feed_token"] = state.get("feed_token")
    base["scanner_token"] = state.get("scanner_token")
    base["ops_token"] = state.get("ops_token")
    base["token_history"] = list(state.get("token_history", []))
    base["highest_day"] = 0
    base["min_as_of"] = state.get("min_as_of", 0)
    base["version"] = 4

    for ev in events_up_to_known(state, known):
        kind = ev.get("kind")
        day = int(ev.get("day", 0))
        if kind == "release":
            r = ev.get("data", {})
            if not has_release(base, r.get("ecosystem","plain"), r.get("package"), r.get("version")):
                base.setdefault("releases", []).append(json.loads(json.dumps(r)))
        elif kind == "advisory":
            adv_id = ev.get("advisory_id")
            adv = (state.get("advisories", {}) or {}).get(adv_id)
            if adv is None:
                continue
            # use published record state? but amendments/withdrawal may come later; at publish time
            # we reconstruct from publish event - easiest store snapshot in event; fallback minimal
            if adv_id not in base.setdefault("advisories", {}):
                # find publish details from state advisories; but later amendments must not apply
                # Build from original by stripping later fields
                a = {
                    "advisory_id": adv.get("advisory_id"),
                    "ecosystem": adv.get("ecosystem", "plain"),
                    "package": adv.get("package"),
                    "ranges": json.loads(json.dumps(adv.get("published_ranges", adv.get("ranges", [])))),
                    "severity": int(adv.get("published_severity", adv.get("severity", 0))),
                    "likelihood": int(adv.get("likelihood", 0)),
                    "published_day": int(adv.get("published_day", day)),
                    "exploited_day": None,
                    "amended_day": None,
                    "withdrawn_day": None,
                    "published_ranges": json.loads(json.dumps(adv.get("published_ranges", adv.get("ranges", [])))),
                    "published_severity": int(adv.get("published_severity", adv.get("severity", 0))),
                    "amendment_history": [],
                }
                base["advisories"][adv_id] = a
        elif kind == "amendment":
            adv_id = ev.get("advisory_id")
            a = base.get("advisories", {}).get(adv_id)
            if a is None or a.get("withdrawn_day") is not None:
                continue
            ah = {"day": day}
            if ev.get("ranges") is not None:
                a["ranges"] = json.loads(json.dumps(ev.get("ranges")))
                ah["ranges"] = json.loads(json.dumps(ev.get("ranges")))
            if ev.get("severity") is not None:
                a["severity"] = int(ev.get("severity"))
                ah["severity"] = int(ev.get("severity"))
            a.setdefault("amendment_history", []).append(ah)
            a["amended_day"] = day
        elif kind == "withdrawal":
            adv_id = ev.get("advisory_id")
            a = base.get("advisories", {}).get(adv_id)
            if a is None or a.get("withdrawn_day") is not None:
                continue
            a["withdrawn_day"] = day
        elif kind == "exploited":
            adv_id = ev.get("advisory_id")
            a = base.get("advisories", {}).get(adv_id)
            if a is None or a.get("withdrawn_day") is not None or a.get("exploited_day") is not None:
                continue
            a["exploited_day"] = int(ev.get("since", day))
        elif kind == "yank":
            y = ev.get("data", {})
            base.setdefault("yanks", []).append(json.loads(json.dumps(y)))
        elif kind == "scan":
            dep_id = ev.get("deployment_id")
            dep = base.get("deployments", {}).get(dep_id)
            if dep is None:
                continue
            pkgs = json.loads(json.dumps(ev.get("packages", [])))
            dep["packages"] = pkgs
            if dep.get("last_scan_day") is None or day > int(dep.get("last_scan_day")):
                dep["last_scan_day"] = day
            base.setdefault("scan_history", []).append({"deployment_id": dep_id, "day": day, "packages": pkgs, "seq": int(ev.get("seq",0))})
        elif kind == "change":
            dep_id = ev.get("deployment_id")
            dep = base.get("deployments", {}).get(dep_id)
            if dep is None:
                continue
            if ev.get("criticality") is not None:
                dep["criticality"] = int(ev.get("criticality"))
            if ev.get("windows") is not None:
                dep["windows"] = list(ev.get("windows"))
            base.setdefault("change_history", []).append(json.loads(json.dumps({k:v for k,v in ev.items() if k in ("deployment_id","day","criticality","windows","seq")})))
        elif kind == "freeze":
            base.setdefault("freezes", []).append(json.loads(json.dumps(ev.get("data", {}))))
        elif kind == "plan":
            plan = ev.get("data", {})
            base.setdefault("plans", {})[str(plan.get("day", day))] = json.loads(json.dumps(plan))
        elif kind == "acceptance":
            base.setdefault("acceptances", []).append(json.loads(json.dumps(ev.get("data", {}))))
        elif kind == "token":
            # token rotations affect auth; keep latest known? but auth is checked outside view.
            pass
        if day > base["highest_day"]:
            base["highest_day"] = day
    # recompute exposures for consistency not needed for reads (we compute on fly)
    return base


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


ECOSYSTEMS = {"plain", "wren", "heron", "crane"}


def is_pkg_name(v: Any) -> bool:
    if not isinstance(v, str) or not (1 <= len(v) <= 64):
        return False
    if not (v[0].islower() or v[0].isdigit()):
        return False
    for c in v:
        if not (c.islower() or c.isdigit() or c == "-"):
            return False
    return True


def normalize_ecosystem(v: Any, default_plain: bool = True) -> str | None:
    if v is None:
        return "plain" if default_plain else None
    if not isinstance(v, str):
        return None
    if v not in ECOSYSTEMS:
        return None
    return v


def pkg_identity(ecosystem: str, package: str) -> tuple[str, str]:
    return (ecosystem, package)


def _is_number_token(s: str) -> bool:
    return bool(re.fullmatch(r"0|[1-9][0-9]{0,8}", s))


def _is_wren_identifier(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Za-z-]+", s))


def parse_plain_version(v: Any) -> tuple[int, int, int] | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    parts = v.split(".")
    if len(parts) != 3:
        return None
    nums: list[int] = []
    for p in parts:
        if not _is_number_token(p):
            return None
        nums.append(int(p))
    return (nums[0], nums[1], nums[2])


def parse_wren_version(v: Any) -> dict[str, Any] | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    core = v
    build: list[str] | None = None
    pre: list[str] | None = None
    if "+" in core:
        core, build_s = core.split("+", 1)
        if build_s == "":
            return None
        build = build_s.split(".")
        if any(not _is_wren_identifier(x) for x in build):
            return None
    if "-" in core:
        core, pre_s = core.split("-", 1)
        if pre_s == "":
            return None
        pre = pre_s.split(".")
        if any(not _is_wren_identifier(x) for x in pre):
            return None
        for ident in pre:
            if ident.isdigit() and not _is_number_token(ident):
                return None
    parts = core.split(".")
    if len(parts) != 3 or any(not _is_number_token(p) for p in parts):
        return None
    return {
        "core": tuple(int(p) for p in parts),
        "pre": pre,
        "build": build,
    }


def _cmp_wren_pre(a: list[str] | None, b: list[str] | None) -> int:
    if a is None and b is None:
        return 0
    if a is None:
        return 1
    if b is None:
        return -1
    for i in range(min(len(a), len(b))):
        ai, bi = a[i], b[i]
        a_num = ai.isdigit()
        b_num = bi.isdigit()
        if a_num and b_num:
            av, bv = int(ai), int(bi)
            if av != bv:
                return -1 if av < bv else 1
        elif a_num != b_num:
            # numeric is newer than alphanumeric? wait: spec says "a numeric identifier is newer than an alphanumeric one"
            return 1 if a_num else -1
        else:
            if ai != bi:
                return -1 if ai < bi else 1
    if len(a) != len(b):
        return -1 if len(a) < len(b) else 1
    return 0


def parse_heron_version(v: Any) -> dict[str, Any] | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    s = v
    epoch = 0
    if "!" in s:
        ep, rest = s.split("!", 1)
        if not _is_number_token(ep):
            return None
        epoch = int(ep)
        s = rest
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+){0,4})((?:a|b|rc|\.post|\.dev)[0-9]+)?", s)
    if not m:
        return None
    rel_s, suf_s = m.group(1), m.group(2)
    rel_parts = rel_s.split(".")
    if len(rel_parts) < 1 or len(rel_parts) > 5 or any(not _is_number_token(p) for p in rel_parts):
        return None
    release = tuple(int(p) for p in rel_parts)
    suffix = ("final", 0)
    if suf_s is not None:
        if suf_s.startswith(".post"):
            n = suf_s[len('.post'):]
            if not _is_number_token(n):
                return None
            suffix = ("post", int(n))
        elif suf_s.startswith(".dev"):
            n = suf_s[len('.dev'):]
            if not _is_number_token(n):
                return None
            suffix = ("dev", int(n))
        elif suf_s.startswith("rc"):
            n = suf_s[2:]
            if not _is_number_token(n):
                return None
            suffix = ("rc", int(n))
        elif suf_s.startswith("a"):
            n = suf_s[1:]
            if not _is_number_token(n):
                return None
            suffix = ("a", int(n))
        elif suf_s.startswith("b"):
            n = suf_s[1:]
            if not _is_number_token(n):
                return None
            suffix = ("b", int(n))
        else:
            return None
    return {"epoch": epoch, "release": release, "suffix": suffix}


def _cmp_heron_release(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    for i in range(n):
        av = a[i] if i < len(a) else 0
        bv = b[i] if i < len(b) else 0
        if av != bv:
            return -1 if av < bv else 1
    return 0


HERON_SUFFIX_ORDER = {"dev": 0, "a": 1, "b": 2, "rc": 3, "final": 4, "post": 5}


def _cmp_heron_suffix(a: tuple[str, int], b: tuple[str, int]) -> int:
    ak = HERON_SUFFIX_ORDER[a[0]]
    bk = HERON_SUFFIX_ORDER[b[0]]
    if ak != bk:
        return -1 if ak < bk else 1
    if a[1] != b[1]:
        return -1 if a[1] < b[1] else 1
    return 0


def _crane_digit_run_ok(run: str) -> bool:
    # A run of digits in either is at most 9 digits long and may have leading zeros.
    # (spec states this constraint)
    return len(run) <= 9


def parse_crane_version(v: Any) -> dict[str, Any] | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    s = v
    epoch = 0
    if ":" in s:
        ep, rest = s.split(":", 1)
        if not _is_number_token(ep):
            return None
        epoch = int(ep)
        s = rest
    # split revision: last '-' separates revision from upstream, but upstream must start with digit
    # revision is optional
    if "-" in s:
        # find split point such that upstream starts with digit and revision matches allowed chars
        # revision is after last '-' ? need to be careful: upstream may contain '-'
        # spec: "then an upstream part, then optionally `-` and a revision"
        # try last '-'
        up, rev = s.rsplit("-", 1)
        if rev == "" or not re.fullmatch(r"[0-9A-Za-z.+~]+", rev):
            # maybe '-' is part of? but '-' not allowed in upstream/revision chars per spec
            return None
    else:
        up, rev = s, "0"
    if up == "" or not up[0].isdigit():
        return None
    if not re.fullmatch(r"[0-9A-Za-z.+~]+", up):
        return None
    # validate digit run lengths
    for part in (up, rev):
        i = 0
        while i < len(part):
            if part[i].isdigit():
                j = i
                while j < len(part) and part[j].isdigit():
                    j += 1
                if not _crane_digit_run_ok(part[i:j]):
                    return None
                i = j
            else:
                i += 1
    return {"epoch": epoch, "upstream": up, "revision": rev}


def _crane_split(part: str) -> list[tuple[str, str]]:
    # alternating runs: non-digit (maybe empty), digit (maybe empty), ...
    runs: list[tuple[str, str]] = []
    i = 0
    while i < len(part):
        # non-digit run
        j = i
        while j < len(part) and not part[j].isdigit():
            j += 1
        nd = part[i:j]
        k = j
        while k < len(part) and part[k].isdigit():
            k += 1
        dg = part[j:k]
        runs.append(("nd", nd))
        runs.append(("d", dg))
        i = k
    if i == 0:
        runs.append(("nd", ""))
        runs.append(("d", ""))
    # ensure ends properly? spec: split into alternating runs... to the end
    # our loop produces nd,d pairs covering all chars
    # but if ends with non-digit, we still appended empty digit run - that's fine (represents end)
    # actually need to not invent extra; better trim trailing empty digit run only when not present
    # Simpler: construct exactly as alternating starting with non-digit
    return runs


def _crane_char_order(c: str) -> tuple[int, Any]:
    # ~ is older than the end of a run, which is older than any letter; letters are older than '.', older than '+'
    # letters compare as strings
    if c == "~":
        return (0, "~")
    if c.isalpha():
        # letters older than '.' and '+' and compare as strings among themselves
        return (2, c)
    if c == ".":
        return (3, ".")
    if c == "+":
        return (4, "+")
    # shouldn't happen given allowed chars
    return (5, c)


def _cmp_crane_non_digit(a: str, b: str) -> int:
    # compare character by character. ~ < end-of-run < letters < . < +
    # letters compare as strings
    n = max(len(a), len(b))
    for i in range(n):
        if i >= len(a) and i >= len(b):
            return 0
        if i >= len(a):
            # a ended, b has char
            ca = None
        else:
            ca = a[i]
        if i >= len(b):
            cb = None
        else:
            cb = b[i]
        if ca is None and cb is None:
            return 0
        if ca is None:
            # end of run vs cb
            # end is older than any letter, but ~ is older than end; '.' and '+' are newer than letters so also newer than end
            if cb == "~":
                return 1  # end is newer than ~? wait: '~' is older than the end of a run
            # end older than letters . +
            return -1
        if cb is None:
            if ca == "~":
                return -1
            return 1
        if ca == cb:
            continue
        oa = _crane_char_order(ca)
        ob = _crane_char_order(cb)
        if oa != ob:
            return -1 if oa < ob else 1
    return 0


def _cmp_crane_part(a: str, b: str) -> int:
    ra = _crane_split(a)
    rb = _crane_split(b)
    n = max(len(ra), len(rb))
    for i in range(n):
        ta, va = ra[i] if i < len(ra) else ("d" if (n and n>0) else "nd", "")
        tb, vb = rb[i] if i < len(rb) else ("d", "")
        # normalize missing
        if i >= len(ra):
            ta, va = ("nd", "") if (i % 2 == 0) else ("d", "")
        if i >= len(rb):
            tb, vb = ("nd", "") if (i % 2 == 0) else ("d", "")
        if ta != tb:
            # should not happen
            pass
        if ta == "nd":
            c = _cmp_crane_non_digit(va, vb)
            if c != 0:
                return c
        else:
            # digit runs compare as numbers; empty run is 0
            ai = int(va) if va != "" else 0
            bi = int(vb) if vb != "" else 0
            if ai != bi:
                return -1 if ai < bi else 1
    return 0


def parse_version_for_ecosystem(ecosystem: str, v: Any) -> Any | None:
    if not isinstance(v, str) or len(v) > 64:
        return None
    if ecosystem == "plain":
        return parse_plain_version(v)
    if ecosystem == "wren":
        return parse_wren_version(v)
    if ecosystem == "heron":
        return parse_heron_version(v)
    if ecosystem == "crane":
        return parse_crane_version(v)
    return None


def is_version_for_ecosystem(ecosystem: str, v: Any) -> bool:
    return parse_version_for_ecosystem(ecosystem, v) is not None


def version_cmp_ecosystem(ecosystem: str, a: str, b: str) -> int:
    if ecosystem == "plain":
        pa = parse_plain_version(a); pb = parse_plain_version(b)
        assert pa is not None and pb is not None
        return (pa > pb) - (pa < pb)
    if ecosystem == "wren":
        pa = parse_wren_version(a); pb = parse_wren_version(b)
        assert pa is not None and pb is not None
        if pa["core"] != pb["core"]:
            return -1 if pa["core"] < pb["core"] else 1
        return _cmp_wren_pre(pa["pre"], pb["pre"])
    if ecosystem == "heron":
        pa = parse_heron_version(a); pb = parse_heron_version(b)
        assert pa is not None and pb is not None
        if pa["epoch"] != pb["epoch"]:
            return -1 if pa["epoch"] < pb["epoch"] else 1
        cr = _cmp_heron_release(pa["release"], pb["release"])
        if cr != 0:
            return cr
        return _cmp_heron_suffix(pa["suffix"], pb["suffix"])
    if ecosystem == "crane":
        pa = parse_crane_version(a); pb = parse_crane_version(b)
        assert pa is not None and pb is not None
        if pa["epoch"] != pb["epoch"]:
            return -1 if pa["epoch"] < pb["epoch"] else 1
        cu = _cmp_crane_part(pa["upstream"], pb["upstream"])
        if cu != 0:
            return cu
        return _cmp_crane_part(pa["revision"], pb["revision"])
    raise ValueError(ecosystem)


def same_version(ecosystem: str, a: str, b: str) -> bool:
    return version_cmp_ecosystem(ecosystem, a, b) == 0


def version_display(v: str) -> str:
    return v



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
    init_deps = {dep_id: {"deployment_id": dep_id, "team_id": d["team_id"], "criticality": d["criticality"], "windows": list(d["windows"])} for dep_id,d in norm_deps.items()}
    state = initial_state()
    state["teams"] = norm_teams
    state["deployments"] = norm_deps
    state["initial_deployments"] = init_deps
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
    token = obj["token"]
    day = obj["day"]
    team_id = obj.get("team_id")
    if not is_non_empty_string(token):
        return None, err("validation_failed", "token must be non-empty string", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "day must be integer >= 0", 422)
    if team_id is not None and not is_id_string(team_id):
        return None, err("validation_failed", "invalid team_id", 422)

    role = None
    if "role" in obj:
        rv = obj["role"]
        if rv not in ("feed", "scanner", "team"):
            return None, err("validation_failed", "invalid role", 422)
        role = rv
    else:
        selectors = []
        if "feed" in obj:
            if obj["feed"] is not True:
                return None, err("validation_failed", "invalid feed selector", 422)
            selectors.append("feed")
        if "scanner" in obj:
            if obj["scanner"] is not True:
                return None, err("validation_failed", "invalid scanner selector", 422)
            selectors.append("scanner")
        if team_id is not None:
            selectors.append("team")
        if len(selectors) != 1:
            return None, err("validation_failed", "must name exactly one of role, feed or scanner, and team_id", 422)
        role = selectors[0]

    if role == "team" and team_id is None:
        return None, err("validation_failed", "team role requires team_id", 422)
    if role in ("feed", "scanner") and team_id is not None and "role" in obj:
        # allow but ignore? better be strict only when ambiguous; keep simple
        pass
    return {"role": role, "team_id": team_id, "token": token, "day": day}, None


def normalize_requires(requires: Any, ecosystem: str, package: str) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(requires, list) or len(requires) > 10:
        return None, "requires must be list of up to 10 items"
    seen: set[str] = set()
    out=[]
    for req in requires:
        if not isinstance(req, dict) or not validate_no_unknown(req, {"package", "range"}):
            return None, "invalid requirement"
        if "package" not in req or "range" not in req:
            return None, "missing requirement field"
        rpkg=req["package"]
        if not is_pkg_name(rpkg):
            return None, "invalid required package name"
        if rpkg == package:
            return None, "requirement cannot name own package"
        if rpkg in seen:
            return None, "duplicate required package"
        seen.add(rpkg)
        rr,msg = normalize_range(req["range"], ecosystem)
        if msg is not None:
            return None, msg
        out.append({"package": rpkg, "range": rr})
    return out, None

def normalize_release(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"ecosystem", "package", "version", "day", "requires"}):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in ("package", "version", "day")):
        return None, err("validation_failed", "missing field", 422)
    eco = normalize_ecosystem(obj.get("ecosystem"), default_plain=True)
    if eco is None:
        return None, err("validation_failed", "invalid ecosystem", 422)
    pkg = obj["package"]
    ver = obj["version"]
    day = obj["day"]
    if not is_pkg_name(pkg):
        return None, err("validation_failed", "invalid package name", 422)
    if not is_version_for_ecosystem(eco, ver):
        return None, err("validation_failed", "invalid version", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    reqs,msg = normalize_requires(obj.get("requires", []), eco, pkg)
    if msg is not None:
        return None, err("validation_failed", msg, 422)
    return {"ecosystem": eco, "package": pkg, "version": ver, "day": day, "requires": reqs}, None


def normalize_range(r: Any, ecosystem: str) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(r, dict):
        return None, "range must be object"
    if not validate_no_unknown(r, {"introduced", "fixed"}):
        return None, "unknown field in range"
    if "introduced" not in r or "fixed" not in r:
        return None, "missing range field"
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and not is_version_for_ecosystem(ecosystem, intro):
        return None, "invalid introduced"
    if fixed is not None and not is_version_for_ecosystem(ecosystem, fixed):
        return None, "invalid fixed"
    if intro is not None and fixed is not None and version_cmp_ecosystem(ecosystem, intro, fixed) >= 0:
        return None, "introduced must be older than fixed"
    return {"introduced": intro, "fixed": fixed}, None


def normalize_advisory(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    allowed = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"}
    if not validate_no_unknown(obj, allowed):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in ("advisory_id", "package", "ranges", "severity", "likelihood", "day")):
        return None, err("validation_failed", "missing field", 422)
    eco = normalize_ecosystem(obj.get("ecosystem"), default_plain=True)
    if eco is None:
        return None, err("validation_failed", "invalid ecosystem", 422)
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
        nr, msg = normalize_range(r, eco)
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
        "ecosystem": eco,
        "package": pkg,
        "ranges": norm_ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }, None


def normalize_exploited_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day", "since"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj:
        return None, err("validation_failed", "missing field", 422)
    day = obj["day"]
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    since = obj.get("since")
    if since is not None:
        if not parse_int(since, 0, day):
            return None, err("validation_failed", "invalid since", 422)
    return {"day": day, "since": since}, None


def normalize_amendment_body(obj: Any, ecosystem: str) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day", "ranges", "severity"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj:
        return None, err("validation_failed", "missing field", 422)
    if "ranges" not in obj and "severity" not in obj:
        return None, err("validation_failed", "must include ranges or severity", 422)
    day = obj["day"]
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    out: dict[str, Any] = {"day": day}
    if "ranges" in obj:
        ranges = obj["ranges"]
        if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
            return None, err("validation_failed", "ranges must have 1-10 items", 422)
        norm_ranges = []
        for r in ranges:
            nr, msg = normalize_range(r, ecosystem)
            if msg is not None:
                return None, err("validation_failed", msg, 422)
            norm_ranges.append(nr)
        out["ranges"] = norm_ranges
    if "severity" in obj:
        sev = obj["severity"]
        if not parse_int(sev, 0, 100):
            return None, err("validation_failed", "invalid severity", 422)
        out["severity"] = sev
    return out, None


def normalize_withdrawal_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"day"}):
        return None, err("validation_failed", "unknown field", 422)
    if "day" not in obj:
        return None, err("validation_failed", "missing field", 422)
    if not parse_int(obj["day"], 0, None):
        return None, err("validation_failed", "invalid day", 422)
    return {"day": obj["day"]}, None


def normalize_acceptance_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"deployment_id", "advisory_id", "until", "day"}):
        return None, err("validation_failed", "unknown field", 422)
    for k in ("deployment_id", "advisory_id", "until", "day"):
        if k not in obj:
            return None, err("validation_failed", "missing field", 422)
    dep_id = obj["deployment_id"]
    adv_id = obj["advisory_id"]
    until = obj["until"]
    day = obj["day"]
    if not is_id_string(dep_id):
        return None, err("validation_failed", "invalid deployment_id", 422)
    if not is_id_string(adv_id):
        return None, err("validation_failed", "invalid advisory_id", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    if not parse_int(until, 0, None):
        return None, err("validation_failed", "invalid until", 422)
    if until < day:
        return None, err("validation_failed", "until must be >= day", 422)
    return {"deployment_id": dep_id, "advisory_id": adv_id, "until": until, "day": day}, None


def release_key(ecosystem: str, package: str, version: str) -> tuple[str, str, str]:
    # same version means neither older than other
    return (ecosystem, package, version)


def has_release(state: dict[str, Any], ecosystem: str, package: str, version: str) -> bool:
    for r in state.get("releases", []):
        if r.get("ecosystem", "plain") == ecosystem and r.get("package") == package and same_version(ecosystem, r.get("version", ""), version):
            return True
    return False


def find_release(state: dict[str, Any], ecosystem: str, package: str, version: str) -> dict[str, Any] | None:
    for r in state.get("releases", []):
        if r.get("ecosystem", "plain") == ecosystem and r.get("package") == package and same_version(ecosystem, r.get("version", ""), version):
            return r
    return None


def is_yanked(state: dict[str, Any], ecosystem: str, package: str, version: str) -> bool:
    for y in state.get("yanks", []):
        if y.get("ecosystem") == ecosystem and y.get("package") == package and same_version(ecosystem, y.get("version", ""), version):
            return True
    return False


def advisory_response_record(adv: dict[str, Any]) -> dict[str, Any]:
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv.get("ecosystem", "plain"),
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv.get("exploited_day"),
        "amended_day": adv.get("amended_day"),
        "withdrawn_day": adv.get("withdrawn_day"),
    }


def version_in_ranges(ecosystem: str, v: str, ranges: list[dict[str, Any]]) -> bool:
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        ok = True
        if intro is not None:
            if version_cmp_ecosystem(ecosystem, v, intro) < 0:
                ok = False
        if ok and fixed is not None:
            if not (version_cmp_ecosystem(ecosystem, v, fixed) < 0):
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
        "ecosystem": adv.get("ecosystem", "plain"),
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
    pkgs = {}
    for p in dep.get("packages", []):
        if isinstance(p, dict) and "package" in p and "version" in p:
            eco = p.get("ecosystem", "plain")
            pkgs[(eco, p["package"])] = p["version"]
    existing = {exposure_key(e): e for e in state.get("exposures", []) if e.get("deployment_id") == deployment_id}
    keep_other = [e for e in state.get("exposures", []) if e.get("deployment_id") != deployment_id]
    new_list: list[dict[str, Any]] = []
    for adv_id, adv in state.get("advisories", {}).items():
        eco = adv.get("ecosystem", "plain")
        pkg = adv.get("package")
        if (eco, pkg) not in pkgs:
            continue
        ver = pkgs[(eco, pkg)]
        if version_in_ranges(eco, ver, adv.get("ranges", [])):
            k = (deployment_id, adv_id)
            if k in existing:
                ex = existing[k]
                ex["version"] = ver
                ex["package"] = pkg
                ex["ecosystem"] = eco
                ex["exploited"] = adv.get("exploited_day") is not None
                new_list.append(ex)
            else:
                new_list.append(make_exposure_record(dep, adv, ver, event_day))
    state["exposures"] = keep_other + new_list


def recompute_exposures_for_advisory(state: dict[str, Any], advisory_id: str, event_day: int) -> None:
    adv = state.get("advisories", {}).get(advisory_id)
    if adv is None:
        return
    eco = adv.get("ecosystem", "plain")
    pkg = adv.get("package")
    existing = {exposure_key(e): e for e in state.get("exposures", []) if e.get("advisory_id") == advisory_id}
    keep_other = [e for e in state.get("exposures", []) if e.get("advisory_id") != advisory_id]
    new_list: list[dict[str, Any]] = []
    for dep_id, dep in state.get("deployments", {}).items():
        pkgs = {}
        for p in dep.get("packages", []):
            if isinstance(p, dict) and "package" in p and "version" in p:
                pkgs[(p.get("ecosystem", "plain"), p["package"])] = p["version"]
        if (eco, pkg) not in pkgs:
            continue
        ver = pkgs[(eco, pkg)]
        if version_in_ranges(eco, ver, adv.get("ranges", [])):
            k = (dep_id, advisory_id)
            if k in existing:
                ex = existing[k]
                ex["version"] = ver
                ex["package"] = pkg
                ex["ecosystem"] = eco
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


def normalize_package_entry(p: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(p, dict) or not validate_no_unknown(p, {"ecosystem", "package", "version"}):
        return None, "invalid package entry"
    if "package" not in p or "version" not in p:
        return None, "missing package/version"
    eco = normalize_ecosystem(p.get("ecosystem"), default_plain=True)
    if eco is None:
        return None, "invalid ecosystem"
    name = p["package"]
    ver = p["version"]
    if not is_pkg_name(name):
        return None, "invalid package name"
    if not is_version_for_ecosystem(eco, ver):
        return None, "invalid version"
    return {"ecosystem": eco, "package": name, "version": ver}, None


def deployment_record(dep: dict[str, Any]) -> dict[str, Any]:
    pkgs = dep.get("packages", [])
    norm = []
    for p in pkgs:
        if isinstance(p, dict) and "package" in p and "version" in p:
            eco = p.get("ecosystem", "plain")
            norm.append({"ecosystem": eco, "package": p["package"], "version": p["version"]})
    norm.sort(key=lambda x: (x["ecosystem"], x["package"]))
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
    seen: set[tuple[str, str]] = set()
    norm_pkgs = []
    for p in packages:
        np, msg = normalize_package_entry(p)
        if msg is not None:
            return None, err("validation_failed", msg, 422)
        assert np is not None
        key = (np["ecosystem"], np["package"])
        if key in seen:
            return None, err("validation_failed", "duplicate package", 422)
        seen.add(key)
        norm_pkgs.append(np)
    norm_pkgs.sort(key=lambda x: (x["ecosystem"], x["package"]))
    return {"day": day, "packages": norm_pkgs}, None


@app.get("/deployments/{deployment_id}")
async def get_deployment(deployment_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        if caller["kind"] not in ("team", "ops"):
            return err("forbidden", "caller not allowed", 403)
        if not is_id_string(deployment_id):
            return err("validation_failed", "invalid deployment_id", 422)
        deployment = state.get("deployments", {}).get(deployment_id)
        if deployment is None:
            return err("not_found", "deployment not found", 404)
        if caller["kind"] == "team" and caller.get("team_id") != deployment.get("team_id"):
            return err("not_found", "deployment not found", 404)

        q = request.query_params
        for k in q.keys():
            if k not in {"as_of", "known"}:
                return err("validation_failed", "unknown query parameter", 422)
        as_of_raw = q.get("as_of")
        known_raw = q.get("known")
        if as_of_raw is None:
            if known_raw is not None:
                return err("validation_failed", "known requires as_of", 422)
            return JSONResponse(status_code=200, content={"deployment": deployment_record(deployment)})
        if not isinstance(as_of_raw, str) or not re.fullmatch(r"-?[0-9]+", as_of_raw):
            return err("validation_failed", "invalid as_of", 422)
        as_of = int(as_of_raw)
        if as_of < 0 or as_of > int(state.get("highest_day", 0)) or as_of < int(state.get("min_as_of", 0)):
            return err("validation_failed", "invalid as_of", 422)
        known = None
        if known_raw is not None:
            if not isinstance(known_raw, str) or not re.fullmatch(r"-?[0-9]+", known_raw):
                return err("validation_failed", "invalid known", 422)
            known = int(known_raw)
            if known < as_of or known > int(state.get("highest_day", 0)) or known < int(state.get("min_as_of", 0)):
                return err("validation_failed", "invalid known", 422)
        source = state_view_at_known(state, known) if known is not None else state
        dep_view = deployment_at_day(source, deployment_id, as_of)
        if dep_view is None:
            return err("not_found", "deployment not found", 404)
        return JSONResponse(status_code=200, content={"deployment": deployment_record(dep_view)})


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

        highest = int(state.get("highest_day", 0))
        min_day = max(0, highest - 14, int(state.get("min_as_of", 0)))
        # after stage-1/2/3 import min_as_of is set to imported highest day; scans before it are stale
        if parsed["day"] < min_day:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than allowed scan day")

        # unknown release check (state needed)
        for pkg in parsed["packages"]:
            if not has_release(state, pkg["ecosystem"], pkg["package"], pkg["version"]):
                return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "unknown_release", "package version not released")

        deployment["packages"] = parsed["packages"]
        # last_scan_day is highest scan day
        if deployment.get("last_scan_day") is None or parsed["day"] > int(deployment.get("last_scan_day")):
            deployment["last_scan_day"] = parsed["day"]
        seq = record_event(state, "scan", parsed["day"], deployment_id=deployment_id, packages=[dict(p) for p in parsed["packages"]])
        state.setdefault("scan_history", []).append({"deployment_id": deployment_id, "day": parsed["day"], "packages":[dict(p) for p in parsed["packages"]], "seq": seq})
        recompute_exposures_for_deployment(state, deployment_id, parsed["day"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"deployment": deployment_record(deployment)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


def acceptance_covers(state: dict[str, Any], deployment_id: str, advisory_id: str, day: int, known: int | None = None) -> int | None:
    best = None
    for ac in state.get("acceptances", []):
        if ac.get("deployment_id") != deployment_id or ac.get("advisory_id") != advisory_id:
            continue
        if known is not None and int(ac.get("day", 0)) > known:
            # acceptance request made after known cutoff? but view should be prefiltered; keep safe
            pass
        frm = int(ac.get("from", 0))
        until = int(ac.get("until", 0))
        if frm <= day <= until:
            if best is None or until > best:
                best = until
    return best


def exposure_response(e: dict[str, Any], as_of_day: int, accepted_until: int | None = None) -> dict[str, Any]:
    adv = e.get("_adv")
    if adv is not None:
        exploited_day = adv.get("exploited_day")
        exploited = exploited_day is not None and int(exploited_day) <= as_of_day
        overdue = as_of_day > e["fix_by"]
    elif "overdue" in e:
        exploited = bool(e.get("exploited", False))
        overdue = bool(e.get("overdue"))
    else:
        exploited = bool(e.get("exploited", False))
        overdue = as_of_day > int(e.get("fix_by", 0))
    if accepted_until is None:
        accepted_until = e.get("accepted_until")
    accepted = accepted_until is not None and int(accepted_until) >= as_of_day
    if accepted:
        overdue = False
    return {
        "deployment_id": e["deployment_id"],
        "advisory_id": e["advisory_id"],
        "ecosystem": e.get("ecosystem", "plain"),
        "package": e["package"],
        "version": e["version"],
        "via": e.get("via", []),
        "opened_day": e["opened_day"],
        "fix_by": e["fix_by"],
        "exploited": exploited,
        "overdue": overdue,
        "accepted_until": accepted_until,
    }


def advisory_at_day(adv: dict[str, Any], day: int) -> dict[str, Any] | None:
    pub = int(adv.get("published_day", 0))
    if day < pub:
        return None
    withdrawn = adv.get("withdrawn_day")
    if withdrawn is not None and int(withdrawn) <= day:
        # withdrawn from then on; but check if withdrawn day is > day? "From then on..." means from withdrawal day onward? 
        # Spec: "A withdrawal carries day only. From then on, the advisory exposes nothing." 
        # so on withdrawal day and after, no exposure.
        return None
    # determine ranges/severity as of day (last amendment up to day, else published)
    ranges = adv.get("published_ranges", adv.get("ranges", []))
    severity = int(adv.get("published_severity", adv.get("severity", 0)))
    # apply amendments in order of day/seq; we don't store amendment history list, but can infer from events if present
    # fallback: use current if amended_day is None or > day? Not enough. We'll use amendment_history when present.
    for am in adv.get("amendment_history", []):
        ad = int(am.get("day", 0))
        if ad <= day:
            if "ranges" in am:
                ranges = am["ranges"]
            if "severity" in am:
                severity = int(am["severity"])
    # if no amendment_history, but amended_day exists and <= day, current ranges/severity are the amended ones
    if not adv.get("amendment_history"):
        amended = adv.get("amended_day")
        if amended is not None and int(amended) <= day:
            ranges = adv.get("ranges", ranges)
            severity = int(adv.get("severity", severity))
        elif amended is not None and int(amended) > day:
            # amended after day -> use published
            ranges = adv.get("published_ranges", adv.get("ranges", ranges))
            severity = int(adv.get("published_severity", adv.get("severity", severity)))
    a = dict(adv)
    a["ranges"] = ranges
    a["severity"] = severity
    return a


def advisory_moments(adv: dict[str, Any], as_of: int) -> list[int]:
    pts = []
    pub = int(adv.get("published_day", 0))
    if pub <= as_of:
        pts.append(pub)
    for am in adv.get("amendment_history", []):
        d = int(am.get("day", 0))
        if d <= as_of:
            pts.append(d)
    wd = adv.get("withdrawn_day")
    if wd is not None and int(wd) <= as_of:
        pts.append(int(wd))
    return sorted(set(pts))


def compute_exposures_as_of(state: dict[str, Any], as_of: int, known: int | None = None) -> list[dict[str, Any]]:
    source = state
    if known is not None:
        source = state_view_at_known(state, known)
    out = []
    for dep_id in source.get("deployments", {}).keys():
        dep_view = deployment_at_day(source, dep_id, as_of)
        if dep_view is None:
            continue
        pkg_map = packages_map(dep_view.get("packages", []))
        scan_days = sorted({int(s.get("day",0)) for s in source.get("scan_history", []) if s.get("deployment_id")==dep_id and int(s.get("day",0)) <= as_of})
        # also include scan days from events? scan_history has them
        for adv_id, adv in source.get("advisories", {}).items():
            pub = int(adv.get("published_day", 0))
            if pub > as_of:
                continue
            withdrawn = adv.get("withdrawn_day")
            eco = adv.get("ecosystem","plain")
            pkg = adv.get("package")
            # moments where advisory state or deployment state may change
            points = set([pub])
            for d in scan_days:
                if pub <= d <= as_of:
                    points.add(d)
            for d in advisory_moments(adv, as_of):
                points.add(d)
            # also include day after withdrawal? no need
            # if withdrawn before pub? ignore
            points = sorted([d for d in points if d <= as_of])
            if not points:
                continue

            def exposed_ver_at(d:int):
                dv = deployment_at_day(source, dep_id, d)
                pm = packages_map(dv.get("packages", [])) if dv else {}
                if (eco,pkg) not in pm:
                    return (False, None)
                v = pm[(eco,pkg)]
                a = advisory_at_day(adv, d)
                if a is None:
                    return (False, v)
                return (version_in_ranges(eco, v, a.get("ranges", [])), v)

            currently_open=False
            opened=None
            # walk points in order
            for d in points:
                if d < pub:
                    continue
                is_exp, _ = exposed_ver_at(d)
                if is_exp and not currently_open:
                    currently_open=True
                    opened=d
                elif (not is_exp) and currently_open:
                    currently_open=False
                    opened=None
            # but also need to consider state at as_of (may not be in points if no scan/amendment)
            is_exp_now, ver_now = exposed_ver_at(as_of)
            # recompute opened by walking chronologically through all relevant days including as_of
            if True:
                pts2 = sorted(set(points + [as_of]))
                currently_open=False; opened=None
                for d in pts2:
                    if d < pub: 
                        continue
                    is_exp,_ = exposed_ver_at(d)
                    if is_exp and not currently_open:
                        currently_open=True; opened=d
                    elif (not is_exp) and currently_open:
                        currently_open=False; opened=None
                # after walk, currently_open reflects state at as_of
            if not currently_open or opened is None or not is_exp_now or ver_now is None:
                continue
            # severity on day read = as_of
            adv_day = advisory_at_day(adv, as_of)
            if adv_day is None:
                continue
            severity_day = int(adv_day.get("severity", adv.get("severity", 0)))
            fix_by = opened + fix_by_days(severity_day)
            exploited_day = adv.get("exploited_day")
            exploited = exploited_day is not None and int(exploited_day) <= as_of
            overdue = as_of > fix_by
            accepted_until = acceptance_covers(source, dep_id, adv_id, as_of)
            if accepted_until is not None and accepted_until >= as_of:
                overdue = False
            out.append({
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "version": ver_now,
                "via": via_for_package(source, pkg_map, eco, pkg, as_of=as_of),
                "opened_day": opened,
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue,
                "accepted_until": accepted_until,
                "_adv": adv_day,
            })
    out.sort(key=lambda e:(e["deployment_id"], e["advisory_id"]))
    return out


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
        allowed_q = {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
        for k in q.keys():
            if k not in allowed_q:
                return err("validation_failed", "unknown query parameter", 422)
        deployment_id = q.get("deployment_id")
        ecosystem = q.get("ecosystem")
        limit_raw = q.get("limit")
        after = q.get("after")
        as_of_raw = q.get("as_of")
        known_raw = q.get("known")
        limit = 100
        if limit_raw is not None:
            if not isinstance(limit_raw, str) or not re.fullmatch(r"-?[0-9]+", limit_raw):
                return err("validation_failed", "invalid limit", 422)
            limit = int(limit_raw)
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

        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            return err("validation_failed", "invalid ecosystem", 422)

        as_of = int(state.get("highest_day", 0))
        if as_of_raw is not None:
            if not isinstance(as_of_raw, str) or not re.fullmatch(r"-?[0-9]+", as_of_raw):
                return err("validation_failed", "invalid as_of", 422)
            as_of = int(as_of_raw)
            if as_of < 0 or as_of > int(state.get("highest_day", 0)):
                return err("validation_failed", "invalid as_of", 422)
            if as_of < int(state.get("min_as_of", 0)):
                return err("validation_failed", "invalid as_of", 422)
        # known validation after as_of
        known = None
        if known_raw is not None:
            if as_of_raw is None:
                return err("validation_failed", "known requires as_of", 422)
            if not isinstance(known_raw, str) or not re.fullmatch(r"-?[0-9]+", known_raw):
                return err("validation_failed", "invalid known", 422)
            known = int(known_raw)
            if known < as_of or known > int(state.get("highest_day", 0)):
                return err("validation_failed", "invalid known", 422)
            if known < int(state.get("min_as_of", 0)):
                return err("validation_failed", "invalid known", 422)

        if deployment_id is not None:
            if not is_id_string(deployment_id):
                return err("validation_failed", "invalid deployment_id", 422)
            dep = state.get("deployments", {}).get(deployment_id)
            if dep is None:
                return err("not_found", "deployment not found", 404)
            if caller["kind"] == "team" and caller.get("team_id") != dep.get("team_id"):
                return err("not_found", "deployment not found", 404)

        exposures = compute_exposures_as_of(state, as_of, known=known)

        if caller["kind"] == "team":
            team_id = caller.get("team_id")
            own = {d["deployment_id"] for d in state.get("deployments", {}).values() if d.get("team_id") == team_id}
            exposures = [e for e in exposures if e.get("deployment_id") in own]
        if deployment_id is not None:
            exposures = [e for e in exposures if e.get("deployment_id") == deployment_id]
        if ecosystem is not None:
            exposures = [e for e in exposures if e.get("ecosystem", "plain") == ecosystem]

        exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        if after_key is not None:
            exposures = [e for e in exposures if (e["deployment_id"], e["advisory_id"]) > after_key]

        page = exposures[:limit]
        has_more = len(exposures) > limit
        return JSONResponse(status_code=200, content={"exposures": [exposure_response(e, as_of, e.get("accepted_until")) for e in page], "has_more": has_more})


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
    adv_day = exposure.get("_adv") or advisory_at_day(adv, day) or adv
    severity = int(adv_day.get("severity", exposure.get("severity", 0)))
    exploited_day = adv_day.get("exploited_day", adv.get("exploited_day"))
    exploited_mult = 10 if (exploited_day is not None and int(exploited_day) <= day) else 1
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




def release_requires(state: dict[str, Any], ecosystem: str, package: str, version: str, as_of: int | None = None) -> list[dict[str, Any]]:
    rel = find_release(state, ecosystem, package, version)
    if rel is None:
        return []
    if as_of is not None and int(rel.get("day", 0)) > as_of:
        return []
    reqs = rel.get("requires", [])
    return reqs if isinstance(reqs, list) else []


def packages_map(packages: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    out = {}
    for p in packages or []:
        if isinstance(p, dict) and "package" in p and "version" in p:
            out[(p.get("ecosystem","plain"), p["package"])] = p["version"]
    return out


def deployment_at_day(state: dict[str, Any], deployment_id: str, as_of: int) -> dict[str, Any] | None:
    dep = state.get("deployments", {}).get(deployment_id)
    if dep is None:
        return None
    init = (state.get("initial_deployments", {}) or {}).get(deployment_id, dep)
    out = {
        "deployment_id": deployment_id,
        "team_id": dep.get("team_id"),
        "criticality": init.get("criticality", dep.get("criticality", 1)),
        "windows": list(init.get("windows", dep.get("windows", []))),
        "packages": [],
        "last_scan_day": None,
    }
    for ch in state.get("change_history", []):
        if ch.get("deployment_id") != deployment_id:
            continue
        d = int(ch.get("day", 0))
        if d <= as_of:
            if "criticality" in ch: out["criticality"] = ch["criticality"]
            if "windows" in ch: out["windows"] = list(ch["windows"])
    best = None
    for sc in state.get("scan_history", []):
        if sc.get("deployment_id") != deployment_id:
            continue
        d = int(sc.get("day", 0))
        if d <= as_of and (best is None or d >= int(best.get("day", 0))):
            best = sc
    if best is not None:
        out["packages"] = [dict(p) for p in best.get("packages", [])]
        out["last_scan_day"] = int(best.get("day"))
    else:
        # fallback to current if no history (e.g. imported stage1/2 minimal)
        if int(dep.get("last_scan_day") or -1) <= as_of and dep.get("last_scan_day") is not None:
            out["packages"] = [dict(p) for p in dep.get("packages", [])]
            out["last_scan_day"] = dep.get("last_scan_day")
    return out


def requirements_hold_for_deployment(state: dict[str, Any], pkg_map: dict[tuple[str,str], str], as_of: int | None = None) -> bool:
    for (eco, pkg), ver in pkg_map.items():
        for req in release_requires(state, eco, pkg, ver, as_of=as_of):
            rpkg = req.get("package")
            rr = req.get("range", {})
            if (eco, rpkg) not in pkg_map:
                return False
            if not version_in_ranges(eco, pkg_map[(eco, rpkg)], [rr]):
                return False
    return True


def via_for_package(state: dict[str, Any], pkg_map: dict[tuple[str,str], str], ecosystem: str, package: str, as_of: int | None = None) -> list[str]:
    target=(ecosystem, package)
    if target not in pkg_map:
        return []
    # graph from package to required packages present
    adj={}
    for (eco,pkg), ver in pkg_map.items():
        outs=[]
        for req in release_requires(state, eco, pkg, ver, as_of=as_of):
            rpkg=req.get("package")
            if (eco,rpkg) in pkg_map:
                outs.append((eco,rpkg))
        adj[(eco,pkg)]=outs
    # top-level: no other package requires it
    required=set()
    for src, outs in adj.items():
        for dst in outs:
            required.add(dst)
    tops=[k for k in pkg_map.keys() if k[0]==ecosystem and k not in required]
    tops.sort(key=lambda x:x[1])
    out=[]
    for t in tops:
        seen=set(); stack=[t]; found=False
        while stack:
            cur=stack.pop()
            if cur in seen: continue
            seen.add(cur)
            if cur==target:
                found=True; break
            for nxt in adj.get(cur,[]):
                if nxt not in seen: stack.append(nxt)
        if found:
            out.append(t[1])
    # dedupe
    res=[]
    for n in out:
        if n not in res: res.append(n)
    return res
def is_frozen(state: dict[str, Any], deployment_id: str, day: int) -> bool:
    for f in state.get("freezes", []):
        if f.get("deployment_id") == deployment_id and int(f.get("from", 0)) <= day <= int(f.get("until", -1)):
            return True
    return False


def released_versions_for_package(state: dict[str, Any], ecosystem: str, package: str) -> list[str]:
    vers: list[str] = []
    for r in state.get("releases", []):
        if r.get("ecosystem", "plain") == ecosystem and r.get("package") == package:
            v = r.get("version")
            if isinstance(v, str) and not any(same_version(ecosystem, v, x) for x in vers):
                vers.append(v)
    vers.sort(key=lambda x: version_sort_key(ecosystem, x))
    return vers


def version_sort_key(ecosystem: str, v: str):
    # provide sortable key via comparing by decorating; easier to use cmp in sort wrapper
    # We'll use functools.cmp_to_key at call sites.
    return v


def plan_slot_key(ecosystem: str, package: str, version: str) -> tuple:
    # For wren/heron/crane one (package, target version) consumes one slot across deployments.
    # "same version" means neither older than the other.
    # For plain, one slot per upgrade.
    if ecosystem == "plain":
        return ("plain", object())
    # normalize by representative: we will compare by same_version in counting
    return (ecosystem, package, version)


def count_plan_slots(upgrades: list[dict[str, Any]]) -> int:
    # count unique slots according to rules
    slots = []
    for u in upgrades:
        eco = u.get("ecosystem", "plain")
        if eco == "plain":
            slots.append(("plain", id(u)))
        else:
            # find existing slot with same ecosystem/package and same version
            found = False
            for s in slots:
                if isinstance(s, tuple) and len(s) == 4 and s[0] == eco and s[1] == u["package"] and same_version(eco, s[2], u["version"]):
                    found = True
                    break
            if not found:
                slots.append((eco, u["package"], u["version"], "slot"))
    # but need to avoid double counting same slot identity; above adds one per unique
    unique = []
    for s in slots:
        if s[0] == "plain":
            unique.append(s)
        else:
            eco, pkg, ver, _ = s
            if not any(x[0] == eco and x[1] == pkg and same_version(eco, x[2], ver) for x in unique if x[0] != "plain"):
                unique.append(s)
    return len(unique)


def upgrades_slot_count(upgrades: list[dict[str, Any]]) -> int:
    count = 0
    seen_non_plain: list[tuple[str, str, str]] = []
    for u in upgrades:
        eco = u.get("ecosystem", "plain")
        if eco == "plain":
            count += 1
        else:
            if not any(s[0] == eco and s[1] == u["package"] and same_version(eco, s[2], u["version"]) for s in seen_non_plain):
                seen_non_plain.append((eco, u["package"], u["version"]))
                count += 1
    return count


def _slot_for_upgrade(u: dict[str, Any], seen_non_plain: list[tuple[str, str, str]]) -> bool:
    eco = u.get("ecosystem", "plain")
    if eco == "plain":
        return True
    for s in seen_non_plain:
        if s[0] == eco and s[1] == u["package"] and same_version(eco, s[2], u["version"]):
            return False
    seen_non_plain.append((eco, u["package"], u["version"]))
    return True


def plan_upgrades(state: dict[str, Any], day: int, slots: int) -> list[dict[str, Any]]:
    from functools import cmp_to_key

    # precompute once
    base_exposures_all = compute_exposures_as_of(state, day)
    acc_cache = {}
    def is_accepted(dep_id, adv_id):
        k=(dep_id,adv_id)
        if k in acc_cache: return acc_cache[k]
        v = acceptance_covers(state, dep_id, adv_id, day)
        acc_cache[k] = v is not None and int(v) >= day
        return acc_cache[k]
    base_exposures = [ex for ex in base_exposures_all if not is_accepted(ex["deployment_id"], ex["advisory_id"])]

    dep_map = {dep_id: dep for dep_id, dep in state.get("deployments", {}).items()}
    adv_map = state.get("advisories", {})

    def dep_upgrades(plan, dep_id):
        return [u for u in plan if u["deployment_id"] == dep_id]

    def slots_used(plan):
        count=0; seen=[]
        for u in plan:
            eco=u.get("ecosystem","plain")
            if eco=="plain":
                count+=1
            else:
                if not any(s[0]==eco and s[1]==u["package"] and same_version(eco,s[2],u["version"]) for s in seen):
                    seen.append((eco,u["package"],u["version"])); count+=1
        return count

    def adds_slot(plan, cand):
        eco=cand.get("ecosystem","plain")
        if eco=="plain": return 1
        for u in plan:
            if u.get("ecosystem","plain")==eco and u["package"]==cand["package"] and same_version(eco,u["version"],cand["version"]):
                return 0
        return 1

    def requirements_hold_for_upgrade(state, pm, changed_keys, as_of=None):
        # validate requirements for changed packages and packages that require changed packages
        changed_set = set(changed_keys)
        # changed package's own requirements must hold
        for (eco,pkg) in changed_set:
            ver = pm.get((eco,pkg))
            if ver is None: 
                return False
            for req in release_requires(state, eco, pkg, ver, as_of=as_of):
                rpkg=req.get("package"); rr=req.get("range",{})
                if (eco,rpkg) not in pm: return False
                if not version_in_ranges(eco, pm[(eco,rpkg)], [rr]): return False
        # any package that requires a changed package must still be satisfied
        for (eco,pkg), ver in pm.items():
            if (eco,pkg) in changed_set: continue
            for req in release_requires(state, eco, pkg, ver, as_of=as_of):
                rpkg=req.get("package")
                if (eco,rpkg) in changed_set:
                    rr=req.get("range",{})
                    if (eco,rpkg) not in pm: return False
                    if not version_in_ranges(eco, pm[(eco,rpkg)], [rr]): return False
        return True

    def allowed_set(plan, dep, cand_list):
        dep_id=dep["deployment_id"]
        if is_frozen(state, dep_id, day) or not deployment_windows_include(dep, day):
            return False
        seen=set()
        for u in plan + cand_list:
            if u["deployment_id"]!=dep_id: continue
            k=(u.get("ecosystem","plain"), u["package"])
            if k in seen: return False
            seen.add(k)
        base = packages_map(dep.get("packages", []))
        for cand in cand_list:
            eco=cand.get("ecosystem","plain"); pkg=cand["package"]; ver=cand["version"]
            if (eco,pkg) not in base: return False
            rel=find_release(state, eco,pkg,ver)
            if rel is None or is_yanked(state, eco,pkg,rel["version"]): return False
            if version_cmp_ecosystem(eco, ver, base[(eco,pkg)]) <= 0: return False
        if slots_used(plan + cand_list) > slots:
            return False
        pm = dict(base)
        changed=[]
        for u in dep_upgrades(plan, dep_id) + cand_list:
            k=(u.get("ecosystem","plain"), u["package"])
            pm[k] = u["version"]
            changed.append(k)
        if not requirements_hold_for_upgrade(state, pm, changed, as_of=day):
            return False
        return True

    def closes_exposure(pm, adv, eco, pkg):
        if (eco,pkg) not in pm: return False
        a = advisory_at_day(adv, day) or adv
        return not version_in_ranges(eco, pm[(eco,pkg)], a.get("ranges", []))

    def list_open_exposures(plan):
        items=[]
        # use precomputed exposures
        for ex in base_exposures:
            dep=dep_map.get(ex["deployment_id"])
            adv=adv_map.get(ex["advisory_id"])
            if dep is None or adv is None: continue
            if is_frozen(state, dep["deployment_id"], day): continue
            if not deployment_windows_include(dep, day): continue
            eco=ex.get("ecosystem","plain"); pkg=ex["package"]
            base=packages_map(dep.get("packages", []))
            if (eco,pkg) not in base: continue
            pm=dict(base)
            for u in dep_upgrades(plan, dep["deployment_id"]):
                pm[(u.get("ecosystem","plain"),u["package"])]=u["version"]
            if closes_exposure(pm, adv, eco, pkg):
                continue
            # also skip if this exact (dep,eco,pkg) is no longer vulnerable after plan
            adv_day = advisory_at_day(adv, day) or adv
            ver = pm.get((eco,pkg))
            if ver is None or not version_in_ranges(eco, ver, adv_day.get("ranges", [])):
                continue
            items.append({"weight":exposure_weight(state,ex,day),"deployment_id":dep["deployment_id"],"advisory_id":ex["advisory_id"],"eco":eco,"pkg":pkg,"dep":dep,"adv":adv,"pm":pm})
        items.sort(key=lambda x:(-x["weight"],x["deployment_id"],x["advisory_id"]))
        return items

    ver_cache = {}
    def candidate_versions(dep, eco, pkg, current):
        k=(eco,pkg,current)
        if k in ver_cache: return ver_cache[k]
        vers=released_versions_for_package(state, eco, pkg)
        out=[]
        for v in vers:
            rel=find_release(state, eco,pkg,v)
            if rel is None: continue
            vv=rel["version"]
            try:
                newer = version_cmp_ecosystem(eco,vv,current) > 0
            except Exception:
                newer = vv != current
            if not newer: continue
            if is_yanked(state, eco,pkg,vv): continue
            if not any(same_version(eco,vv,x) for x in out):
                out.append(vv)
        try:
            out.sort(key=cmp_to_key(lambda a,b: version_cmp_ecosystem(eco,a,b)))
        except Exception:
            pass
        ver_cache[k]=out
        return out

    plan=[]
    guard=0
    while guard < 400:
        guard+=1
        items=list_open_exposures(plan)
        if not items: break
        added=False
        # pass 1: single-package upgrades (scan all open exposures)
        seen_keys=set()
        for item in items:
            dep=item["dep"]; eco=item["eco"]; pkg=item["pkg"]
            k=(dep["deployment_id"], eco, pkg)
            if k in seen_keys: continue
            seen_keys.add(k)
            if any(u["deployment_id"]==dep["deployment_id"] and u.get("ecosystem","plain")==eco and u["package"]==pkg for u in plan):
                continue
            cur=item["pm"].get((eco,pkg))
            if cur is None: continue
            pkg_items=[it2 for it2 in items if it2["deployment_id"]==dep["deployment_id"] and it2["eco"]==eco and it2["pkg"]==pkg]
            if not pkg_items:
                continue
            best_vv=None
            best_score=None
            for vv in candidate_versions(dep, eco, pkg, cur):
                cand={"deployment_id":dep["deployment_id"],"ecosystem":eco,"package":pkg,"version":vv}
                if not allowed_set(plan, dep, [cand]):
                    continue
                closes=0
                closes_w=0
                closes_trigger=False
                for it2 in pkg_items:
                    a = advisory_at_day(it2["adv"], day) or it2["adv"]
                    if not version_in_ranges(eco, vv, a.get("ranges", [])):
                        closes += 1
                        closes_w += int(it2["weight"])
                        if it2["advisory_id"] == item["advisory_id"]:
                            closes_trigger=True
                if closes <= 0:
                    continue
                score=(1 if closes_trigger else 0, closes, closes_w)
                if best_score is None or score > best_score or (score == best_score):
                    best_score=score
                    best_vv=vv
            if best_vv is not None:
                plan.append({"deployment_id":dep["deployment_id"],"ecosystem":eco,"package":pkg,"version":best_vv})
                added=True
                break
        if added:
            continue

        # pass 2: targeted search over all exposures, bounded by attempts
        attempts=0
        seen_dep_pkg=set()
        for item in items:
            dep=item["dep"]; eco=item["eco"]; pkg=item["pkg"]; adv=item["adv"]
            dep_id=dep["deployment_id"]
            dk=(dep_id, eco, pkg)
            if dk in seen_dep_pkg: continue
            seen_dep_pkg.add(dk)
            base=packages_map(dep.get("packages", []))
            pm=dict(base)
            for u in dep_upgrades(plan, dep_id): pm[(u.get("ecosystem","plain"),u["package"])]=u["version"]
            if closes_exposure(pm, adv, eco, pkg): continue
            if (eco,pkg) not in pm: continue
            target_cur=pm[(eco,pkg)]
            adv_day = advisory_at_day(adv, day) or adv
            all_cands = candidate_versions(dep,eco,pkg,target_cur)
            target_cands=[v for v in all_cands if not version_in_ranges(eco,v,adv_day.get("ranges",[]))]
            if not target_cands:
                # no version closes the top advisory; try versions that close any other same-pkg advisory
                same_pkg_advs2=[]
                for ex2 in base_exposures:
                    if ex2["deployment_id"]==dep_id and ex2.get("ecosystem","plain")==eco and ex2["package"]==pkg:
                        a2=adv_map.get(ex2["advisory_id"])
                        if a2 is not None:
                            same_pkg_advs2.append(advisory_at_day(a2, day) or a2)
                target_cands=[v for v in all_cands if any(not version_in_ranges(eco,v,a2.get("ranges",[])) for a2 in same_pkg_advs2)]
                if not target_cands:
                    continue
            # related packages
            related=[]
            for k,curv in pm.items():
                if k==(eco,pkg): continue
                rels=release_requires(state,k[0],k[1],curv, as_of=day)
                trels=release_requires(state,eco,pkg,target_cur, as_of=day)
                is_rel = (k[0]==eco) or any(r.get("package")==pkg for r in rels) or any(r.get("package")==k[1] for r in trels)
                if is_rel:
                    cvs=candidate_versions(dep,k[0],k[1],curv)
                    if cvs:
                        if len(cvs) > 8:
                            cvs = cvs[:4] + cvs[-4:]
                        related.append((k,cvs[:8]))
            def rel_score(k):
                rels=release_requires(state,k[0],k[1],pm.get(k), as_of=day)
                trels=release_requires(state,eco,pkg,target_cur, as_of=day)
                if any(r.get("package")==pkg for r in rels): return 0
                if any(r.get("package")==k[1] for r in trels): return 1
                if k[0]==eco: return 2
                return 3
            related.sort(key=lambda kv: rel_score(kv[0]))
            related=related[:8]
            best=None
            # target only
            for vv in target_cands[:20]:
                cand=[{"deployment_id":dep_id,"ecosystem":eco,"package":pkg,"version":vv}]
                attempts+=1
                if allowed_set(plan, dep, cand):
                    best=cand; break
            # target + 1
            if best is None:
                for vv in target_cands[:12]:
                    base_cand={"deployment_id":dep_id,"ecosystem":eco,"package":pkg,"version":vv}
                    for (k,cvs) in related[:7]:
                        for vv2 in cvs:
                            cand_list=[base_cand, {"deployment_id":dep_id,"ecosystem":k[0],"package":k[1],"version":vv2}]
                            attempts+=1
                            if allowed_set(plan, dep, cand_list):
                                best=cand_list; break
                        if best: break
                    if best: break
            # target + 2
            if best is None and related:
                import itertools
                for vv in target_cands[:8]:
                    base_cand={"deployment_id":dep_id,"ecosystem":eco,"package":pkg,"version":vv}
                    for combo in itertools.combinations(related[:6], 2):
                        l1=combo[0][1][:4]; l2=combo[1][1][:4]
                        for vv1 in l1:
                            for vv2 in l2:
                                cand_list=[base_cand,
                                           {"deployment_id":dep_id,"ecosystem":combo[0][0][0],"package":combo[0][0][1],"version":vv1},
                                           {"deployment_id":dep_id,"ecosystem":combo[1][0][0],"package":combo[1][0][1],"version":vv2}]
                                attempts+=1
                                if allowed_set(plan, dep, cand_list):
                                    best=cand_list; break
                            if best: break
                        if best: break
                    if best: break
            # target + 3
            if best is None and related:
                import itertools
                for vv in target_cands[:5]:
                    base_cand={"deployment_id":dep_id,"ecosystem":eco,"package":pkg,"version":vv}
                    for combo in itertools.combinations(related[:5], 3):
                        l1=combo[0][1][:3]; l2=combo[1][1][:3]; l3=combo[2][1][:3]
                        for vv1 in l1:
                            for vv2 in l2:
                                for vv3 in l3:
                                    cand_list=[base_cand,
                                               {"deployment_id":dep_id,"ecosystem":combo[0][0][0],"package":combo[0][0][1],"version":vv1},
                                               {"deployment_id":dep_id,"ecosystem":combo[1][0][0],"package":combo[1][0][1],"version":vv2},
                                               {"deployment_id":dep_id,"ecosystem":combo[2][0][0],"package":combo[2][0][1],"version":vv3}]
                                    attempts+=1
                                    if allowed_set(plan, dep, cand_list):
                                        best=cand_list; break
                                if best: break
                            if best: break
                        if best: break
                    if best: break
            if best:
                for c in best:
                    if not any(u["deployment_id"]==c["deployment_id"] and u.get("ecosystem","plain")==c["ecosystem"] and u["package"]==c["package"] for u in plan):
                        plan.append(c)
                added=True
                break
            if attempts > 2500:
                # avoid runaway; try next outer loop iteration (recompute exposures)
                break
        if not added:
            break
    return plan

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
        if day_key in plans or parsed["day"] in plans:
            return _store_err_and_return(db, caller["scope"], idem_key, "/plans", fingerprint, 409, "already_planned", "plan for this day already exists")

        upgrades = plan_upgrades(state, parsed["day"], parsed["slots"])
        plan = {"day": parsed["day"], "slots": parsed["slots"], "upgrades": upgrades}
        plans[day_key] = plan
        record_event(state, "plan", parsed["day"], data=plan)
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
        q=request.query_params
        for k in q.keys():
            if k not in {"as_of","known"}:
                return err("validation_failed", "unknown query parameter", 422)
        as_of_raw=q.get("as_of")
        known_raw=q.get("known")
        as_of=int(state.get("highest_day",0))
        if as_of_raw is not None:
            if not isinstance(as_of_raw,str) or not re.fullmatch(r"-?[0-9]+", as_of_raw):
                return err("validation_failed", "invalid as_of", 422)
            as_of=int(as_of_raw)
            if as_of < 0 or as_of > int(state.get("highest_day",0)) or as_of < int(state.get("min_as_of",0)):
                return err("validation_failed", "invalid as_of", 422)
        known=None
        if known_raw is not None:
            if as_of_raw is None:
                return err("validation_failed", "known requires as_of", 422)
            if not isinstance(known_raw,str) or not re.fullmatch(r"-?[0-9]+", known_raw):
                return err("validation_failed", "invalid known", 422)
            known=int(known_raw)
            if known < as_of or known > int(state.get("highest_day",0)) or known < int(state.get("min_as_of",0)):
                return err("validation_failed", "invalid known", 422)

        exposures=compute_exposures_as_of(state, as_of, known=known)
        source = state_view_at_known(state, known) if known is not None else state

        open_exposures=len(exposures)
        overdue=0
        exploited_open=0
        risk=0
        for e in exposures:
            adv=source.get("advisories",{}).get(e.get("advisory_id")) or {}
            dep_view=deployment_at_day(source, e.get("deployment_id"), as_of) or source.get("deployments",{}).get(e.get("deployment_id"),{})
            adv_day = advisory_at_day(adv, as_of) or e.get("_adv") or adv
            exploited_day=adv_day.get("exploited_day", adv.get("exploited_day"))
            is_exploited = exploited_day is not None and int(exploited_day) <= as_of
            acc = e.get("accepted_until")
            is_accepted = acc is not None and int(acc) >= as_of
            is_overdue = (as_of > int(e.get("fix_by",0))) and not is_accepted
            if is_overdue:
                overdue += 1
            if is_exploited:
                exploited_open += 1
            criticality=int((dep_view or {}).get("criticality",1))
            severity=int(adv_day.get("severity",e.get("severity",0)) if isinstance(adv_day,dict) else e.get("severity",0))
            exploited_mult=10 if is_exploited else 1
            overdue_mult=5 if is_overdue else 1
            weight = 0 if is_accepted else criticality * severity * exploited_mult * overdue_mult
            risk += weight

        return JSONResponse(status_code=200, content={
            "day": as_of,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        })


def normalize_yank_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"ecosystem", "package", "version", "day"}):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in ("package", "version", "day")):
        return None, err("validation_failed", "missing field", 422)
    eco = normalize_ecosystem(obj.get("ecosystem"), default_plain=True)
    if eco is None:
        return None, err("validation_failed", "invalid ecosystem", 422)
    pkg = obj["package"]
    ver = obj["version"]
    day = obj["day"]
    if not is_pkg_name(pkg):
        return None, err("validation_failed", "invalid package name", 422)
    if not is_version_for_ecosystem(eco, ver):
        return None, err("validation_failed", "invalid version", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    return {"ecosystem": eco, "package": pkg, "version": ver, "day": day}, None


@app.post("/yanks")
async def post_yanks(request: Request) -> Response:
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
        parsed, v_err = normalize_yank_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/yanks", raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/yanks", fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/yanks", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        rel = find_release(state, parsed["ecosystem"], parsed["package"], parsed["version"])
        if rel is None:
            return _store_err_and_return(db, caller["scope"], idem_key, "/yanks", fingerprint, 409, "unknown_release", "release not found")
        if is_yanked(state, parsed["ecosystem"], parsed["package"], rel["version"]):
            return _store_err_and_return(db, caller["scope"], idem_key, "/yanks", fingerprint, 409, "already_yanked", "release already yanked")

        yank = {"ecosystem": parsed["ecosystem"], "package": parsed["package"], "version": rel["version"], "day": parsed["day"]}
        state.setdefault("yanks", []).append(yank)
        record_event(state, "yank", parsed["day"], data=yank)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]
        body = {"yank": yank}
        return _store_and_return(db, state, caller["scope"], idem_key, "/yanks", fingerprint, 200, body, True)


def normalize_freeze_body(obj: Any) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    if not isinstance(obj, dict):
        return None, err("validation_failed", "body must be object", 422)
    if not validate_no_unknown(obj, {"deployment_id", "from", "until", "day"}):
        return None, err("validation_failed", "unknown field", 422)
    if not all(k in obj for k in ("deployment_id", "from", "until", "day")):
        return None, err("validation_failed", "missing field", 422)
    dep_id = obj["deployment_id"]
    frm = obj["from"]
    until = obj["until"]
    day = obj["day"]
    if not is_id_string(dep_id):
        return None, err("validation_failed", "invalid deployment_id", 422)
    if not parse_int(day, 0, None):
        return None, err("validation_failed", "invalid day", 422)
    if not parse_int(frm, 0, None):
        return None, err("validation_failed", "invalid from", 422)
    if not parse_int(until, 0, None):
        return None, err("validation_failed", "invalid until", 422)
    if frm < day:
        return None, err("validation_failed", "from must be >= day", 422)
    if until < frm:
        return None, err("validation_failed", "until must be >= from", 422)
    return {"deployment_id": dep_id, "from": frm, "until": until, "day": day}, None


@app.post("/freezes")
async def post_freezes(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        if caller["kind"] not in ("team", "ops"):
            return err("forbidden", "caller not allowed", 403)

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)

        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_freeze_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/freezes", raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/freezes", fingerprint)
        if prior is not None:
            return prior

        dep = state.get("deployments", {}).get(parsed["deployment_id"])
        if dep is None:
            return _store_err_and_return(db, caller["scope"], idem_key, "/freezes", fingerprint, 404, "not_found", "deployment not found")
        if caller["kind"] == "team" and caller.get("team_id") != dep.get("team_id"):
            return _store_err_and_return(db, caller["scope"], idem_key, "/freezes", fingerprint, 404, "not_found", "deployment not found")

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/freezes", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        freeze = {"deployment_id": parsed["deployment_id"], "from": parsed["from"], "until": parsed["until"], "day": parsed["day"]}
        seq = record_event(state, "freeze", parsed["day"], data=freeze)
        freeze["seq"] = seq
        state.setdefault("freezes", []).append(freeze)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]
        body = {"freeze": freeze}
        return _store_and_return(db, state, caller["scope"], idem_key, "/freezes", fingerprint, 201, body, True)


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

        ch={"deployment_id": deployment_id, "day": parsed["day"]}
        if "criticality" in parsed:
            deployment["criticality"] = parsed["criticality"]
            ch["criticality"]=parsed["criticality"]
        if "windows" in parsed:
            deployment["windows"] = list(parsed["windows"])
            ch["windows"]=list(parsed["windows"])
        seq = record_event(state, "change", parsed["day"], **{k:v for k,v in ch.items() if k!="day"})
        ch["seq"] = seq
        state.setdefault("change_history", []).append(ch)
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

        if has_release(state, parsed["ecosystem"], parsed["package"], parsed["version"]):
            return _store_err_and_return(db, caller["scope"], idem_key, "/releases", fingerprint, 409, "already_released", "release already exists")

        rel = {
            "ecosystem": parsed["ecosystem"],
            "package": parsed["package"],
            "version": parsed["version"],
            "day": parsed["day"],
            "requires": parsed["requires"],
        }
        state.setdefault("releases", []).append(rel)
        record_event(state, "release", parsed["day"], data=rel)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"release": {"ecosystem": parsed["ecosystem"], "package": parsed["package"], "version": parsed["version"], "day": parsed["day"], "requires": parsed["requires"]}}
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
            "ecosystem": parsed["ecosystem"],
            "package": parsed["package"],
            "ranges": parsed["ranges"],
            "severity": parsed["severity"],
            "likelihood": parsed["likelihood"],
            "published_day": parsed["day"],
            "exploited_day": None,
            "amended_day": None,
            "withdrawn_day": None,
            "published_ranges": json.loads(json.dumps(parsed["ranges"])),
            "published_severity": parsed["severity"],
            "amendment_history": [],
        }
        advs[parsed["advisory_id"]] = adv
        record_event(state, "advisory", parsed["day"], advisory_id=parsed["advisory_id"])
        recompute_exposures_for_advisory(state, parsed["advisory_id"], parsed["day"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"advisory": advisory_response_record(adv)}
        return _store_and_return(db, state, caller["scope"], idem_key, "/advisories", fingerprint, 201, body, True)


@app.post("/advisories/{advisory_id}/exploited")
async def post_advisory_exploited(advisory_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err
        path = f"/advisories/{advisory_id}/exploited"

        if not is_id_string(advisory_id):
            return err("validation_failed", "invalid advisory_id", 422)
        advs = state.setdefault("advisories", {})
        if advisory_id not in advs:
            return err("not_found", "unknown advisory", 404)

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
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior

        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        adv = advs.get(advisory_id)
        if adv is None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 404, "not_found", "unknown advisory")
        if adv.get("withdrawn_day") is not None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "withdrawn", "advisory is withdrawn")
        if adv.get("exploited_day") is not None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "already_exploited", "advisory already exploited")
        since = parsed.get("since")
        if since is None:
            since = parsed["day"]
        if since < int(adv.get("published_day", 0)):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "before_publication", "since is earlier than published_day")

        adv["exploited_day"] = since
        record_event(state, "exploited", parsed["day"], advisory_id=advisory_id, since=since)
        sync_exploited_flags(state, advisory_id)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]

        body = {"advisory": advisory_response_record(adv)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


@app.post("/advisories/{advisory_id}/amendments")
async def post_advisory_amendment(advisory_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err
        path = f"/advisories/{advisory_id}/amendments"
        if not is_id_string(advisory_id):
            return err("validation_failed", "invalid advisory_id", 422)
        advs = state.setdefault("advisories", {})
        if advisory_id not in advs:
            return err("not_found", "unknown advisory", 404)

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)
        db = get_db()
        raw_fingerprint = canonical_json(obj)
        # ecosystem-aware validation
        eco = (advs.get(advisory_id) or {}).get("ecosystem", "plain")
        parsed, v_err = normalize_amendment_body(obj, eco)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, path, raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior
        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")
        adv = advs.get(advisory_id)
        if adv is None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 404, "not_found", "unknown advisory")
        if adv.get("withdrawn_day") is not None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "withdrawn", "advisory is withdrawn")
        if "ranges" in parsed:
            adv["ranges"] = parsed["ranges"]
        if "severity" in parsed:
            adv["severity"] = parsed["severity"]
        adv["amended_day"] = parsed["day"]
        ah = adv.setdefault("amendment_history", [])
        ah.append({k:v for k,v in parsed.items() if k in ("day","ranges","severity")})
        record_event(state, "amendment", parsed["day"], advisory_id=advisory_id, **{k:v for k,v in parsed.items() if k in ("ranges","severity")})
        # amendment can change exposures; recompute
        recompute_exposures_for_advisory(state, advisory_id, parsed["day"])
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]
        body = {"advisory": advisory_response_record(adv)}
        return _store_and_return(db, state, caller["scope"], idem_key, path, fingerprint, 200, body, True)


@app.post("/advisories/{advisory_id}/withdrawal")
async def post_advisory_withdrawal(advisory_id: str, request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        perm_err = check_permission(caller, {"feed"})
        if perm_err:
            return perm_err
        path = f"/advisories/{advisory_id}/withdrawal"
        if not is_id_string(advisory_id):
            return err("validation_failed", "invalid advisory_id", 422)
        advs = state.setdefault("advisories", {})
        if advisory_id not in advs:
            return err("not_found", "unknown advisory", 404)

        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)
        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_withdrawal_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, path, raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, path, fingerprint)
        if prior is not None:
            return prior
        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "stale_time", "day is lower than highest accepted day")
        adv = advs.get(advisory_id)
        if adv is None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 404, "not_found", "unknown advisory")
        if adv.get("withdrawn_day") is not None:
            return _store_err_and_return(db, caller["scope"], idem_key, path, fingerprint, 409, "withdrawn", "advisory is withdrawn")
        adv["withdrawn_day"] = parsed["day"]
        record_event(state, "withdrawal", parsed["day"], advisory_id=advisory_id)
        # withdrawal removes exposures for this advisory
        state["exposures"] = [e for e in state.get("exposures", []) if e.get("advisory_id") != advisory_id]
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

@app.get("/dashboard")
async def dashboard() -> HTMLResponse:
    html = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Exposure Dashboard</title>
  <style>
    body { font-family: sans-serif; margin: 16px; }
    .row { margin: 8px 0; }
    #dashboard-error { color: #b00020; margin: 8px 0; }
    .hidden { display: none; }
    table { border-collapse: collapse; width: 100%; margin-top: 8px; }
    th, td { border: 1px solid #ccc; padding: 4px 6px; text-align: left; }
    .summary span { display: inline-block; min-width: 2em; margin-right: 16px; }
    label { margin-right: 8px; }
  </style>
</head>
<body>
  <h1>Exposure Dashboard</h1>
  <div class="row">
    <label for="dashboard-token">Ops token</label>
    <input id="dashboard-token" data-testid="dashboard-token" type="text" autocomplete="off">
    <button id="dashboard-open" data-testid="dashboard-open">Open</button>
    <button id="dashboard-refresh" data-testid="dashboard-refresh">Refresh</button>
  </div>
  <div id="dashboard-error" data-testid="dashboard-error" class="hidden"></div>

  <div id="summary" class="summary hidden">
    <div>Day: <span id="summary-day" data-testid="summary-day"></span></div>
    <div>Open exposures: <span id="summary-open-exposures" data-testid="summary-open-exposures"></span></div>
    <div>Overdue: <span id="summary-overdue" data-testid="summary-overdue"></span></div>
    <div>Exploited open: <span id="summary-exploited-open" data-testid="summary-exploited-open"></span></div>
    <div>Risk: <span id="summary-risk" data-testid="summary-risk"></span></div>
  </div>

  <div id="exposures-controls" class="row hidden">
    <label for="exposures-ecosystem">Ecosystem</label>
    <select id="exposures-ecosystem" data-testid="exposures-ecosystem">
      <option value="">All</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </div>

  <table id="exposures-table" class="hidden">
    <thead>
      <tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr>
    </thead>
    <tbody id="exposures" data-testid="exposures"></tbody>
  </table>

<script>
(function() {
  const tokenInput = document.getElementById('dashboard-token');
  const openBtn = document.getElementById('dashboard-open');
  const refreshBtn = document.getElementById('dashboard-refresh');
  const errEl = document.getElementById('dashboard-error');
  const summaryEl = document.getElementById('summary');
  const controlsEl = document.getElementById('exposures-controls');
  const tableEl = document.getElementById('exposures-table');
  const exposuresEl = document.getElementById('exposures');
  const ecoEl = document.getElementById('exposures-ecosystem');
  let loaded = false;

  function showError(msg) {
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
    summaryEl.classList.add('hidden');
    controlsEl.classList.add('hidden');
    tableEl.classList.add('hidden');
    clearData();
    loaded = false;
  }
  function clearError() {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  function clearData() {
    ['summary-day','summary-open-exposures','summary-overdue','summary-exploited-open','summary-risk'].forEach(id => {
      const el = document.getElementById(id); if (el) el.textContent = '';
    });
    exposuresEl.innerHTML = '';
  }
  function esc(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function stateOf(ex) {
    if (ex.exploited) return 'exploited';
    if (ex.overdue) return 'overdue';
    return 'open';
  }
  async function loadFleet() {
    const token = tokenInput.value;
    clearError();
    const headers = { 'Authorization': 'Bearer ' + token };
    let summaryRes, exposuresRes;
    try {
      const eco = ecoEl.value;
      const q = eco ? ('?ecosystem=' + encodeURIComponent(eco) + '&limit=50') : '?limit=50';
      [summaryRes, exposuresRes] = await Promise.all([
        fetch('/summary', { headers }),
        fetch('/exposures' + q, { headers })
      ]);
    } catch (e) {
      showError('Network error');
      return;
    }
    if (summaryRes.status !== 200 || exposuresRes.status !== 200) {
      let msg = 'Error loading dashboard';
      try {
        const bad = summaryRes.status !== 200 ? summaryRes : exposuresRes;
        const body = await bad.json();
        if (body && body.error && body.error.message) msg = body.error.message;
        else msg = 'HTTP ' + bad.status;
      } catch (_) {}
      showError(msg);
      return;
    }
    const summary = await summaryRes.json();
    const exposures = await exposuresRes.json();
    document.getElementById('summary-day').textContent = String(summary.day);
    document.getElementById('summary-open-exposures').textContent = String(summary.open_exposures);
    document.getElementById('summary-overdue').textContent = String(summary.overdue);
    document.getElementById('summary-exploited-open').textContent = String(summary.exploited_open);
    document.getElementById('summary-risk').textContent = String(summary.risk);
    exposuresEl.innerHTML = '';
    (exposures.exposures || []).slice(0, 50).forEach(ex => {
      const id = ex.deployment_id + '/' + ex.advisory_id;
      const tr = document.createElement('tr');
      tr.setAttribute('data-testid', 'exposure-' + id);
      tr.innerHTML =
        '<td>' + esc(ex.deployment_id) + '</td>' +
        '<td>' + esc(ex.advisory_id) + '</td>' +
        '<td data-testid="exposure-' + esc(id) + '-package">' + esc(ex.ecosystem + ' ' + ex.package) + '</td>' +
        '<td data-testid="exposure-' + esc(id) + '-version">' + esc(ex.version) + '</td>' +
        '<td data-testid="exposure-' + esc(id) + '-due">' + esc(String(ex.fix_by)) + '</td>' +
        '<td data-testid="exposure-' + esc(id) + '-state">' + esc(stateOf(ex)) + '</td>';
      exposuresEl.appendChild(tr);
    });
    summaryEl.classList.remove('hidden');
    controlsEl.classList.remove('hidden');
    tableEl.classList.remove('hidden');
    loaded = true;
  }

  openBtn.addEventListener('click', function() { loadFleet(); });
  refreshBtn.addEventListener('click', function() { loadFleet(); });
  ecoEl.addEventListener('change', function() { if (loaded) loadFleet(); });
})();
</script>
</body>
</html>"""
    return HTMLResponse(content=html)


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
        doc = {"format": "exposure-stage4", "state": state, "idempotency": idem}
        return JSONResponse(status_code=200, content=doc)


def _normalize_imported_state(state: dict[str, Any], fmt: str) -> dict[str, Any]:
    # Accept stage-1/2/3 exports and normalize to stage-4 shape.
    state.setdefault("version", 4)
    state.setdefault("min_as_of", 0)
    state.setdefault("yanks", [])
    state.setdefault("freezes", [])
    state.setdefault("exposures", [])
    state.setdefault("token_history", [])
    state.setdefault("plans", {})
    state.setdefault("scans", [])
    state.setdefault("scan_history", [])
    state.setdefault("change_history", [])
    state.setdefault("initial_deployments", {})
    state.setdefault("acceptances", [])
    state.setdefault("events", [])
    state.setdefault("seq", 0)
    # deployments packages
    for dep_id, dep in (state.get("deployments", {}) or {}).items():
        if not isinstance(dep, dict):
            continue
        pkgs = []
        for p in dep.get("packages", []) or []:
            if isinstance(p, dict) and "package" in p and "version" in p:
                pkgs.append({"ecosystem": p.get("ecosystem", "plain"), "package": p["package"], "version": p["version"]})
        dep["packages"] = pkgs
        dep.setdefault("last_scan_day", None)
        dep.setdefault("criticality", 1)
        dep.setdefault("windows", [])
        dep.setdefault("team_id", None)
        dep.setdefault("deployment_id", dep_id)
        init = state["initial_deployments"].setdefault(dep_id, {"deployment_id": dep_id, "team_id": dep.get("team_id"), "criticality": dep.get("criticality",1), "windows": list(dep.get("windows",[]))})
        init.setdefault("deployment_id", dep_id)
        init.setdefault("team_id", dep.get("team_id"))
        init.setdefault("criticality", dep.get("criticality",1))
        init.setdefault("windows", list(dep.get("windows",[])))
    # releases
    rels = []
    for r in state.get("releases", []) or []:
        if isinstance(r, dict) and "package" in r and "version" in r:
            eco = r.get("ecosystem", "plain")
            reqs = r.get("requires", [])
            norm_reqs = []
            if isinstance(reqs, list):
                for req in reqs:
                    if isinstance(req, dict) and "package" in req and "range" in req:
                        rr, msg = normalize_range(req.get("range"), eco)
                        if msg is None and isinstance(req.get("package"), str):
                            norm_reqs.append({"package": req["package"], "range": rr})
            rels.append({"ecosystem": eco, "package": r["package"], "version": r["version"], "day": r.get("day", 0), "requires": norm_reqs})
    state["releases"] = rels
    # advisories
    advs = {}
    for k, a in (state.get("advisories", {}) or {}).items():
        if not isinstance(a, dict):
            continue
        na = dict(a)
        na.setdefault("ecosystem", "plain")
        na.setdefault("exploited_day", None)
        na.setdefault("amended_day", None)
        na.setdefault("withdrawn_day", None)
        na.setdefault("published_ranges", json.loads(json.dumps(na.get("ranges", []))))
        na.setdefault("published_severity", na.get("severity", 0))
        na.setdefault("amendment_history", [])
        advs[k] = na
    state["advisories"] = advs
    # exposures
    exps = []
    for e in state.get("exposures", []) or []:
        if not isinstance(e, dict):
            continue
        ne = dict(e)
        ne.setdefault("ecosystem", "plain")
        ne.setdefault("exploited", False)
        exps.append(ne)
    state["exposures"] = exps
    # plans
    plans = {}
    for k, plan in (state.get("plans", {}) or {}).items():
        if not isinstance(plan, dict):
            continue
        np = dict(plan)
        ups = []
        for u in plan.get("upgrades", []) or []:
            if isinstance(u, dict) and "deployment_id" in u and "package" in u and "version" in u:
                ups.append({"deployment_id": u["deployment_id"], "ecosystem": u.get("ecosystem", "plain"), "package": u["package"], "version": u["version"]})
        np["upgrades"] = ups
        plans[k] = np
    state["plans"] = plans
    # yanks/freezes normalize
    yanks = []
    for y in state.get("yanks", []) or []:
        if isinstance(y, dict) and "package" in y and "version" in y:
            yanks.append({"ecosystem": y.get("ecosystem", "plain"), "package": y["package"], "version": y["version"], "day": y.get("day", 0)})
    state["yanks"] = yanks
    freezes = []
    for f in state.get("freezes", []) or []:
        if isinstance(f, dict) and "deployment_id" in f:
            freezes.append({"deployment_id": f["deployment_id"], "from": f.get("from", 0), "until": f.get("until", 0), "day": f.get("day", 0)})
    state["freezes"] = freezes
    # history defaults
    if not isinstance(state.get("scan_history"), list):
        state["scan_history"] = []
    if not isinstance(state.get("change_history"), list):
        state["change_history"] = []
    # ensure scan_history has package ecosystem
    norm_scans=[]
    for sc in state.get("scan_history", []):
        if not isinstance(sc, dict): continue
        pk=[]
        for p in sc.get("packages", []) or []:
            if isinstance(p, dict) and "package" in p and "version" in p:
                pk.append({"ecosystem": p.get("ecosystem","plain"), "package": p["package"], "version": p["version"]})
        norm_scans.append({"deployment_id": sc.get("deployment_id"), "day": int(sc.get("day",0)), "packages": pk, "seq": int(sc.get("seq",0))})
    # seed from current deployment snapshots when history missing (stage-1/2 imports)
    if not norm_scans:
        for dep_id, dep in (state.get("deployments", {}) or {}).items():
            if isinstance(dep, dict) and dep.get("last_scan_day") is not None:
                pk=[]
                for p in dep.get("packages", []) or []:
                    if isinstance(p, dict) and "package" in p and "version" in p:
                        pk.append({"ecosystem": p.get("ecosystem","plain"), "package": p["package"], "version": p["version"]})
                norm_scans.append({"deployment_id": dep_id, "day": int(dep.get("last_scan_day")), "packages": pk, "seq": 0})
    state["scan_history"]=norm_scans
    # seed initial_deployments if missing
    for dep_id, dep in (state.get("deployments", {}) or {}).items():
        if isinstance(dep, dict):
            state["initial_deployments"].setdefault(dep_id, {"deployment_id": dep_id, "team_id": dep.get("team_id"), "criticality": dep.get("criticality",1), "windows": list(dep.get("windows",[]))})
    return state


@app.post("/acceptances")
async def post_acceptances(request: Request) -> Response:
    with _db_lock:
        state = load_state()
        caller, auth_err = require_auth(state, request)
        if auth_err:
            return auth_err
        if caller["kind"] not in ("team", "ops"):
            return err("forbidden", "caller not allowed", 403)
        idem_key, idem_err = get_idem_key(request)
        if idem_err:
            return idem_err
        obj, body_err = await read_json_body(request)
        if body_err is not None:
            return err("validation_failed", f"invalid body: {body_err}", 422)
        db = get_db()
        raw_fingerprint = canonical_json(obj)
        parsed, v_err = normalize_acceptance_body(obj)
        if v_err:
            return _store_validation_failure(db, caller["scope"], idem_key, "/acceptances", raw_fingerprint, v_err)
        assert parsed is not None and idem_key is not None
        fingerprint = canonical_json(parsed)
        prior = _idem_begin(db, caller["scope"], idem_key, "/acceptances", fingerprint)
        if prior is not None:
            return prior
        if parsed["day"] < state.get("highest_day", 0):
            return _store_err_and_return(db, caller["scope"], idem_key, "/acceptances", fingerprint, 409, "stale_time", "day is lower than highest accepted day")

        dep = state.get("deployments", {}).get(parsed["deployment_id"])
        if dep is None:
            return _store_err_and_return(db, caller["scope"], idem_key, "/acceptances", fingerprint, 404, "not_found", "deployment not found")
        if caller["kind"] == "team" and caller.get("team_id") != dep.get("team_id"):
            return _store_err_and_return(db, caller["scope"], idem_key, "/acceptances", fingerprint, 404, "not_found", "deployment not found")

        # must have open exposure to this advisory (including unknown advisory => not_exposed)
        adv = state.get("advisories", {}).get(parsed["advisory_id"])
        if adv is None:
            return _store_err_and_return(db, caller["scope"], idem_key, "/acceptances", fingerprint, 409, "not_exposed", "deployment has no open exposure to advisory")
        # compute open exposures now
        open_now = compute_exposures_as_of(state, int(state.get("highest_day", 0)))
        has = any(e.get("deployment_id")==parsed["deployment_id"] and e.get("advisory_id")==parsed["advisory_id"] for e in open_now)
        if not has:
            # also consider current exposures list
            has2 = any(e.get("deployment_id")==parsed["deployment_id"] and e.get("advisory_id")==parsed["advisory_id"] for e in state.get("exposures", []))
            if not has2:
                return _store_err_and_return(db, caller["scope"], idem_key, "/acceptances", fingerprint, 409, "not_exposed", "deployment has no open exposure to advisory")

        # idempotent as in §12 - same key+same body handled; but also "An acceptance is idempotent as in §12" - may mean same acceptance repeats ok
        # We'll treat identical natural acceptance as idempotent success if already exists? Better: if same dep/adv/from/until exists return same.
        for ac in state.get("acceptances", []):
            if ac.get("deployment_id")==parsed["deployment_id"] and ac.get("advisory_id")==parsed["advisory_id"] and int(ac.get("from"))==parsed["day"] and int(ac.get("until"))==parsed["until"]:
                body = {"acceptance": {"deployment_id": ac["deployment_id"], "advisory_id": ac["advisory_id"], "from": int(ac["from"]), "until": int(ac["until"])}}
                return _store_and_return(db, state, caller["scope"], idem_key, "/acceptances", fingerprint, 201, body, False)

        acc = {"deployment_id": parsed["deployment_id"], "advisory_id": parsed["advisory_id"], "from": parsed["day"], "until": parsed["until"], "day": parsed["day"]}
        seq = record_event(state, "acceptance", parsed["day"], data=acc)
        acc["seq"] = seq
        state.setdefault("acceptances", []).append(acc)
        if parsed["day"] > state.get("highest_day", 0):
            state["highest_day"] = parsed["day"]
        body = {"acceptance": {"deployment_id": parsed["deployment_id"], "advisory_id": parsed["advisory_id"], "from": parsed["day"], "until": parsed["until"]}}
        return _store_and_return(db, state, caller["scope"], idem_key, "/acceptances", fingerprint, 201, body, True)


@app.post("/_test/import")
async def import_state(request: Request) -> Response:
    obj, body_err = await read_json_body(request)
    if body_err is not None:
        return err("validation_failed", f"invalid body: {body_err}", 422)
    if not isinstance(obj, dict):
        return err("validation_failed", "import document must be object", 422)
    fmt = obj.get("format")
    if fmt not in ("exposure-stage1", "exposure-stage2", "exposure-stage3", "exposure-stage4"):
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
    state = _normalize_imported_state(state, fmt)
    if not parse_int(state.get("highest_day"), 0, None):
        return err("validation_failed", "invalid highest_day", 422)
    imported_highest = int(state.get("highest_day", 0))
    if fmt in ("exposure-stage1", "exposure-stage2"):
        # stage-1/2 exports had no as_of; after such import as_of/known must be at least highest day recorded
        state["min_as_of"] = max(int(state.get("min_as_of", 0)), imported_highest)
    elif fmt == "exposure-stage3":
        # stage-3 export had no amendments/withdrawals/acceptances; quarter continues; min_as_of preserved
        state["min_as_of"] = max(0, int(state.get("min_as_of", 0)))
    else:
        state["min_as_of"] = max(0, int(state.get("min_as_of", 0)))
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
