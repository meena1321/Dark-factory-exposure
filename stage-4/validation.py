import json
import re
from typing import Any

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)

_NUM = r"(?:0|[1-9][0-9]{0,8})"
NUM_RE = re.compile(rf"^{_NUM}\Z")
ALL_DIGITS_RE = re.compile(r"^[0-9]+\Z")
PLAIN_RE = re.compile(rf"^({_NUM})\.({_NUM})\.({_NUM})\Z")
WREN_IDENT_RE = re.compile(r"^[0-9A-Za-z-]+\Z")
HERON_RE = re.compile(
    rf"^(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(\.dev|\.post|a|b|rc)({_NUM}))?\Z"
)
CRANE_RE = re.compile(
    rf"^(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z"
)

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
AFTER_RE = re.compile(r"^([A-Za-z0-9_.:-]{1,64})/([A-Za-z0-9_.:-]{1,64})\Z")
UINT_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")

_HERON_SUFFIX_RANK = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_constant(val: str) -> Any:
    raise validation_error(f"invalid JSON constant: {val}")


def parse_json_object(raw_bytes: bytes) -> dict[str, Any]:
    if not raw_bytes:
        raise validation_error("request body must be a JSON object")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_error("request body must be valid UTF-8") from exc
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except ApiError:
        raise
    except (ValueError, RecursionError) as exc:
        raise validation_error("request body must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise validation_error("request body must be a JSON object")
    return parsed


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_dict_keys(
    obj: Any,
    required: set[str],
    optional: set[str] | None = None,
    label: str = "object",
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise validation_error(f"{label} must be a JSON object")
    allowed = required if optional is None else (required | optional)
    keys = set(obj.keys())
    missing = required - keys
    if missing:
        raise validation_error(f"{label} missing required field(s): {', '.join(sorted(missing))}")
    extra = keys - allowed
    if extra:
        raise validation_error(f"{label} contains unknown field(s): {', '.join(sorted(extra))}")
    return obj


def require_int(
    obj: dict[str, Any],
    key: str,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    val = obj[key]
    if not is_strict_int(val):
        raise validation_error(f"field '{key}' must be an integer")
    if min_val is not None and val < min_val:
        raise validation_error(f"field '{key}' must be >= {min_val}")
    if max_val is not None and val > max_val:
        raise validation_error(f"field '{key}' must be <= {max_val}")
    return val


def require_nonempty_str(obj: dict[str, Any], key: str) -> str:
    val = obj[key]
    if not isinstance(val, str) or len(val) == 0:
        raise validation_error(f"field '{key}' must be a non-empty string")
    return val


def validate_id_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not ID_RE.fullmatch(val):
        raise validation_error(f"field '{field_name}' must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return val


def validate_package_str(val: Any, field_name: str = "package") -> str:
    if not isinstance(val, str) or not PACKAGE_RE.fullmatch(val):
        raise validation_error(f"field '{field_name}' must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return val


def validate_ecosystem(obj: dict[str, Any], default: str = "plain") -> str:
    if "ecosystem" not in obj:
        return default
    eco = obj["ecosystem"]
    if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
        raise validation_error("field 'ecosystem' must be one of plain, wren, heron, crane")
    return eco


def _crane_char_rank(c: str) -> int:
    if c == "~":
        return 0
    if "A" <= c <= "Z" or "a" <= c <= "z":
        return ord(c)
    if c == ".":
        return 200
    if c == "+":
        return 201
    raise validation_error(f"invalid character '{c}' in crane version")


class CranePart:
    """Comparable canonical representation of a crane upstream or revision part."""

    __slots__ = ("pairs",)

    def __init__(self, text: str) -> None:
        pairs: list[tuple[tuple[int, ...], int]] = []
        i = 0
        n = len(text)
        while i < n:
            nd_start = i
            while i < n and not ("0" <= text[i] <= "9"):
                i += 1
            nd = text[nd_start:i]
            d_start = i
            while i < n and ("0" <= text[i] <= "9"):
                i += 1
            d_str = text[d_start:i]
            if len(d_str) > 9:
                raise validation_error("crane digit run exceeds 9 digits")
            nd_key = tuple(_crane_char_rank(c) for c in nd) + (1,)
            d_val = int(d_str) if d_str else 0
            pairs.append((nd_key, d_val))
        while pairs and pairs[-1] == ((1,), 0):
            pairs.pop()
        self.pairs: tuple[tuple[tuple[int, ...], int], ...] = tuple(pairs)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CranePart):
            return NotImplemented
        return self.pairs == other.pairs

    def __hash__(self) -> int:
        return hash(self.pairs)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, CranePart):
            return NotImplemented
        a = self.pairs
        b = other.pairs
        n = max(len(a), len(b))
        sentinel = ((1,), 0)
        for idx in range(n):
            pa = a[idx] if idx < len(a) else sentinel
            pb = b[idx] if idx < len(b) else sentinel
            if pa != pb:
                return pa < pb
        return False

    def __le__(self, other: object) -> bool:
        if not isinstance(other, CranePart):
            return NotImplemented
        return self == other or self < other

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, CranePart):
            return NotImplemented
        return other < self

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, CranePart):
            return NotImplemented
        return self == other or other < self


def parse_plain_version(val: str, field_name: str = "version") -> tuple[int, int, int]:
    m = PLAIN_RE.fullmatch(val)
    if not m:
        raise validation_error(f"field '{field_name}' is not a valid plain version")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_wren_version(
    val: str, field_name: str = "version"
) -> tuple[tuple[int, int, int], int, tuple[tuple[int, int | str], ...]]:
    if "+" in val:
        before_build, build = val.split("+", 1)
        if not build:
            raise validation_error(f"field '{field_name}' has empty build metadata")
        for ident in build.split("."):
            if not WREN_IDENT_RE.fullmatch(ident):
                raise validation_error(f"field '{field_name}' has invalid build identifier")
    else:
        before_build = val

    if "-" in before_build:
        core_str, pre_str = before_build.split("-", 1)
        if not pre_str:
            raise validation_error(f"field '{field_name}' has empty pre-release")
        pre_items: list[tuple[int, int | str]] = []
        for ident in pre_str.split("."):
            if not WREN_IDENT_RE.fullmatch(ident):
                raise validation_error(f"field '{field_name}' has invalid pre-release identifier")
            if ALL_DIGITS_RE.fullmatch(ident):
                if not NUM_RE.fullmatch(ident):
                    raise validation_error(f"field '{field_name}' has invalid numeric pre-release")
                pre_items.append((1, int(ident)))
            else:
                pre_items.append((0, ident))
        has_no_pre = 0
        pre_tuple: tuple[tuple[int, int | str], ...] = tuple(pre_items)
    else:
        core_str = before_build
        has_no_pre = 1
        pre_tuple = ()

    m = PLAIN_RE.fullmatch(core_str)
    if not m:
        raise validation_error(f"field '{field_name}' is not a valid wren version")
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return (core, has_no_pre, pre_tuple)


def parse_heron_version(
    val: str, field_name: str = "version"
) -> tuple[int, tuple[int, int, int, int, int], int, int]:
    m = HERON_RE.fullmatch(val)
    if not m:
        raise validation_error(f"field '{field_name}' is not a valid heron version")
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    rel_parts = [int(p) for p in m.group(2).split(".")]
    while len(rel_parts) < 5:
        rel_parts.append(0)
    suffix_kind = m.group(3)
    suffix_rank = _HERON_SUFFIX_RANK[suffix_kind]
    suffix_num = int(m.group(4)) if m.group(4) is not None else 0
    return (epoch, (rel_parts[0], rel_parts[1], rel_parts[2], rel_parts[3], rel_parts[4]), suffix_rank, suffix_num)


def parse_crane_version(
    val: str, field_name: str = "version"
) -> tuple[int, CranePart, CranePart]:
    m = CRANE_RE.fullmatch(val)
    if not m:
        raise validation_error(f"field '{field_name}' is not a valid crane version")
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    upstream = CranePart(m.group(2))
    rev_str = m.group(3) if m.group(3) is not None else "0"
    revision = CranePart(rev_str)
    return (epoch, upstream, revision)


def parse_version(val: Any, ecosystem: str = "plain", field_name: str = "version") -> Any:
    if not isinstance(val, str) or len(val) == 0 or len(val) > 64:
        raise validation_error(
            f"field '{field_name}' must be a version string of at most 64 characters"
        )
    if ecosystem == "plain":
        return parse_plain_version(val, field_name)
    if ecosystem == "wren":
        return parse_wren_version(val, field_name)
    if ecosystem == "heron":
        return parse_heron_version(val, field_name)
    if ecosystem == "crane":
        return parse_crane_version(val, field_name)
    raise validation_error(f"unknown ecosystem '{ecosystem}'")


def validate_windows(val: Any) -> list[int]:
    if not isinstance(val, list) or len(val) == 0:
        raise validation_error("field 'windows' must be a non-empty list")
    seen: set[int] = set()
    out: list[int] = []
    for item in val:
        if not is_strict_int(item) or item < 0 or item > 6:
            raise validation_error("each window must be an integer from 0 to 6")
        if item in seen:
            raise validation_error("field 'windows' must contain distinct integers")
        seen.add(item)
        out.append(item)
    return out


def validate_range(obj: Any, ecosystem: str = "plain") -> dict[str, str | None]:
    d = check_dict_keys(obj, {"introduced", "fixed"}, label="range")
    intro = d["introduced"]
    fixed = d["fixed"]
    intro_k: Any = None
    fixed_k: Any = None
    if intro is not None:
        intro_k = parse_version(intro, ecosystem, "introduced")
    if fixed is not None:
        fixed_k = parse_version(fixed, ecosystem, "fixed")
    if intro_k is not None and fixed_k is not None and not (intro_k < fixed_k):
        raise validation_error("range 'introduced' must be strictly older than 'fixed'")
    return {"introduced": intro, "fixed": fixed}


def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
        label="reset body",
    )
    feed_token = require_nonempty_str(body, "feed_token")
    scanner_token = require_nonempty_str(body, "scanner_token")
    ops_token = require_nonempty_str(body, "ops_token")

    used_tokens: set[str] = set()
    for role_name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in used_tokens:
            raise validation_error(f"duplicate token in '{role_name}'")
        used_tokens.add(tok)

    raw_teams = body["teams"]
    if not isinstance(raw_teams, list):
        raise validation_error("field 'teams' must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for item in raw_teams:
        t = check_dict_keys(item, {"team_id", "token"}, label="team")
        tid = validate_id_str(t["team_id"], "team_id")
        if tid in team_ids:
            raise validation_error(f"duplicate team_id '{tid}'")
        team_ids.add(tid)
        tok = require_nonempty_str(t, "token")
        if tok in used_tokens:
            raise validation_error("all tokens must be unique")
        used_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = body["deployments"]
    if not isinstance(raw_deps, list):
        raise validation_error("field 'deployments' must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for item in raw_deps:
        d = check_dict_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            label="deployment",
        )
        did = validate_id_str(d["deployment_id"], "deployment_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment_id '{did}'")
        dep_ids.add(did)
        tid = validate_id_str(d["team_id"], "team_id")
        if tid not in team_ids:
            raise validation_error(f"deployment '{did}' references unknown team_id '{tid}'")
        crit = require_int(d, "criticality", 1, 5)
        windows = validate_windows(d["windows"])
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise validation_error("body must be a JSON object")
    keys = set(body.keys())
    has_team = "team_id" in keys
    has_role = "role" in keys
    if has_team == has_role:
        raise validation_error("body must contain exactly one of 'team_id' or 'role'")
    if has_team:
        check_dict_keys(body, {"team_id", "token", "day"}, label="token request")
        tid = validate_id_str(body["team_id"], "team_id")
        tok = require_nonempty_str(body, "token")
        day = require_int(body, "day", min_val=0)
        return {"kind": "team", "team_id": tid, "token": tok, "day": day}
    else:
        check_dict_keys(body, {"role", "token", "day"}, label="token request")
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise validation_error("field 'role' must be 'feed' or 'scanner'")
        tok = require_nonempty_str(body, "token")
        day = require_int(body, "day", min_val=0)
        return {"kind": "role", "role": role, "token": tok, "day": day}


def validate_release_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(
        body,
        {"package", "version", "day"},
        optional={"ecosystem", "requires"},
        label="release",
    )
    eco = validate_ecosystem(body)
    pkg = validate_package_str(body["package"], "package")
    parse_version(body["version"], eco, "version")
    day = require_int(body, "day", min_val=0)

    reqs: list[dict[str, Any]] = []
    if "requires" in body:
        raw_reqs = body["requires"]
        if not isinstance(raw_reqs, list) or len(raw_reqs) > 10:
            raise validation_error("field 'requires' must be a list of at most 10 items")
        seen_pkgs: set[str] = set()
        for item in raw_reqs:
            r = check_dict_keys(item, {"package", "range"}, label="requirement")
            req_pkg = validate_package_str(r["package"], "package")
            if req_pkg == pkg:
                raise validation_error("release cannot require itself")
            if req_pkg in seen_pkgs:
                raise validation_error(f"duplicate requirement package '{req_pkg}'")
            seen_pkgs.add(req_pkg)
            req_range = validate_range(r["range"], eco)
            reqs.append({"package": req_pkg, "range": req_range})

    return {
        "ecosystem": eco,
        "package": pkg,
        "version": body["version"],
        "day": day,
        "requires": reqs,
    }


def validate_yank_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"package", "version", "day"}, optional={"ecosystem"}, label="yank")
    eco = validate_ecosystem(body)
    pkg = validate_package_str(body["package"], "package")
    parse_version(body["version"], eco, "version")
    day = require_int(body, "day", min_val=0)
    return {"ecosystem": eco, "package": pkg, "version": body["version"], "day": day}


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        optional={"ecosystem"},
        label="advisory",
    )
    eco = validate_ecosystem(body)
    adv_id = validate_id_str(body["advisory_id"], "advisory_id")
    pkg = validate_package_str(body["package"], "package")
    raw_ranges = body["ranges"]
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise validation_error("field 'ranges' must be a list of 1 to 10 range objects")
    ranges = [validate_range(r, eco) for r in raw_ranges]
    severity = require_int(body, "severity", 0, 100)
    likelihood = require_int(body, "likelihood", 0, 1000)
    day = require_int(body, "day", min_val=0)
    return {
        "advisory_id": adv_id,
        "ecosystem": eco,
        "package": pkg,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(body: dict[str, Any]) -> tuple[int, int | None]:
    check_dict_keys(body, {"day"}, optional={"since"}, label="exploited")
    day = require_int(body, "day", min_val=0)
    since: int | None = None
    if "since" in body:
        since = require_int(body, "since", min_val=0, max_val=day)
    return day, since


def validate_amendment_body(body: dict[str, Any], ecosystem: str) -> dict[str, Any]:
    check_dict_keys(body, {"day"}, optional={"ranges", "severity"}, label="amendment")
    day = require_int(body, "day", min_val=0)
    has_ranges = "ranges" in body
    has_sev = "severity" in body
    if not has_ranges and not has_sev:
        raise validation_error("amendment must include at least one of 'ranges' or 'severity'")
    out: dict[str, Any] = {"day": day}
    if has_ranges:
        raw_ranges = body["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise validation_error("field 'ranges' must be a list of 1 to 10 range objects")
        out["ranges"] = [validate_range(r, ecosystem) for r in raw_ranges]
    if has_sev:
        out["severity"] = require_int(body, "severity", 0, 100)
    return out


def validate_withdrawal_body(body: dict[str, Any]) -> int:
    check_dict_keys(body, {"day"}, label="withdrawal")
    return require_int(body, "day", min_val=0)


def validate_acceptance_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"deployment_id", "advisory_id", "until", "day"}, label="acceptance")
    dep_id = validate_id_str(body["deployment_id"], "deployment_id")
    adv_id = validate_id_str(body["advisory_id"], "advisory_id")
    day = require_int(body, "day", min_val=0)
    until = require_int(body, "until", min_val=day)
    return {"deployment_id": dep_id, "advisory_id": adv_id, "until": until, "day": day}


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"day", "packages"}, label="scan")
    day = require_int(body, "day", min_val=0)
    raw_pkgs = body["packages"]
    if not isinstance(raw_pkgs, list):
        raise validation_error("field 'packages' must be a list")
    seen_pkgs: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []
    for item in raw_pkgs:
        p = check_dict_keys(item, {"package", "version"}, optional={"ecosystem"}, label="package entry")
        eco = validate_ecosystem(p)
        pkg_name = validate_package_str(p["package"], "package")
        parse_version(p["version"], eco, "version")
        key = (eco, pkg_name)
        if key in seen_pkgs:
            raise validation_error(f"duplicate package '{eco} {pkg_name}' in scan")
        seen_pkgs.add(key)
        packages.append({"ecosystem": eco, "package": pkg_name, "version": p["version"]})
    return {"day": day, "packages": packages}


def validate_change_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"day"}, optional={"criticality", "windows"}, label="change")
    day = require_int(body, "day", min_val=0)
    has_crit = "criticality" in body
    has_win = "windows" in body
    if not has_crit and not has_win:
        raise validation_error("change must include at least one of 'criticality' or 'windows'")
    out: dict[str, Any] = {"day": day}
    if has_crit:
        out["criticality"] = require_int(body, "criticality", 1, 5)
    if has_win:
        out["windows"] = validate_windows(body["windows"])
    return out


def validate_freeze_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"deployment_id", "from", "until", "day"}, label="freeze")
    dep_id = validate_id_str(body["deployment_id"], "deployment_id")
    day = require_int(body, "day", min_val=0)
    from_day = require_int(body, "from", min_val=day)
    until_day = require_int(body, "until", min_val=from_day)
    return {
        "deployment_id": dep_id,
        "from": from_day,
        "until": until_day,
        "day": day,
    }


def validate_plan_body(body: dict[str, Any]) -> dict[str, int]:
    check_dict_keys(body, {"day", "slots"}, label="plan")
    day = require_int(body, "day", min_val=0)
    slots = require_int(body, "slots", 0, 1000)
    return {"day": day, "slots": slots}


def validate_day_query_param(name: str, raw_val: str, min_day: int, max_day: int) -> int:
    if not UINT_RE.fullmatch(raw_val):
        raise validation_error(
            f"query parameter '{name}' must be an integer from {min_day} to {max_day}"
        )
    val = int(raw_val)
    if val < min_day or val > max_day:
        raise validation_error(f"query parameter '{name}' must be from {min_day} to {max_day}")
    return val


def validate_as_of_only_query(
    query_params: dict[str, list[str]],
    min_day: int,
    max_day: int,
) -> int | None:
    for key, vals in query_params.items():
        if key != "as_of":
            raise validation_error(f"unknown query parameter '{key}'")
        if len(vals) != 1:
            raise validation_error("query parameter 'as_of' must appear at most once")
    if "as_of" not in query_params:
        return None
    return validate_day_query_param("as_of", query_params["as_of"][0], min_day, max_day)


def validate_summary_query(
    query_params: dict[str, list[str]],
    min_as_of_day: int,
    min_known_day: int,
    max_day: int,
) -> tuple[int | None, int | None]:
    for key, vals in query_params.items():
        if key not in ("as_of", "known"):
            raise validation_error(f"unknown query parameter '{key}'")
        if len(vals) != 1:
            raise validation_error(f"query parameter '{key}' must appear at most once")
    as_of: int | None = None
    if "as_of" in query_params:
        as_of = validate_day_query_param("as_of", query_params["as_of"][0], min_as_of_day, max_day)
    known: int | None = None
    if "known" in query_params:
        if as_of is None:
            raise validation_error("query parameter 'known' requires 'as_of'")
        known = validate_day_query_param(
            "known", query_params["known"][0], max(as_of, min_known_day), max_day
        )
    return as_of, known


def validate_exposures_query(
    query_params: dict[str, list[str]],
    min_day: int = 0,
    min_known_day: int = 0,
    max_day: int = 0,
) -> tuple[str | None, str | None, int, tuple[str, str] | None, int | None, int | None]:
    for key, vals in query_params.items():
        if key not in ("deployment_id", "ecosystem", "limit", "after", "as_of", "known"):
            raise validation_error(f"unknown query parameter '{key}'")
        if len(vals) != 1:
            raise validation_error(f"query parameter '{key}' must appear at most once")

    eco_filter: str | None = None
    if "ecosystem" in query_params:
        eco_val = query_params["ecosystem"][0]
        if eco_val not in ECOSYSTEM_SET:
            raise validation_error(
                "query parameter 'ecosystem' must be one of plain, wren, heron, crane"
            )
        eco_filter = eco_val

    limit = 100
    if "limit" in query_params:
        raw_limit = query_params["limit"][0]
        if not UINT_RE.fullmatch(raw_limit):
            raise validation_error("query parameter 'limit' must be an integer from 1 to 500")
        limit = int(raw_limit)
        if limit < 1 or limit > 500:
            raise validation_error("query parameter 'limit' must be from 1 to 500")

    after: tuple[str, str] | None = None
    if "after" in query_params:
        raw_after = query_params["after"][0]
        m = AFTER_RE.fullmatch(raw_after)
        if not m:
            raise validation_error("query parameter 'after' must be two ids joined by '/'")
        after = (m.group(1), m.group(2))

    as_of: int | None = None
    if "as_of" in query_params:
        as_of = validate_day_query_param("as_of", query_params["as_of"][0], min_day, max_day)

    known: int | None = None
    if "known" in query_params:
        if as_of is None:
            raise validation_error("query parameter 'known' requires 'as_of'")
        known = validate_day_query_param(
            "known", query_params["known"][0], max(as_of, min_known_day), max_day
        )

    dep_id: str | None = None
    if "deployment_id" in query_params:
        dep_id = query_params["deployment_id"][0]

    return dep_id, eco_filter, limit, after, as_of, known
