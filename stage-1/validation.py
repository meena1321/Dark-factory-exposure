import json
import re
from typing import Any

VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
AFTER_RE = re.compile(r"^([A-Za-z0-9_.:-]{1,64})/([A-Za-z0-9_.:-]{1,64})\Z")
UINT_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")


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


def parse_version(val: Any, field_name: str = "version") -> tuple[int, int, int]:
    if not isinstance(val, str):
        raise validation_error(f"field '{field_name}' must be a version string")
    m = VERSION_RE.fullmatch(val)
    if not m:
        raise validation_error(f"field '{field_name}' is not a valid MAJOR.MINOR.PATCH version")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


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


def validate_range(obj: Any) -> dict[str, str | None]:
    d = check_dict_keys(obj, {"introduced", "fixed"}, label="range")
    intro = d["introduced"]
    fixed = d["fixed"]
    intro_t: tuple[int, int, int] | None = None
    fixed_t: tuple[int, int, int] | None = None
    if intro is not None:
        intro_t = parse_version(intro, "introduced")
    if fixed is not None:
        fixed_t = parse_version(fixed, "fixed")
    if intro_t is not None and fixed_t is not None and intro_t >= fixed_t:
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
    check_dict_keys(body, {"package", "version", "day"}, label="release")
    pkg = validate_package_str(body["package"], "package")
    parse_version(body["version"], "version")
    day = require_int(body, "day", min_val=0)
    return {"package": pkg, "version": body["version"], "day": day}


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        label="advisory",
    )
    adv_id = validate_id_str(body["advisory_id"], "advisory_id")
    pkg = validate_package_str(body["package"], "package")
    raw_ranges = body["ranges"]
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise validation_error("field 'ranges' must be a list of 1 to 10 range objects")
    ranges = [validate_range(r) for r in raw_ranges]
    severity = require_int(body, "severity", 0, 100)
    likelihood = require_int(body, "likelihood", 0, 1000)
    day = require_int(body, "day", min_val=0)
    return {
        "advisory_id": adv_id,
        "package": pkg,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(body: dict[str, Any]) -> int:
    check_dict_keys(body, {"day"}, label="exploited")
    return require_int(body, "day", min_val=0)


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    check_dict_keys(body, {"day", "packages"}, label="scan")
    day = require_int(body, "day", min_val=0)
    raw_pkgs = body["packages"]
    if not isinstance(raw_pkgs, list):
        raise validation_error("field 'packages' must be a list")
    seen_pkgs: set[str] = set()
    packages: list[dict[str, str]] = []
    for item in raw_pkgs:
        p = check_dict_keys(item, {"package", "version"}, label="package entry")
        pkg_name = validate_package_str(p["package"], "package")
        parse_version(p["version"], "version")
        if pkg_name in seen_pkgs:
            raise validation_error(f"duplicate package '{pkg_name}' in scan")
        seen_pkgs.add(pkg_name)
        packages.append({"package": pkg_name, "version": p["version"]})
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


def validate_plan_body(body: dict[str, Any]) -> dict[str, int]:
    check_dict_keys(body, {"day", "slots"}, label="plan")
    day = require_int(body, "day", min_val=0)
    slots = require_int(body, "slots", 0, 1000)
    return {"day": day, "slots": slots}


def validate_exposures_query(
    query_params: dict[str, list[str]],
) -> tuple[str | None, int, tuple[str, str] | None]:
    for key, vals in query_params.items():
        if key not in ("deployment_id", "limit", "after"):
            raise validation_error(f"unknown query parameter '{key}'")
        if len(vals) != 1:
            raise validation_error(f"query parameter '{key}' must appear at most once")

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

    dep_id: str | None = None
    if "deployment_id" in query_params:
        dep_id = query_params["deployment_id"][0]

    return dep_id, limit, after
