from bisect import bisect_right, insort
import hashlib
import hmac
from itertools import chain
from typing import Any

from planner import compute_plan_upgrades, compute_via_for_packages, version_in_ranges
from store import DurableStore
from validation import (
    ApiError,
    ECOSYSTEM_SET,
    canonical_json,
    check_dict_keys,
    is_strict_int,
    parse_version,
    validate_advisory_body,
    validate_as_of_only_query,
    validate_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_freeze_body,
    validate_id_str,
    validate_package_str,
    validate_plan_body,
    validate_range,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_windows,
    validate_yank_body,
    validation_error,
)

EXPORT_FORMAT_S1 = "exposure-stage1-v1"
EXPORT_MAC_KEY_S1 = b"exposure-stage1-export-integrity-v1"
EXPORT_FORMAT_S2 = "exposure-stage2-v1"
EXPORT_MAC_KEY_S2 = b"exposure-stage2-export-integrity-v1"
EXPORT_FORMAT_S3 = "exposure-stage3-v1"
EXPORT_MAC_KEY_S3 = b"exposure-stage3-export-integrity-v1"
COMPACTION_WAL_THRESHOLD = 2000


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _parse_range_pair(
    r: dict[str, str | None],
    ecosystem: str,
) -> tuple[Any | None, Any | None]:
    intro = (
        parse_version(r["introduced"], ecosystem, "introduced")
        if r["introduced"] is not None
        else None
    )
    fixed = (
        parse_version(r["fixed"], ecosystem, "fixed")
        if r["fixed"] is not None
        else None
    )
    return (intro, fixed)


def _parse_ranges(
    ranges: list[dict[str, str | None]],
    ecosystem: str,
) -> list[tuple[Any | None, Any | None]]:
    return [_parse_range_pair(r, ecosystem) for r in ranges]


def _parse_requires(
    raw_reqs: list[dict[str, Any]],
    ecosystem: str,
) -> list[tuple[str, tuple[Any | None, Any | None]]]:
    return [(r["package"], _parse_range_pair(r["range"], ecosystem)) for r in raw_reqs]


def _validate_stored_requires(
    raw_reqs: Any,
    self_pkg: str,
    ecosystem: str,
) -> list[dict[str, Any]]:
    if not isinstance(raw_reqs, list) or len(raw_reqs) > 10:
        raise validation_error("invalid release requires")
    seen_pkgs: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in raw_reqs:
        r = check_dict_keys(item, {"package", "range"}, label="requirement")
        req_pkg = validate_package_str(r["package"], "package")
        if req_pkg == self_pkg or req_pkg in seen_pkgs:
            raise validation_error("invalid release requirement package")
        seen_pkgs.add(req_pkg)
        req_range = validate_range(r["range"], ecosystem)
        out.append({"package": req_pkg, "range": req_range})
    return out


class ExposureState:
    def __init__(self) -> None:
        self.highest_accepted_day: int = 0
        self.min_as_of_day: int = 0
        self.role_tokens: dict[str, str] = {}
        self.team_tokens: dict[str, str] = {}
        self.token_to_caller: dict[str, tuple[str, str, str | None]] = {}
        self.used_tokens: set[str] = set()
        self.teams: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        # (eco, pkg) -> {ver_key: original_release_ver_str}
        self.releases: dict[tuple[str, str], dict[Any, str]] = {}
        # (eco, pkg) -> sorted list of (ver_key, original_release_ver_str)
        self.releases_sorted: dict[tuple[str, str], list[tuple[Any, str]]] = {}
        # (eco, pkg, original_release_ver_str) -> day
        self.release_days: dict[tuple[str, str, str], int] = {}
        # (eco, pkg, ver_key) -> (raw_requires_list, parsed_requires_list)
        self.release_requires: dict[
            tuple[str, str, Any],
            tuple[list[dict[str, Any]], list[tuple[str, tuple[Any | None, Any | None]]]],
        ] = {}
        # (eco, pkg) -> set of yanked ver_keys
        self.yanked_keys: dict[tuple[str, str], set[Any]] = {}
        # (eco, pkg, original_release_ver_str) -> yank_day
        self.yanks: dict[tuple[str, str, str], int] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisories_by_package: dict[tuple[str, str], list[str]] = {}
        self.open_exposures: dict[tuple[str, str], dict[str, Any]] = {}
        self.closed_exposures: list[dict[str, Any]] = []
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}

    @classmethod
    def from_reset_data(cls, data: dict[str, Any]) -> "ExposureState":
        state = cls()
        state.highest_accepted_day = 0
        state.min_as_of_day = 0
        state.role_tokens = {
            "feed": data["feed_token"],
            "scanner": data["scanner_token"],
            "ops": data["ops_token"],
        }
        state.token_to_caller[data["feed_token"]] = ("feed", "feed", None)
        state.token_to_caller[data["scanner_token"]] = ("scanner", "scanner", None)
        state.token_to_caller[data["ops_token"]] = ("ops", "ops", None)
        state.used_tokens.update(state.role_tokens.values())

        for t in data["teams"]:
            tid = t["team_id"]
            tok = t["token"]
            state.teams.add(tid)
            state.team_tokens[tid] = tok
            state.token_to_caller[tok] = (f"team:{tid}", "team", tid)
            state.used_tokens.add(tok)

        for d in data["deployments"]:
            did = d["deployment_id"]
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
                "last_scan_day": None,
                "freezes": [],
                "crit_history": [[0, d["criticality"]]],
                "win_history": [[0, list(d["windows"])]],
                "scan_history": [],
            }
        return state

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "highest_accepted_day": self.highest_accepted_day,
            "min_as_of_day": self.min_as_of_day,
            "role_tokens": dict(self.role_tokens),
            "team_tokens": dict(self.team_tokens),
            "used_tokens": sorted(self.used_tokens),
            "teams": sorted(self.teams),
            "deployments": [
                {
                    "deployment_id": dep["deployment_id"],
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": dep["packages"][(eco, pkg)]}
                        for (eco, pkg) in sorted(dep["packages"].keys())
                    ],
                    "last_scan_day": dep["last_scan_day"],
                    "freezes": [dict(f) for f in dep["freezes"]],
                    "crit_history": [[d, c] for d, c in dep["crit_history"]],
                    "win_history": [[d, list(w)] for d, w in dep["win_history"]],
                    "scan_history": [
                        [d, [dict(p) for p in pkgs] if pkgs is not None else None]
                        for d, pkgs in dep["scan_history"]
                    ],
                }
                for dep in (self.deployments[k] for k in sorted(self.deployments.keys()))
            ],
            "releases": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": self.release_requires[(eco, pkg, parse_version(ver, eco, "version"))][0],
                }
                for (eco, pkg, ver), day in sorted(self.release_days.items())
            ],
            "yanks": [
                {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
                for (eco, pkg, ver), day in sorted(self.yanks.items())
            ],
            "advisories": [
                {
                    "advisory_id": adv["advisory_id"],
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "ranges": adv["ranges"],
                    "severity": adv["severity"],
                    "likelihood": adv["likelihood"],
                    "published_day": adv["published_day"],
                    "exploited_day": adv["exploited_day"],
                }
                for adv in (self.advisories[k] for k in sorted(self.advisories.keys()))
            ],
            "exposures": [
                {
                    "deployment_id": exp["deployment_id"],
                    "advisory_id": exp["advisory_id"],
                    "ecosystem": exp["ecosystem"],
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "version_history": [[vd, vv] for vd, vv in exp["version_history"]],
                }
                for exp in (self.open_exposures[k] for k in sorted(self.open_exposures.keys()))
            ],
            "closed_exposures": [
                {
                    "deployment_id": exp["deployment_id"],
                    "advisory_id": exp["advisory_id"],
                    "ecosystem": exp["ecosystem"],
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "closed_day": exp["closed_day"],
                    "version_history": [[vd, vv] for vd, vv in exp["version_history"]],
                }
                for exp in sorted(
                    self.closed_exposures,
                    key=lambda item: (item["deployment_id"], item["advisory_id"], item["opened_day"]),
                )
            ],
            "plans": [self.plans[d] for d in sorted(self.plans.keys())],
            "idempotency": [
                {
                    "caller_id": caller_id,
                    "key": key,
                    "path": rec["path"],
                    "body_canonical": rec["body_canonical"],
                    "status": rec["status"],
                    "response": rec["response"],
                }
                for (caller_id, key), rec in sorted(self.idempotency.items())
            ],
        }

    @classmethod
    def _load_common_header(cls, snap: dict[str, Any]) -> "ExposureState":
        state = cls()
        day = snap["highest_accepted_day"]
        if not is_strict_int(day) or day < 0:
            raise validation_error("invalid highest_accepted_day")
        state.highest_accepted_day = day

        raw_roles = snap["role_tokens"]
        if not isinstance(raw_roles, dict):
            raise validation_error("invalid role_tokens")
        if raw_roles:
            check_dict_keys(raw_roles, {"feed", "scanner", "ops"}, label="role_tokens")
            for role_name, tok in raw_roles.items():
                if not isinstance(tok, str) or not tok:
                    raise validation_error("invalid role token")
                state.role_tokens[role_name] = tok
                state.token_to_caller[tok] = (role_name, role_name, None)

        raw_teams = snap["teams"]
        if not isinstance(raw_teams, list):
            raise validation_error("invalid teams")
        for tid in raw_teams:
            state.teams.add(validate_id_str(tid, "team_id"))

        raw_team_tokens = snap["team_tokens"]
        if not isinstance(raw_team_tokens, dict):
            raise validation_error("invalid team_tokens")
        for tid, tok in raw_team_tokens.items():
            validate_id_str(tid, "team_id")
            if tid not in state.teams or not isinstance(tok, str) or not tok:
                raise validation_error("invalid team_token entry")
            if tok in state.token_to_caller:
                raise validation_error("duplicate active token in snapshot")
            state.team_tokens[tid] = tok
            state.token_to_caller[tok] = (f"team:{tid}", "team", tid)

        raw_used = snap["used_tokens"]
        if not isinstance(raw_used, list):
            raise validation_error("invalid used_tokens")
        for tok in raw_used:
            if not isinstance(tok, str) or not tok:
                raise validation_error("invalid used_token")
            state.used_tokens.add(tok)

        return state

    @classmethod
    def _load_idempotency(cls, state: "ExposureState", raw_idem: Any) -> None:
        if not isinstance(raw_idem, list):
            raise validation_error("invalid idempotency list")
        for item in raw_idem:
            check_dict_keys(
                item,
                {"caller_id", "key", "path", "body_canonical", "status", "response"},
                label="idempotency record",
            )
            if (
                not isinstance(item["caller_id"], str)
                or not isinstance(item["key"], str)
                or not isinstance(item["path"], str)
                or not isinstance(item["body_canonical"], str)
                or not is_strict_int(item["status"])
                or not isinstance(item["response"], dict)
            ):
                raise validation_error("invalid idempotency record fields")
            state.idempotency[(item["caller_id"], item["key"])] = {
                "path": item["path"],
                "body_canonical": item["body_canonical"],
                "status": item["status"],
                "response": item["response"],
            }

    @staticmethod
    def _latest_at_day(history: list[list[Any]], day: int) -> Any:
        res = history[0][1]
        for entry_day, val in history:
            if entry_day <= day:
                res = val
            else:
                break
        return res

    @staticmethod
    def _deployment_scan_at_day(
        scan_history: list[list[Any]], day: int
    ) -> tuple[list[dict[str, str]], int | None]:
        idx = -1
        for i, (sday, _pkgs) in enumerate(scan_history):
            if sday <= day:
                idx = i
            else:
                break
        if idx < 0:
            return [], None
        lsd = scan_history[idx][0]
        j = idx
        while j >= 0 and scan_history[j][1] is None:
            j -= 1
        pkgs_list = scan_history[j][1] if j >= 0 and scan_history[j][1] is not None else []
        return [dict(p) for p in pkgs_list], lsd

    def deployment_packages_as_of(
        self, dep: dict[str, Any], day: int
    ) -> dict[tuple[str, str], str]:
        pkgs_list, _lsd = self._deployment_scan_at_day(dep["scan_history"], day)
        return {(p["ecosystem"], p["package"]): p["version"] for p in pkgs_list}

    @classmethod
    def _load_releases_and_yanks(
        cls, state: "ExposureState", snap: dict[str, Any], require_requires: bool
    ) -> int:
        max_day = state.highest_accepted_day
        raw_rels = snap["releases"]
        if not isinstance(raw_rels, list):
            raise validation_error("invalid releases")
        required_rel_keys = (
            {"ecosystem", "package", "version", "day", "requires"}
            if require_requires
            else {"ecosystem", "package", "version", "day"}
        )
        for r in raw_rels:
            check_dict_keys(r, required_rel_keys, label="release")
            eco = r["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid release ecosystem")
            pkg = validate_package_str(r["package"], "package")
            vk = parse_version(r["version"], eco, "version")
            rday = r["day"]
            if not is_strict_int(rday) or rday < 0:
                raise validation_error("invalid release day")
            max_day = max(max_day, rday)
            reqs = (
                _validate_stored_requires(r["requires"], pkg, eco)
                if require_requires
                else []
            )
            pkey = (eco, pkg)
            rel_map = state.releases.setdefault(pkey, {})
            if vk in rel_map:
                raise validation_error("duplicate release in snapshot")
            rel_map[vk] = r["version"]
            lst = state.releases_sorted.setdefault(pkey, [])
            insort(lst, (vk, r["version"]))
            state.release_days[(eco, pkg, r["version"])] = rday
            state.release_requires[(eco, pkg, vk)] = (reqs, _parse_requires(reqs, eco))

        raw_yanks = snap["yanks"]
        if not isinstance(raw_yanks, list):
            raise validation_error("invalid yanks")
        for y in raw_yanks:
            check_dict_keys(y, {"ecosystem", "package", "version", "day"}, label="yank")
            eco = y["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid yank ecosystem")
            pkg = validate_package_str(y["package"], "package")
            vk = parse_version(y["version"], eco, "version")
            yday = y["day"]
            if not is_strict_int(yday) or yday < 0:
                raise validation_error("invalid yank day")
            max_day = max(max_day, yday)
            pkey = (eco, pkg)
            rel_ver = state.releases.get(pkey, {}).get(vk)
            if rel_ver is None or rel_ver != y["version"]:
                raise validation_error("yank references unknown release")
            state.yanked_keys.setdefault(pkey, set()).add(vk)
            state.yanks[(eco, pkg, rel_ver)] = yday
        return max_day

    @classmethod
    def _validate_advisories_list(
        cls, state: "ExposureState", raw_advs: Any, max_day: int
    ) -> int:
        if not isinstance(raw_advs, list):
            raise validation_error("invalid advisories")
        for a in raw_advs:
            check_dict_keys(
                a,
                {
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                },
                label="advisory",
            )
            aid = validate_id_str(a["advisory_id"], "advisory_id")
            eco = a["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid advisory ecosystem")
            pkg = validate_package_str(a["package"], "package")
            if not isinstance(a["ranges"], list) or not (1 <= len(a["ranges"]) <= 10):
                raise validation_error("invalid advisory ranges")
            ranges = [validate_range(r, eco) for r in a["ranges"]]
            sev = a["severity"]
            lik = a["likelihood"]
            pday = a["published_day"]
            eday = a["exploited_day"]
            if not is_strict_int(sev) or not (0 <= sev <= 100):
                raise validation_error("invalid advisory severity")
            if not is_strict_int(lik) or not (0 <= lik <= 1000):
                raise validation_error("invalid advisory likelihood")
            if not is_strict_int(pday) or pday < 0:
                raise validation_error("invalid advisory published_day")
            if eday is not None and (not is_strict_int(eday) or eday < 0):
                raise validation_error("invalid advisory exploited_day")
            max_day = max(max_day, pday)
            if eday is not None:
                max_day = max(max_day, eday)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": _parse_ranges(ranges, eco),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "exploited_day": eday,
            }
            state.advisories_by_package.setdefault((eco, pkg), []).append(aid)
        return max_day

    @classmethod
    def _validate_version_history(
        cls, raw_vh: Any, eco: str
    ) -> list[list[Any]]:
        if not isinstance(raw_vh, list) or not raw_vh:
            raise validation_error("invalid exposure version_history")
        out: list[list[Any]] = []
        prev_day = -1
        for item in raw_vh:
            if not isinstance(item, list) or len(item) != 2:
                raise validation_error("invalid version_history entry")
            vday, vstr = item[0], item[1]
            if not is_strict_int(vday) or vday < 0 or vday < prev_day:
                raise validation_error("invalid version_history day")
            parse_version(vstr, eco, "version")
            out.append([vday, vstr])
            prev_day = vday
        return out

    @classmethod
    def from_snapshot_dict(cls, snap: Any) -> "ExposureState":
        check_dict_keys(
            snap,
            {
                "highest_accepted_day",
                "min_as_of_day",
                "role_tokens",
                "team_tokens",
                "used_tokens",
                "teams",
                "deployments",
                "releases",
                "yanks",
                "advisories",
                "exposures",
                "closed_exposures",
                "plans",
                "idempotency",
            },
            label="snapshot",
        )
        state = cls._load_common_header(snap)
        min_day = snap["min_as_of_day"]
        if not is_strict_int(min_day) or min_day < 0 or min_day > state.highest_accepted_day:
            raise validation_error("invalid min_as_of_day")
        state.min_as_of_day = min_day

        cls._load_releases_and_yanks(state, snap, require_requires=True)

        raw_deps = snap["deployments"]
        if not isinstance(raw_deps, list):
            raise validation_error("invalid deployments")
        for d in raw_deps:
            check_dict_keys(
                d,
                {
                    "deployment_id",
                    "team_id",
                    "criticality",
                    "windows",
                    "packages",
                    "last_scan_day",
                    "freezes",
                    "crit_history",
                    "win_history",
                    "scan_history",
                },
                label="deployment",
            )
            did = validate_id_str(d["deployment_id"], "deployment_id")
            tid = validate_id_str(d["team_id"], "team_id")
            if tid not in state.teams:
                raise validation_error("deployment references unknown team")
            crit = d["criticality"]
            if not is_strict_int(crit) or not (1 <= crit <= 5):
                raise validation_error("invalid criticality")
            windows = validate_windows(d["windows"])
            lsd = d["last_scan_day"]
            if lsd is not None and (not is_strict_int(lsd) or lsd < 0):
                raise validation_error("invalid last_scan_day")
            pkgs_map: dict[tuple[str, str], str] = {}
            if not isinstance(d["packages"], list):
                raise validation_error("invalid deployment packages")
            for p in d["packages"]:
                check_dict_keys(p, {"ecosystem", "package", "version"}, label="deployment package")
                eco = p["ecosystem"]
                if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                    raise validation_error("invalid package ecosystem")
                pname = validate_package_str(p["package"], "package")
                parse_version(p["version"], eco, "version")
                pkgs_map[(eco, pname)] = p["version"]
            if not isinstance(d["freezes"], list):
                raise validation_error("invalid freezes")
            freezes: list[dict[str, int]] = []
            for f in d["freezes"]:
                check_dict_keys(f, {"from", "until", "day"}, label="freeze")
                fday, ffrom, funtil = f["day"], f["from"], f["until"]
                if (
                    not is_strict_int(fday)
                    or fday < 0
                    or not is_strict_int(ffrom)
                    or ffrom < fday
                    or not is_strict_int(funtil)
                    or funtil < ffrom
                ):
                    raise validation_error("invalid freeze entry")
                freezes.append({"from": ffrom, "until": funtil, "day": fday})

            if not isinstance(d["crit_history"], list) or not d["crit_history"]:
                raise validation_error("invalid crit_history")
            crit_hist: list[list[Any]] = []
            for item in d["crit_history"]:
                if not isinstance(item, list) or len(item) != 2:
                    raise validation_error("invalid crit_history entry")
                cday, cval = item
                if not is_strict_int(cday) or cday < 0 or not is_strict_int(cval) or not (1 <= cval <= 5):
                    raise validation_error("invalid crit_history value")
                crit_hist.append([cday, cval])

            if not isinstance(d["win_history"], list) or not d["win_history"]:
                raise validation_error("invalid win_history")
            win_hist: list[list[Any]] = []
            for item in d["win_history"]:
                if not isinstance(item, list) or len(item) != 2:
                    raise validation_error("invalid win_history entry")
                wday, wval = item
                if not is_strict_int(wday) or wday < 0:
                    raise validation_error("invalid win_history day")
                win_hist.append([wday, validate_windows(wval)])

            if not isinstance(d["scan_history"], list):
                raise validation_error("invalid scan_history")
            scan_hist: list[list[Any]] = []
            for item in d["scan_history"]:
                if not isinstance(item, list) or len(item) != 2:
                    raise validation_error("invalid scan_history entry")
                sday, spkgs = item
                if not is_strict_int(sday) or sday < 0:
                    raise validation_error("invalid scan_history day")
                if spkgs is None:
                    scan_hist.append([sday, None])
                else:
                    if not isinstance(spkgs, list):
                        raise validation_error("invalid scan_history packages")
                    parsed_spkgs: list[dict[str, str]] = []
                    for sp in spkgs:
                        check_dict_keys(sp, {"ecosystem", "package", "version"}, label="scan package")
                        seco = sp["ecosystem"]
                        if not isinstance(seco, str) or seco not in ECOSYSTEM_SET:
                            raise validation_error("invalid scan package ecosystem")
                        spkg = validate_package_str(sp["package"], "package")
                        parse_version(sp["version"], seco, "version")
                        parsed_spkgs.append({"ecosystem": seco, "package": spkg, "version": sp["version"]})
                    scan_hist.append([sday, parsed_spkgs])

            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": pkgs_map,
                "last_scan_day": lsd,
                "freezes": freezes,
                "crit_history": crit_hist,
                "win_history": win_hist,
                "scan_history": scan_hist,
            }

        cls._validate_advisories_list(state, snap["advisories"], state.highest_accepted_day)

        raw_exps = snap["exposures"]
        if not isinstance(raw_exps, list):
            raise validation_error("invalid exposures")
        for e in raw_exps:
            check_dict_keys(
                e,
                {
                    "deployment_id",
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "version",
                    "opened_day",
                    "fix_by",
                    "version_history",
                },
                label="exposure",
            )
            did = validate_id_str(e["deployment_id"], "deployment_id")
            aid = validate_id_str(e["advisory_id"], "advisory_id")
            eco = e["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid exposure ecosystem")
            pkg = validate_package_str(e["package"], "package")
            parse_version(e["version"], eco, "version")
            oday = e["opened_day"]
            fb = e["fix_by"]
            if not is_strict_int(oday) or oday < 0 or not is_strict_int(fb) or fb < oday:
                raise validation_error("invalid exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("exposure references unknown deployment or advisory")
            vh = cls._validate_version_history(e["version_history"], eco)
            rec = dict(e)
            rec["version_history"] = vh
            rec["closed_day"] = None
            state.open_exposures[(did, aid)] = rec

        raw_closed = snap["closed_exposures"]
        if not isinstance(raw_closed, list):
            raise validation_error("invalid closed_exposures")
        for e in raw_closed:
            check_dict_keys(
                e,
                {
                    "deployment_id",
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "version",
                    "opened_day",
                    "fix_by",
                    "closed_day",
                    "version_history",
                },
                label="closed exposure",
            )
            did = validate_id_str(e["deployment_id"], "deployment_id")
            aid = validate_id_str(e["advisory_id"], "advisory_id")
            eco = e["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid closed exposure ecosystem")
            pkg = validate_package_str(e["package"], "package")
            parse_version(e["version"], eco, "version")
            oday = e["opened_day"]
            fb = e["fix_by"]
            cday = e["closed_day"]
            if (
                not is_strict_int(oday)
                or oday < 0
                or not is_strict_int(fb)
                or fb < oday
                or not is_strict_int(cday)
                or cday < oday
            ):
                raise validation_error("invalid closed exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("closed exposure references unknown deployment or advisory")
            vh = cls._validate_version_history(e["version_history"], eco)
            rec = dict(e)
            rec["version_history"] = vh
            state.closed_exposures.append(rec)

        raw_plans = snap["plans"]
        if not isinstance(raw_plans, list):
            raise validation_error("invalid plans")
        for pl in raw_plans:
            check_dict_keys(pl, {"day", "slots", "upgrades"}, label="plan")
            pday = pl["day"]
            slots = pl["slots"]
            if (
                not is_strict_int(pday)
                or pday < 0
                or not is_strict_int(slots)
                or not (0 <= slots <= 1000)
            ):
                raise validation_error("invalid plan header")
            if not isinstance(pl["upgrades"], list):
                raise validation_error("invalid plan upgrades")
            for u in pl["upgrades"]:
                check_dict_keys(
                    u, {"deployment_id", "ecosystem", "package", "version"}, label="upgrade"
                )
            state.plans[pday] = pl

        cls._load_idempotency(state, snap["idempotency"])
        return state

    @classmethod
    def from_stage2_snapshot_dict(cls, snap: Any) -> "ExposureState":
        check_dict_keys(
            snap,
            {
                "highest_accepted_day",
                "role_tokens",
                "team_tokens",
                "used_tokens",
                "teams",
                "deployments",
                "releases",
                "yanks",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
            },
            label="stage2 snapshot",
        )
        state = cls._load_common_header(snap)
        max_day = cls._load_releases_and_yanks(state, snap, require_requires=False)

        raw_deps = snap["deployments"]
        if not isinstance(raw_deps, list):
            raise validation_error("invalid deployments")
        for d in raw_deps:
            check_dict_keys(
                d,
                {
                    "deployment_id",
                    "team_id",
                    "criticality",
                    "windows",
                    "packages",
                    "last_scan_day",
                    "freezes",
                },
                label="deployment",
            )
            did = validate_id_str(d["deployment_id"], "deployment_id")
            tid = validate_id_str(d["team_id"], "team_id")
            if tid not in state.teams:
                raise validation_error("deployment references unknown team")
            crit = d["criticality"]
            if not is_strict_int(crit) or not (1 <= crit <= 5):
                raise validation_error("invalid criticality")
            windows = validate_windows(d["windows"])
            lsd = d["last_scan_day"]
            if lsd is not None:
                if not is_strict_int(lsd) or lsd < 0:
                    raise validation_error("invalid last_scan_day")
                max_day = max(max_day, lsd)
            pkgs_map: dict[tuple[str, str], str] = {}
            sorted_pkgs: list[dict[str, str]] = []
            if not isinstance(d["packages"], list):
                raise validation_error("invalid deployment packages")
            for p in d["packages"]:
                check_dict_keys(p, {"ecosystem", "package", "version"}, label="deployment package")
                eco = p["ecosystem"]
                if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                    raise validation_error("invalid package ecosystem")
                pname = validate_package_str(p["package"], "package")
                parse_version(p["version"], eco, "version")
                pkgs_map[(eco, pname)] = p["version"]
            sorted_pkgs = [
                {"ecosystem": eco, "package": pname, "version": pkgs_map[(eco, pname)]}
                for (eco, pname) in sorted(pkgs_map.keys())
            ]
            if not isinstance(d["freezes"], list):
                raise validation_error("invalid freezes")
            freezes: list[dict[str, int]] = []
            for f in d["freezes"]:
                check_dict_keys(f, {"from", "until", "day"}, label="freeze")
                fday, ffrom, funtil = f["day"], f["from"], f["until"]
                if (
                    not is_strict_int(fday)
                    or fday < 0
                    or not is_strict_int(ffrom)
                    or ffrom < fday
                    or not is_strict_int(funtil)
                    or funtil < ffrom
                ):
                    raise validation_error("invalid freeze entry")
                max_day = max(max_day, fday)
                freezes.append({"from": ffrom, "until": funtil, "day": fday})
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": pkgs_map,
                "last_scan_day": lsd,
                "freezes": freezes,
                "crit_history": [[0, crit]],
                "win_history": [[0, list(windows)]],
                "scan_history": [[lsd, sorted_pkgs]] if lsd is not None else [],
            }

        max_day = cls._validate_advisories_list(state, snap["advisories"], max_day)

        raw_exps = snap["exposures"]
        if not isinstance(raw_exps, list):
            raise validation_error("invalid exposures")
        for e in raw_exps:
            check_dict_keys(
                e,
                {
                    "deployment_id",
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "version",
                    "opened_day",
                    "fix_by",
                },
                label="exposure",
            )
            did = validate_id_str(e["deployment_id"], "deployment_id")
            aid = validate_id_str(e["advisory_id"], "advisory_id")
            eco = e["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid exposure ecosystem")
            pkg = validate_package_str(e["package"], "package")
            parse_version(e["version"], eco, "version")
            oday = e["opened_day"]
            fb = e["fix_by"]
            if not is_strict_int(oday) or oday < 0 or not is_strict_int(fb) or fb < oday:
                raise validation_error("invalid exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("exposure references unknown deployment or advisory")
            max_day = max(max_day, oday)
            rec = dict(e)
            rec["version_history"] = [[oday, e["version"]]]
            rec["closed_day"] = None
            state.open_exposures[(did, aid)] = rec

        raw_plans = snap["plans"]
        if not isinstance(raw_plans, list):
            raise validation_error("invalid plans")
        for pl in raw_plans:
            check_dict_keys(pl, {"day", "slots", "upgrades"}, label="plan")
            pday = pl["day"]
            slots = pl["slots"]
            if (
                not is_strict_int(pday)
                or pday < 0
                or not is_strict_int(slots)
                or not (0 <= slots <= 1000)
            ):
                raise validation_error("invalid plan header")
            if not isinstance(pl["upgrades"], list):
                raise validation_error("invalid plan upgrades")
            for u in pl["upgrades"]:
                check_dict_keys(
                    u, {"deployment_id", "ecosystem", "package", "version"}, label="upgrade"
                )
            max_day = max(max_day, pday)
            state.plans[pday] = pl

        cls._load_idempotency(state, snap["idempotency"])
        state.highest_accepted_day = max(state.highest_accepted_day, max_day)
        state.min_as_of_day = max_day
        return state

    @classmethod
    def from_stage1_snapshot_dict(cls, snap: Any) -> "ExposureState":
        check_dict_keys(
            snap,
            {
                "highest_accepted_day",
                "role_tokens",
                "team_tokens",
                "used_tokens",
                "teams",
                "deployments",
                "releases",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
            },
            label="stage1 snapshot",
        )
        state = cls._load_common_header(snap)

        max_day = state.highest_accepted_day
        raw_rels = snap["releases"]
        if not isinstance(raw_rels, list):
            raise validation_error("invalid releases")
        for r in raw_rels:
            check_dict_keys(r, {"package", "version", "day"}, label="release")
            pkg = validate_package_str(r["package"], "package")
            vk = parse_version(r["version"], "plain", "version")
            rday = r["day"]
            if not is_strict_int(rday) or rday < 0:
                raise validation_error("invalid release day")
            max_day = max(max_day, rday)
            pkey = ("plain", pkg)
            state.releases.setdefault(pkey, {})[vk] = r["version"]
            lst = state.releases_sorted.setdefault(pkey, [])
            insort(lst, (vk, r["version"]))
            state.release_days[("plain", pkg, r["version"])] = rday
            state.release_requires[("plain", pkg, vk)] = ([], [])

        raw_deps = snap["deployments"]
        if not isinstance(raw_deps, list):
            raise validation_error("invalid deployments")
        for d in raw_deps:
            check_dict_keys(
                d,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
                label="deployment",
            )
            did = validate_id_str(d["deployment_id"], "deployment_id")
            tid = validate_id_str(d["team_id"], "team_id")
            if tid not in state.teams:
                raise validation_error("deployment references unknown team")
            crit = d["criticality"]
            if not is_strict_int(crit) or not (1 <= crit <= 5):
                raise validation_error("invalid criticality")
            windows = validate_windows(d["windows"])
            lsd = d["last_scan_day"]
            if lsd is not None:
                if not is_strict_int(lsd) or lsd < 0:
                    raise validation_error("invalid last_scan_day")
                max_day = max(max_day, lsd)
            pkgs_map: dict[tuple[str, str], str] = {}
            if not isinstance(d["packages"], list):
                raise validation_error("invalid deployment packages")
            for p in d["packages"]:
                check_dict_keys(p, {"package", "version"}, label="deployment package")
                pname = validate_package_str(p["package"], "package")
                parse_version(p["version"], "plain", "version")
                pkgs_map[("plain", pname)] = p["version"]
            sorted_pkgs = [
                {"ecosystem": "plain", "package": pname, "version": pkgs_map[("plain", pname)]}
                for (_eco, pname) in sorted(pkgs_map.keys())
            ]
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": pkgs_map,
                "last_scan_day": lsd,
                "freezes": [],
                "crit_history": [[0, crit]],
                "win_history": [[0, list(windows)]],
                "scan_history": [[lsd, sorted_pkgs]] if lsd is not None else [],
            }

        raw_advs = snap["advisories"]
        if not isinstance(raw_advs, list):
            raise validation_error("invalid advisories")
        for a in raw_advs:
            check_dict_keys(
                a,
                {
                    "advisory_id",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                },
                label="advisory",
            )
            aid = validate_id_str(a["advisory_id"], "advisory_id")
            pkg = validate_package_str(a["package"], "package")
            if not isinstance(a["ranges"], list) or not (1 <= len(a["ranges"]) <= 10):
                raise validation_error("invalid advisory ranges")
            ranges = [validate_range(r, "plain") for r in a["ranges"]]
            sev = a["severity"]
            lik = a["likelihood"]
            pday = a["published_day"]
            eday = a["exploited_day"]
            if not is_strict_int(sev) or not (0 <= sev <= 100):
                raise validation_error("invalid advisory severity")
            if not is_strict_int(lik) or not (0 <= lik <= 1000):
                raise validation_error("invalid advisory likelihood")
            if not is_strict_int(pday) or pday < 0:
                raise validation_error("invalid advisory published_day")
            if eday is not None and (not is_strict_int(eday) or eday < 0):
                raise validation_error("invalid advisory exploited_day")
            max_day = max(max_day, pday)
            if eday is not None:
                max_day = max(max_day, eday)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": _parse_ranges(ranges, "plain"),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "exploited_day": eday,
            }
            state.advisories_by_package.setdefault(("plain", pkg), []).append(aid)

        raw_exps = snap["exposures"]
        if not isinstance(raw_exps, list):
            raise validation_error("invalid exposures")
        for e in raw_exps:
            check_dict_keys(
                e,
                {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
                label="exposure",
            )
            did = validate_id_str(e["deployment_id"], "deployment_id")
            aid = validate_id_str(e["advisory_id"], "advisory_id")
            pkg = validate_package_str(e["package"], "package")
            parse_version(e["version"], "plain", "version")
            oday = e["opened_day"]
            fb = e["fix_by"]
            if not is_strict_int(oday) or oday < 0 or not is_strict_int(fb) or fb < oday:
                raise validation_error("invalid exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("exposure references unknown deployment or advisory")
            max_day = max(max_day, oday)
            state.open_exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "version": e["version"],
                "opened_day": oday,
                "fix_by": fb,
                "version_history": [[oday, e["version"]]],
                "closed_day": None,
            }

        raw_plans = snap["plans"]
        if not isinstance(raw_plans, list):
            raise validation_error("invalid plans")
        for pl in raw_plans:
            check_dict_keys(pl, {"day", "slots", "upgrades"}, label="plan")
            pday = pl["day"]
            slots = pl["slots"]
            if (
                not is_strict_int(pday)
                or pday < 0
                or not is_strict_int(slots)
                or not (0 <= slots <= 1000)
            ):
                raise validation_error("invalid plan header")
            if not isinstance(pl["upgrades"], list):
                raise validation_error("invalid plan upgrades")
            upgrades: list[dict[str, str]] = []
            for u in pl["upgrades"]:
                check_dict_keys(u, {"deployment_id", "package", "version"}, label="upgrade")
                upgrades.append(
                    {
                        "deployment_id": validate_id_str(u["deployment_id"], "deployment_id"),
                        "ecosystem": "plain",
                        "package": validate_package_str(u["package"], "package"),
                        "version": u["version"],
                    }
                )
            max_day = max(max_day, pday)
            state.plans[pday] = {"day": pday, "slots": slots, "upgrades": upgrades}

        cls._load_idempotency(state, snap["idempotency"])
        state.highest_accepted_day = max(state.highest_accepted_day, max_day)
        state.min_as_of_day = max_day
        return state

    def deployment_view_as_of(self, dep_id: str, day: int) -> dict[str, Any]:
        dep = self.deployments[dep_id]
        pkgs_list, lsd = self._deployment_scan_at_day(dep["scan_history"], day)
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": self._latest_at_day(dep["crit_history"], day),
            "windows": list(self._latest_at_day(dep["win_history"], day)),
            "packages": pkgs_list,
            "last_scan_day": lsd,
        }

    def deployment_view(self, dep_id: str) -> dict[str, Any]:
        dep = self.deployments[dep_id]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": dep["packages"][(eco, pkg)]}
                for (eco, pkg) in sorted(dep["packages"].keys())
            ],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv_id: str) -> dict[str, Any]:
        adv = self.advisories[adv_id]
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": adv["ranges"],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def apply_event(self, op: str, payload: dict[str, Any]) -> None:
        if "idem" in payload:
            idem = payload["idem"]
            self.idempotency[(idem["caller_id"], idem["key"])] = {
                "path": idem["path"],
                "body_canonical": idem["body_canonical"],
                "status": idem["status"],
                "response": idem["response"],
            }

        if op == "idem_only":
            return

        if op == "token":
            day = payload["day"]
            new_tok = payload["new_token"]
            if payload["kind"] == "team":
                tid = payload["team_id"]
                old_tok = self.team_tokens[tid]
                self.token_to_caller.pop(old_tok, None)
                self.team_tokens[tid] = new_tok
                self.token_to_caller[new_tok] = (f"team:{tid}", "team", tid)
            else:
                role = payload["role"]
                old_tok = self.role_tokens[role]
                self.token_to_caller.pop(old_tok, None)
                self.role_tokens[role] = new_tok
                self.token_to_caller[new_tok] = (role, role, None)
            self.used_tokens.add(new_tok)
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "release":
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ver = payload["version"]
            day = payload["day"]
            raw_reqs = payload.get("requires", [])
            pkey = (eco, pkg)
            vk = parse_version(ver, eco, "version")
            self.releases.setdefault(pkey, {})[vk] = ver
            lst = self.releases_sorted.setdefault(pkey, [])
            insort(lst, (vk, ver))
            self.release_days[(eco, pkg, ver)] = day
            self.release_requires[(eco, pkg, vk)] = (raw_reqs, _parse_requires(raw_reqs, eco))
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "yank":
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ver = payload["version"]
            day = payload["day"]
            pkey = (eco, pkg)
            vk = parse_version(ver, eco, "version")
            self.yanked_keys.setdefault(pkey, set()).add(vk)
            self.yanks[(eco, pkg, ver)] = day
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "advisory":
            aid = payload["advisory_id"]
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ranges = payload["ranges"]
            parsed_ranges = _parse_ranges(ranges, eco)
            sev = payload["severity"]
            lik = payload["likelihood"]
            day = payload["day"]
            self.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": parsed_ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": day,
                "exploited_day": None,
            }
            pkey = (eco, pkg)
            self.advisories_by_package.setdefault(pkey, []).append(aid)
            fb_day = day + fix_by_offset(sev)
            for dep_id, dep in self.deployments.items():
                ver = dep["packages"].get(pkey)
                if ver is not None and version_in_ranges(
                    parse_version(ver, eco, "version"), parsed_ranges
                ):
                    self.open_exposures[(dep_id, aid)] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": fb_day,
                        "version_history": [[day, ver]],
                        "closed_day": None,
                    }
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "exploited":
            aid = payload["advisory_id"]
            day = payload["day"]
            self.advisories[aid]["exploited_day"] = day
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "scan":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            pkgs_map = {(p["ecosystem"], p["package"]): p["version"] for p in payload["packages"]}
            sorted_pkgs = [
                {"ecosystem": eco, "package": pkg, "version": pkgs_map[(eco, pkg)]}
                for (eco, pkg) in sorted(pkgs_map.keys())
            ]
            dep = self.deployments[dep_id]
            dep["packages"] = pkgs_map
            dep["last_scan_day"] = day

            scan_hist = dep["scan_history"]
            if scan_hist and scan_hist[-1][0] == day:
                scan_hist.pop()
            prev_pkgs, _ = self._deployment_scan_at_day(scan_hist, day)
            if prev_pkgs == sorted_pkgs and scan_hist:
                scan_hist.append([day, None])
            else:
                scan_hist.append([day, sorted_pkgs])

            to_close: list[tuple[str, str]] = []
            for (e_dep, e_aid), exp in self.open_exposures.items():
                if e_dep != dep_id:
                    continue
                adv = self.advisories[e_aid]
                pkey = (adv["ecosystem"], adv["package"])
                cur_ver = pkgs_map.get(pkey)
                if cur_ver is None or not version_in_ranges(
                    parse_version(cur_ver, adv["ecosystem"], "version"), adv["parsed_ranges"]
                ):
                    to_close.append((e_dep, e_aid))
                else:
                    exp["version"] = cur_ver
                    vh = exp["version_history"]
                    if vh[-1][0] == day:
                        vh[-1][1] = cur_ver
                    elif vh[-1][1] != cur_ver:
                        vh.append([day, cur_ver])
            for key in to_close:
                closed_exp = self.open_exposures.pop(key)
                closed_exp["closed_day"] = day
                self.closed_exposures.append(closed_exp)

            for (eco, pkg), ver in pkgs_map.items():
                ver_k = parse_version(ver, eco, "version")
                for aid in self.advisories_by_package.get((eco, pkg), ()):
                    if (dep_id, aid) in self.open_exposures:
                        continue
                    adv = self.advisories[aid]
                    if version_in_ranges(ver_k, adv["parsed_ranges"]):
                        self.open_exposures[(dep_id, aid)] = {
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "opened_day": day,
                            "fix_by": day + fix_by_offset(adv["severity"]),
                            "version_history": [[day, ver]],
                            "closed_day": None,
                        }

            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "change":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            dep = self.deployments[dep_id]
            if "criticality" in payload:
                dep["criticality"] = payload["criticality"]
                ch = dep["crit_history"]
                if ch[-1][0] == day:
                    ch[-1][1] = payload["criticality"]
                else:
                    ch.append([day, payload["criticality"]])
            if "windows" in payload:
                dep["windows"] = list(payload["windows"])
                wh = dep["win_history"]
                if wh[-1][0] == day:
                    wh[-1][1] = list(payload["windows"])
                else:
                    wh.append([day, list(payload["windows"])])
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "freeze":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            self.deployments[dep_id]["freezes"].append(
                {"from": payload["from"], "until": payload["until"], "day": day}
            )
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "plan":
            day = payload["day"]
            slots = payload["slots"]
            upgrades = payload["upgrades"]
            self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        raise RuntimeError(f"unknown WAL op: {op}")


class ExposureService:
    def __init__(self, store: DurableStore) -> None:
        self.store = store
        self.state = ExposureState()
        snap, events = self.store.load_all()
        if snap is not None:
            self.state = ExposureState.from_snapshot_dict(snap)
        for op, payload in events:
            self.state.apply_event(op, payload)

    def _maybe_compact(self) -> None:
        if self.store.wal_count() >= COMPACTION_WAL_THRESHOLD:
            self.store.replace_snapshot(self.state.to_snapshot_dict())

    def _authenticate(self, auth_header: str | None) -> tuple[str, str, str | None]:
        if not auth_header:
            raise ApiError(401, "unauthenticated", "missing Authorization header")
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise ApiError(401, "unauthenticated", "invalid Authorization header")
        caller = self.state.token_to_caller.get(parts[1])
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown bearer token")
        return caller

    def _require_role(
        self,
        caller: tuple[str, str, str | None],
        allowed_roles: set[str],
    ) -> None:
        if caller[1] not in allowed_roles:
            raise ApiError(403, "forbidden", f"role '{caller[1]}' is not allowed here")

    def _check_idempotency(
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]] | None:
        rec = self.state.idempotency.get((caller_id, idem_key))
        if rec is None:
            return None
        if rec["path"] != path or rec["body_canonical"] != body_canonical:
            raise ApiError(
                409,
                "idempotency_key_reuse",
                "Idempotency-Key reused with different path or request body",
            )
        return rec["status"], rec["response"]

    def _persist_idem_failure(
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        err: ApiError,
    ) -> tuple[int, dict[str, Any]]:
        resp = err.to_dict()
        payload = {
            "idem": {
                "caller_id": caller_id,
                "key": idem_key,
                "path": path,
                "body_canonical": body_canonical,
                "status": err.status,
                "response": resp,
            }
        }
        self.store.append_event("idem_only", payload)
        self.state.apply_event("idem_only", payload)
        self._maybe_compact()
        return err.status, resp

    def _commit_mutation(
        self,
        op: str,
        payload: dict[str, Any],
        caller_id: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        status: int,
        response: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        full_payload = dict(payload)
        full_payload["idem"] = {
            "caller_id": caller_id,
            "key": idem_key,
            "path": path,
            "body_canonical": body_canonical,
            "status": status,
            "response": response,
        }
        self.store.append_event(op, full_payload)
        self.state.apply_event(op, full_payload)
        self._maybe_compact()
        return status, response

    # --- Test / lifecycle endpoints ---

    def test_reset(self, body: dict[str, Any]) -> tuple[int, None]:
        validated = validate_reset_body(body)
        new_state = ExposureState.from_reset_data(validated)
        self.store.replace_snapshot(new_state.to_snapshot_dict())
        self.state = new_state
        return 204, None

    def test_export(self) -> tuple[int, dict[str, Any]]:
        snap = self.state.to_snapshot_dict()
        mac = hmac.new(
            EXPORT_MAC_KEY_S3,
            canonical_json(snap).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return 200, {"format": EXPORT_FORMAT_S3, "state": snap, "mac": mac}

    def test_import(self, body: dict[str, Any]) -> tuple[int, None]:
        check_dict_keys(body, {"format", "state", "mac"}, label="export bundle")
        fmt = body["format"]
        if not isinstance(fmt, str) or not isinstance(body["mac"], str):
            raise validation_error("unrecognized export format")
        if not isinstance(body["state"], dict):
            raise validation_error("invalid export state")

        if fmt == EXPORT_FORMAT_S3:
            mac_key = EXPORT_MAC_KEY_S3
            loader = ExposureState.from_snapshot_dict
        elif fmt == EXPORT_FORMAT_S2:
            mac_key = EXPORT_MAC_KEY_S2
            loader = ExposureState.from_stage2_snapshot_dict
        elif fmt == EXPORT_FORMAT_S1:
            mac_key = EXPORT_MAC_KEY_S1
            loader = ExposureState.from_stage1_snapshot_dict
        else:
            raise validation_error("unrecognized export format")

        expected_mac = hmac.new(
            mac_key,
            canonical_json(body["state"]).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(body["mac"], expected_mac):
            raise validation_error("invalid export signature")

        new_state = loader(body["state"])
        self.store.replace_snapshot(new_state.to_snapshot_dict())
        self.state = new_state
        return 204, None

    # --- Authenticated GET endpoints ---

    def get_advisory(self, auth_header: str | None, advisory_id: str) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        if advisory_id not in self.state.advisories:
            raise ApiError(404, "not_found", f"unknown advisory '{advisory_id}'")
        return 200, {"advisory": self.state.advisory_view(advisory_id)}

    def get_deployment(
        self,
        auth_header: str | None,
        deployment_id: str,
        query_params: dict[str, list[str]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        dep = self.state.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")
        if caller[1] == "team" and dep["team_id"] != caller[2]:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")
        as_of = validate_as_of_only_query(
            query_params or {}, self.state.min_as_of_day, self.state.highest_accepted_day
        )
        if as_of is None:
            return 200, {"deployment": self.state.deployment_view(deployment_id)}
        return 200, {"deployment": self.state.deployment_view_as_of(deployment_id, as_of)}

    def get_exposures(
        self,
        auth_header: str | None,
        query_params: dict[str, list[str]],
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        dep_filter, eco_filter, limit, after, as_of = validate_exposures_query(
            query_params, self.state.min_as_of_day, self.state.highest_accepted_day
        )
        if dep_filter is not None:
            dep = self.state.deployments.get(dep_filter)
            if dep is None or (caller[1] == "team" and dep["team_id"] != caller[2]):
                raise ApiError(404, "not_found", f"unknown deployment '{dep_filter}'")

        d = self.state.highest_accepted_day if as_of is None else as_of
        matching: list[tuple[tuple[str, str], dict[str, Any]]] = []
        source_iter = (
            self.state.open_exposures.values()
            if as_of is None
            else chain(self.state.open_exposures.values(), self.state.closed_exposures)
        )
        for exp in source_iter:
            if as_of is not None:
                if exp["opened_day"] > d or (
                    exp["closed_day"] is not None and exp["closed_day"] <= d
                ):
                    continue
            dep_id = exp["deployment_id"]
            adv_id = exp["advisory_id"]
            if dep_filter is not None and dep_id != dep_filter:
                continue
            if eco_filter is not None and exp["ecosystem"] != eco_filter:
                continue
            if caller[1] == "team" and self.state.deployments[dep_id]["team_id"] != caller[2]:
                continue
            if after is not None and (dep_id, adv_id) <= after:
                continue
            matching.append(((dep_id, adv_id), exp))

        matching.sort(key=lambda item: item[0])
        has_more = len(matching) > limit
        page = matching[:limit]
        via_cache: dict[str, dict[tuple[str, str], list[str]]] = {}
        exposures_out = []
        for _, exp in page:
            dep_id = exp["deployment_id"]
            adv = self.state.advisories[exp["advisory_id"]]
            if dep_id not in via_cache:
                pkgs_map = (
                    self.state.deployments[dep_id]["packages"]
                    if as_of is None
                    else self.state.deployment_packages_as_of(self.state.deployments[dep_id], d)
                )
                via_cache[dep_id] = compute_via_for_packages(pkgs_map, self.state.release_requires)
            via_list = via_cache[dep_id].get((exp["ecosystem"], exp["package"]), [])
            ver_str = (
                exp["version"]
                if as_of is None
                else self.state._latest_at_day(exp["version_history"], d)
            )
            is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            exposures_out.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": exp["advisory_id"],
                    "ecosystem": exp["ecosystem"],
                    "package": exp["package"],
                    "version": ver_str,
                    "via": via_list,
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "exploited": is_exploited,
                    "overdue": d > exp["fix_by"],
                }
            )
        return 200, {"exposures": exposures_out, "has_more": has_more}

    def get_summary(
        self,
        auth_header: str | None,
        query_params: dict[str, list[str]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        as_of = validate_as_of_only_query(
            query_params or {}, self.state.min_as_of_day, self.state.highest_accepted_day
        )
        d = self.state.highest_accepted_day if as_of is None else as_of
        open_count = 0
        overdue_count = 0
        exploited_open = 0
        risk = 0
        crit_cache: dict[str, int] = {}
        source_iter = (
            self.state.open_exposures.values()
            if as_of is None
            else chain(self.state.open_exposures.values(), self.state.closed_exposures)
        )
        for exp in source_iter:
            if as_of is not None:
                if exp["opened_day"] > d or (
                    exp["closed_day"] is not None and exp["closed_day"] <= d
                ):
                    continue
            dep_id = exp["deployment_id"]
            adv = self.state.advisories[exp["advisory_id"]]
            open_count += 1
            is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            is_overdue = d > exp["fix_by"]
            if is_exploited:
                exploited_open += 1
            if is_overdue:
                overdue_count += 1
            if as_of is None:
                crit = self.state.deployments[dep_id]["criticality"]
            else:
                crit = crit_cache.get(dep_id)
                if crit is None:
                    crit = self.state._latest_at_day(
                        self.state.deployments[dep_id]["crit_history"], d
                    )
                    crit_cache[dep_id] = crit
            exp_mult = 10 if is_exploited else 1
            ov_mult = 5 if is_overdue else 1
            risk += crit * adv["severity"] * exp_mult * ov_mult
        return 200, {
            "day": d,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    # --- Authenticated idempotent POST endpoints ---

    def _validate_idem_header(self, idem_values: list[str] | None) -> str:
        if not idem_values or len(idem_values) != 1:
            raise validation_error("missing or duplicate Idempotency-Key header")
        key = idem_values[0]
        if not (1 <= len(key) <= 200):
            raise validation_error("Idempotency-Key must be 1 to 200 characters")
        return key

    def post_tokens(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_token_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        if data["kind"] == "team" and data["team_id"] not in self.state.teams:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(404, "not_found", f"unknown team '{data['team_id']}'"),
            )

        if data["token"] in self.state.used_tokens:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "token_taken", "token has already been used"),
            )

        if data["kind"] == "team":
            resp_token = {"team_id": data["team_id"], "day": day}
            op_payload = {
                "kind": "team",
                "team_id": data["team_id"],
                "new_token": data["token"],
                "day": day,
            }
        else:
            resp_token = {"role": data["role"], "day": day}
            op_payload = {
                "kind": "role",
                "role": data["role"],
                "new_token": data["token"],
                "day": day,
            }

        return self._commit_mutation(
            "token",
            op_payload,
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"token": resp_token},
        )

    def post_releases(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"feed"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_release_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        eco = data["ecosystem"]
        pkg = data["package"]
        ver = data["version"]
        vk = parse_version(ver, eco, "version")
        if vk in self.state.releases.get((eco, pkg), {}):
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_released", f"{eco} {pkg} {ver} already released"),
            )

        resp = {
            "release": {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "requires": data["requires"],
            }
        }
        return self._commit_mutation(
            "release",
            data,
            caller[0],
            idem_key,
            path,
            body_canon,
            201,
            resp,
        )

    def post_yanks(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"feed"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_yank_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        eco = data["ecosystem"]
        pkg = data["package"]
        ver = data["version"]
        vk = parse_version(ver, eco, "version")
        pkey = (eco, pkg)
        rel_ver_str = self.state.releases.get(pkey, {}).get(vk)
        if rel_ver_str is None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "unknown_release", f"unreleased package {eco} {pkg} {ver}"),
            )

        if vk in self.state.yanked_keys.get(pkey, set()):
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_yanked", f"{eco} {pkg} {rel_ver_str} already yanked"),
            )

        resp = {"yank": {"ecosystem": eco, "package": pkg, "version": rel_ver_str, "day": day}}
        return self._commit_mutation(
            "yank",
            {"ecosystem": eco, "package": pkg, "version": rel_ver_str, "day": day},
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            resp,
        )

    def post_advisories(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"feed"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_advisory_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        aid = data["advisory_id"]
        if aid in self.state.advisories:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_exists", f"advisory '{aid}' already exists"),
            )

        resp = {
            "advisory": {
                "advisory_id": aid,
                "ecosystem": data["ecosystem"],
                "package": data["package"],
                "ranges": data["ranges"],
                "severity": data["severity"],
                "likelihood": data["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
        }
        return self._commit_mutation(
            "advisory",
            data,
            caller[0],
            idem_key,
            path,
            body_canon,
            201,
            resp,
        )

    def post_advisory_exploited(
        self,
        auth_header: str | None,
        advisory_id: str,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"feed"})
        if advisory_id not in self.state.advisories:
            raise ApiError(404, "not_found", f"unknown advisory '{advisory_id}'")

        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        day = validate_exploited_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        adv = self.state.advisories[advisory_id]
        if adv["exploited_day"] is not None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_exploited", f"advisory '{advisory_id}' already exploited"),
            )

        adv_view = self.state.advisory_view(advisory_id)
        adv_view["exploited_day"] = day
        return self._commit_mutation(
            "exploited",
            {"advisory_id": advisory_id, "day": day},
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"advisory": adv_view},
        )

    def post_scans(
        self,
        auth_header: str | None,
        deployment_id: str,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"scanner"})
        if deployment_id not in self.state.deployments:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")

        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_scan_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        for entry in data["packages"]:
            eco = entry["ecosystem"]
            pkg = entry["package"]
            ver = entry["version"]
            vk = parse_version(ver, eco, "version")
            if vk not in self.state.releases.get((eco, pkg), {}):
                return self._persist_idem_failure(
                    caller[0],
                    idem_key,
                    path,
                    body_canon,
                    ApiError(409, "unknown_release", f"unreleased package {eco} {pkg} {ver}"),
                )

        dep = self.state.deployments[deployment_id]
        sorted_pkgs = sorted(data["packages"], key=lambda p: (p["ecosystem"], p["package"]))
        dep_view = {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": sorted_pkgs,
            "last_scan_day": day,
        }
        return self._commit_mutation(
            "scan",
            {"deployment_id": deployment_id, "day": day, "packages": data["packages"]},
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"deployment": dep_view},
        )

    def post_changes(
        self,
        auth_header: str | None,
        deployment_id: str,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        if deployment_id not in self.state.deployments:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")

        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_change_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        dep_view = self.state.deployment_view(deployment_id)
        if "criticality" in data:
            dep_view["criticality"] = data["criticality"]
        if "windows" in data:
            dep_view["windows"] = list(data["windows"])

        op_payload: dict[str, Any] = {"deployment_id": deployment_id, "day": day}
        if "criticality" in data:
            op_payload["criticality"] = data["criticality"]
        if "windows" in data:
            op_payload["windows"] = data["windows"]

        return self._commit_mutation(
            "change",
            op_payload,
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"deployment": dep_view},
        )

    def post_freezes(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_freeze_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        dep_id = data["deployment_id"]
        dep = self.state.deployments.get(dep_id)
        if dep is None or (caller[1] == "team" and dep["team_id"] != caller[2]):
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(404, "not_found", f"unknown deployment '{dep_id}'"),
            )

        resp = {
            "freeze": {
                "deployment_id": dep_id,
                "from": data["from"],
                "until": data["until"],
                "day": day,
            }
        }
        return self._commit_mutation(
            "freeze",
            data,
            caller[0],
            idem_key,
            path,
            body_canon,
            201,
            resp,
        )

    def _compute_plan_upgrades(self, day: int, slots: int) -> list[dict[str, str]]:
        return compute_plan_upgrades(self.state, day, slots)

    def post_plans(
        self,
        auth_header: str | None,
        idem_values: list[str] | None,
        path: str,
        raw_body: bytes,
        parse_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_plan_body(raw_dict)
        body_canon = canonical_json(raw_dict)

        replay = self._check_idempotency(caller[0], idem_key, path, body_canon)
        if replay is not None:
            return replay

        day = data["day"]
        if day < self.state.highest_accepted_day:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "day is lower than highest accepted day"),
            )

        if day in self.state.plans:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_planned", f"plan already exists for day {day}"),
            )

        upgrades = self._compute_plan_upgrades(day, data["slots"])
        resp = {"plan": {"day": day, "slots": data["slots"], "upgrades": upgrades}}
        return self._commit_mutation(
            "plan",
            {"day": day, "slots": data["slots"], "upgrades": upgrades},
            caller[0],
            idem_key,
            path,
            body_canon,
            201,
            resp,
        )
