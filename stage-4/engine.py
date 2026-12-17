from bisect import bisect_left, bisect_right
import hashlib
import hmac
from typing import Any

from planner import compute_plan_upgrades, compute_via_for_packages, version_in_ranges
from store import DurableStore
from validation import (
    ApiError,
    ECOSYSTEM_SET,
    canonical_json,
    check_dict_keys,
    fix_by_offset,
    is_strict_int,
    parse_version,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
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
    validate_summary_query,
    validate_token_body,
    validate_windows,
    validate_withdrawal_body,
    validate_yank_body,
    validation_error,
)

EXPORT_FORMAT_S1 = "exposure-stage1-v1"
EXPORT_MAC_KEY_S1 = b"exposure-stage1-export-integrity-v1"
EXPORT_FORMAT_S2 = "exposure-stage2-v1"
EXPORT_MAC_KEY_S2 = b"exposure-stage2-export-integrity-v1"
EXPORT_FORMAT_S3 = "exposure-stage3-v1"
EXPORT_MAC_KEY_S3 = b"exposure-stage3-export-integrity-v1"
EXPORT_FORMAT_S4 = "exposure-stage4-v1"
EXPORT_MAC_KEY_S4 = b"exposure-stage4-export-integrity-v1"
COMPACTION_WAL_THRESHOLD = 2000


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
        self.min_known_day: int = 0
        self.min_scan_day: int = 0
        self.last_seq: int = 0
        self.cutoff_days: list[int] = []
        self.cutoff_seqs: list[int] = []
        self.late_scan_events: list[tuple[int, int, str]] = []
        self.known_snapshot_cache: dict[tuple[int, int], dict[str, list[tuple[str, int]]]] = {}
        self.summary_epoch: int = 0
        self.summary_cache: dict[tuple[int, int, int | None], dict[str, int]] = {}
        self.sorted_dep_ids: list[str] = []
        self.acceptance_deps: set[str] = set()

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
        self.open_exposures_by_dep: dict[str, set[str]] = {}
        self.closed_exposures_by_dep: dict[str, list[dict[str, Any]]] = {}
        self.frozen_closed_exposures_by_dep: dict[str, list[dict[str, Any]]] = {}
        self.acceptances: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}
        self._ver_key_cache: dict[tuple[str, str], Any] = {}

    def _vk(self, eco: str, ver_str: str) -> Any:
        key = (eco, ver_str)
        res = self._ver_key_cache.get(key)
        if res is None:
            res = parse_version(ver_str, eco, "version")
            self._ver_key_cache[key] = res
        return res

    def _advance_day_and_seq(self, day: int) -> int:
        prev_seq = self.last_seq
        if day > self.highest_accepted_day:
            self.cutoff_days.append(day - 1)
            self.cutoff_seqs.append(prev_seq)
            self.highest_accepted_day = day
        self.last_seq = prev_seq + 1
        return self.last_seq

    def cutoff_for_known(self, known: int | None) -> int:
        if known is None or known >= self.highest_accepted_day:
            return self.last_seq
        idx = bisect_left(self.cutoff_days, known)
        if idx < len(self.cutoff_seqs):
            return self.cutoff_seqs[idx]
        return self.last_seq

    def accepted_until_on_day(
        self, dep_id: str, adv_id: str, day: int, cutoff: int | None = None
    ) -> int | None:
        if dep_id not in self.acceptance_deps:
            return None
        accs = self.acceptances.get((dep_id, adv_id))
        if not accs:
            return None
        best: int | None = None
        if cutoff is None or cutoff >= self.last_seq:
            for f, u, _s in accs:
                if f <= day <= u and (best is None or u > best):
                    best = u
        else:
            for f, u, s in accs:
                if s <= cutoff and f <= day <= u and (best is None or u > best):
                    best = u
        return best

    def is_accepted_on_day(self, dep_id: str, adv_id: str, day: int) -> bool:
        if dep_id not in self.acceptance_deps:
            return False
        accs = self.acceptances.get((dep_id, adv_id))
        if not accs:
            return False
        for f, u, _s in accs:
            if f <= day <= u:
                return True
        return False

    @classmethod
    def from_reset_data(cls, data: dict[str, Any]) -> "ExposureState":
        state = cls()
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
                "crit_history": [[0, 0, d["criticality"]]],
                "win_history": [[0, 0, list(d["windows"])]],
                "scans": [],
                "scan_days": [],
                "imported_floor_day": None,
                "imported_pkgs_at_floor": None,
                "imported_open_at_floor": {},
            }
            state.open_exposures_by_dep[did] = set()
            state.closed_exposures_by_dep[did] = []
            state.frozen_closed_exposures_by_dep[did] = []
        state.sorted_dep_ids = sorted(state.deployments.keys())
        return state

    def to_snapshot_dict(self) -> dict[str, Any]:
        pkg_set_index: dict[tuple[tuple[str, str, str], ...], int] = {}
        pkg_sets: list[list[dict[str, str]]] = []

        def intern_pkg_map(pmap: dict[tuple[str, str], str]) -> int:
            key = tuple((eco, pkg, pmap[(eco, pkg)]) for (eco, pkg) in sorted(pmap.keys()))
            idx = pkg_set_index.get(key)
            if idx is None:
                idx = len(pkg_sets)
                pkg_set_index[key] = idx
                pkg_sets.append(
                    [{"ecosystem": eco, "package": pkg, "version": ver} for eco, pkg, ver in key]
                )
            return idx

        deployments_out = []
        for did in sorted(self.deployments.keys()):
            dep = self.deployments[did]
            scans_out = [[sday, sseq, intern_pkg_map(pmap)] for sday, sseq, pmap in dep["scans"]]
            imp_pkgs_id = (
                intern_pkg_map(dep["imported_pkgs_at_floor"])
                if dep["imported_pkgs_at_floor"] is not None
                else None
            )
            deployments_out.append(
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
                    "crit_history": [[d, s, c] for d, s, c in dep["crit_history"]],
                    "win_history": [[d, s, list(w)] for d, s, w in dep["win_history"]],
                    "scans": scans_out,
                    "imported_floor_day": dep["imported_floor_day"],
                    "imported_pkgs_set_id": imp_pkgs_id,
                    "imported_open_at_floor": dict(dep["imported_open_at_floor"]),
                }
            )

        open_exps_out = [
            {
                "deployment_id": exp["deployment_id"],
                "advisory_id": exp["advisory_id"],
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "opened_day": exp["opened_day"],
                "open_seq": exp["open_seq"],
            }
            for exp in (self.open_exposures[k] for k in sorted(self.open_exposures.keys()))
        ]

        closed_exps_out = [
            {
                "deployment_id": exp["deployment_id"],
                "advisory_id": exp["advisory_id"],
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "opened_day": exp["opened_day"],
                "open_seq": exp["open_seq"],
                "closed_day": exp["closed_day"],
                "close_seq": exp["close_seq"],
            }
            for did in sorted(self.closed_exposures_by_dep.keys())
            for exp in self.closed_exposures_by_dep[did]
        ]

        frozen_closed_out = [
            {
                "deployment_id": exp["deployment_id"],
                "advisory_id": exp["advisory_id"],
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "opened_day": exp["opened_day"],
                "open_seq": exp["open_seq"],
                "closed_day": exp["closed_day"],
                "close_seq": exp["close_seq"],
            }
            for did in sorted(self.frozen_closed_exposures_by_dep.keys())
            for exp in self.frozen_closed_exposures_by_dep[did]
        ]

        acceptances_out = [
            {
                "deployment_id": did,
                "advisory_id": aid,
                "from": f,
                "until": u,
                "seq": s,
            }
            for (did, aid), lst in sorted(self.acceptances.items())
            for f, u, s in lst
        ]

        return {
            "highest_accepted_day": self.highest_accepted_day,
            "min_as_of_day": self.min_as_of_day,
            "min_known_day": self.min_known_day,
            "min_scan_day": self.min_scan_day,
            "last_seq": self.last_seq,
            "cutoff_days": list(self.cutoff_days),
            "cutoff_seqs": list(self.cutoff_seqs),
            "late_scan_events": [[d, s, did] for d, s, did in self.late_scan_events],
            "role_tokens": dict(self.role_tokens),
            "team_tokens": dict(self.team_tokens),
            "used_tokens": sorted(self.used_tokens),
            "teams": sorted(self.teams),
            "package_sets": pkg_sets,
            "deployments": deployments_out,
            "releases": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": self.release_requires[(eco, pkg, self._vk(eco, ver))][0],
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
                    "pub_seq": adv["pub_seq"],
                    "exploited_day": adv["exploited_day"],
                    "exploited_seq": adv["exploited_seq"],
                    "amended_day": adv["amended_day"],
                    "withdrawn_day": adv["withdrawn_day"],
                    "events": [
                        [ev_d, ev_s, ev_kind, ev_ranges, ev_sev]
                        for ev_d, ev_s, ev_kind, ev_ranges, _ev_pr, ev_sev in adv["events"]
                    ],
                }
                for adv in (self.advisories[k] for k in sorted(self.advisories.keys()))
            ],
            "exposures": open_exps_out,
            "closed_exposures": closed_exps_out,
            "frozen_closed_exposures": frozen_closed_out,
            "acceptances": acceptances_out,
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
            idx = bisect_left(lst, (vk, r["version"]))
            lst.insert(idx, (vk, r["version"]))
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

    @staticmethod
    def _latest_history_at(
        history: list[list[Any]], day: int, cutoff: int | None = None
    ) -> Any:
        res = history[0][2]
        if cutoff is None:
            for eday, _eseq, val in history:
                if eday <= day:
                    res = val
                else:
                    break
        else:
            for eday, eseq, val in history:
                if eday > day:
                    break
                if eseq <= cutoff:
                    res = val
        return res

    @staticmethod
    def _deployment_scan_at(
        dep: dict[str, Any], day: int, cutoff: int | None = None
    ) -> tuple[dict[tuple[str, str], str], int | None]:
        scans = dep["scans"]
        scan_days = dep["scan_days"]
        idx = bisect_right(scan_days, day) - 1
        if cutoff is not None:
            while idx >= 0 and scans[idx][1] > cutoff:
                idx -= 1
        if idx < 0:
            if dep["imported_floor_day"] is not None and dep["imported_floor_day"] <= day:
                return dict(dep["imported_pkgs_at_floor"] or {}), dep["imported_floor_day"]
            return {}, None
        return scans[idx][2], scans[idx][0]

    def deployment_packages_as_of(
        self, dep: dict[str, Any], day: int, cutoff: int | None = None
    ) -> dict[tuple[str, str], str]:
        pkgs_map, _lsd = self._deployment_scan_at(dep, day, cutoff)
        return pkgs_map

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

    def deployment_view_as_of(self, dep_id: str, day: int) -> dict[str, Any]:
        dep = self.deployments[dep_id]
        pkgs_map, lsd = self._deployment_scan_at(dep, day, None)
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": self._latest_history_at(dep["crit_history"], day, None),
            "windows": list(self._latest_history_at(dep["win_history"], day, None)),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": pkgs_map[(eco, pkg)]}
                for (eco, pkg) in sorted(pkgs_map.keys())
            ],
            "last_scan_day": lsd,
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
            "amended_day": adv["amended_day"],
            "withdrawn_day": adv["withdrawn_day"],
        }

    @staticmethod
    def _advisory_state_at(
        adv: dict[str, Any], day: int, cutoff: int | None = None
    ) -> tuple[bool, list[tuple[Any | None, Any | None]] | None, int]:
        """Returns (is_active, parsed_ranges_or_none, severity_on_day)."""
        evs = adv["events"]
        last_ev = None
        if cutoff is None:
            for ev in evs:
                if ev[0] <= day:
                    last_ev = ev
                else:
                    break
        else:
            for ev in evs:
                if ev[0] > day:
                    break
                if ev[1] <= cutoff:
                    last_ev = ev
        if last_ev is None:
            return False, None, adv["severity"]
        if last_ev[2] == "withdraw":
            return False, None, last_ev[5]
        return True, last_ev[4], last_ev[5]

    @classmethod
    def from_snapshot_dict(cls, snap: Any) -> "ExposureState":
        check_dict_keys(
            snap,
            {
                "highest_accepted_day",
                "min_as_of_day",
                "min_known_day",
                "min_scan_day",
                "last_seq",
                "cutoff_days",
                "cutoff_seqs",
                "late_scan_events",
                "role_tokens",
                "team_tokens",
                "used_tokens",
                "teams",
                "package_sets",
                "deployments",
                "releases",
                "yanks",
                "advisories",
                "exposures",
                "closed_exposures",
                "frozen_closed_exposures",
                "acceptances",
                "plans",
                "idempotency",
            },
            label="snapshot",
        )
        state = cls._load_common_header(snap)
        for key_name in ("min_as_of_day", "min_known_day", "min_scan_day"):
            v = snap[key_name]
            if not is_strict_int(v) or v < 0 or v > state.highest_accepted_day:
                raise validation_error(f"invalid {key_name}")
            setattr(state, key_name, v)

        lseq = snap["last_seq"]
        if not is_strict_int(lseq) or lseq < 0:
            raise validation_error("invalid last_seq")
        state.last_seq = lseq

        cdays = snap["cutoff_days"]
        cseqs = snap["cutoff_seqs"]
        if not isinstance(cdays, list) or not isinstance(cseqs, list) or len(cdays) != len(cseqs):
            raise validation_error("invalid cutoff arrays")
        prev_cd = -1
        for cd, cs in zip(cdays, cseqs):
            if (
                not is_strict_int(cd)
                or cd < 0
                or cd <= prev_cd
                or not is_strict_int(cs)
                or cs < 0
                or cs > state.last_seq
            ):
                raise validation_error("invalid cutoff entry")
            prev_cd = cd
            state.cutoff_days.append(cd)
            state.cutoff_seqs.append(cs)

        raw_lse = snap["late_scan_events"]
        if not isinstance(raw_lse, list):
            raise validation_error("invalid late_scan_events")
        for item in raw_lse:
            if not isinstance(item, list) or len(item) != 3:
                raise validation_error("invalid late_scan_event")
            ld, ls, ldid = item
            if not is_strict_int(ld) or ld < 0 or not is_strict_int(ls) or ls < 0:
                raise validation_error("invalid late_scan_event values")
            state.late_scan_events.append((ld, ls, validate_id_str(ldid, "deployment_id")))

        cls._load_releases_and_yanks(state, snap, require_requires=True)

        raw_psets = snap["package_sets"]
        if not isinstance(raw_psets, list):
            raise validation_error("invalid package_sets")
        pkg_sets: list[dict[tuple[str, str], str]] = []
        for pset in raw_psets:
            if not isinstance(pset, list):
                raise validation_error("invalid package_set")
            pmap: dict[tuple[str, str], str] = {}
            for p in pset:
                check_dict_keys(p, {"ecosystem", "package", "version"}, label="package entry")
                eco = p["ecosystem"]
                if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                    raise validation_error("invalid package ecosystem")
                pname = validate_package_str(p["package"], "package")
                parse_version(p["version"], eco, "version")
                pmap[(eco, pname)] = p["version"]
            pkg_sets.append(pmap)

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
                    "scans",
                    "imported_floor_day",
                    "imported_pkgs_set_id",
                    "imported_open_at_floor",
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
                if not isinstance(item, list) or len(item) != 3:
                    raise validation_error("invalid crit_history entry")
                cday, cseq, cval = item
                if (
                    not is_strict_int(cday)
                    or cday < 0
                    or not is_strict_int(cseq)
                    or cseq < 0
                    or not is_strict_int(cval)
                    or not (1 <= cval <= 5)
                ):
                    raise validation_error("invalid crit_history value")
                crit_hist.append([cday, cseq, cval])

            if not isinstance(d["win_history"], list) or not d["win_history"]:
                raise validation_error("invalid win_history")
            win_hist: list[list[Any]] = []
            for item in d["win_history"]:
                if not isinstance(item, list) or len(item) != 3:
                    raise validation_error("invalid win_history entry")
                wday, wseq, wval = item
                if not is_strict_int(wday) or wday < 0 or not is_strict_int(wseq) or wseq < 0:
                    raise validation_error("invalid win_history entry")
                win_hist.append([wday, wseq, validate_windows(wval)])

            if not isinstance(d["scans"], list):
                raise validation_error("invalid scans")
            scans_list: list[tuple[int, int, dict[tuple[str, str], str]]] = []
            scan_days: list[int] = []
            for item in d["scans"]:
                if not isinstance(item, list) or len(item) != 3:
                    raise validation_error("invalid scan entry")
                sday, sseq, sid = item
                if (
                    not is_strict_int(sday)
                    or sday < 0
                    or not is_strict_int(sseq)
                    or sseq < 0
                    or not is_strict_int(sid)
                    or not (0 <= sid < len(pkg_sets))
                ):
                    raise validation_error("invalid scan reference")
                scans_list.append((sday, sseq, pkg_sets[sid]))
                scan_days.append(sday)

            ifd = d["imported_floor_day"]
            if ifd is not None and (not is_strict_int(ifd) or ifd < 0):
                raise validation_error("invalid imported_floor_day")
            ipsid = d["imported_pkgs_set_id"]
            if ipsid is not None and (not is_strict_int(ipsid) or not (0 <= ipsid < len(pkg_sets))):
                raise validation_error("invalid imported_pkgs_set_id")
            imp_open_raw = d["imported_open_at_floor"]
            if not isinstance(imp_open_raw, dict):
                raise validation_error("invalid imported_open_at_floor")
            imp_open: dict[str, int] = {}
            for k_aid, v_od in imp_open_raw.items():
                if not is_strict_int(v_od) or v_od < 0:
                    raise validation_error("invalid imported_open_at_floor value")
                imp_open[validate_id_str(k_aid, "advisory_id")] = v_od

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
                "scans": scans_list,
                "scan_days": scan_days,
                "imported_floor_day": ifd,
                "imported_pkgs_at_floor": pkg_sets[ipsid] if ipsid is not None else None,
                "imported_open_at_floor": imp_open,
            }
            state.open_exposures_by_dep[did] = set()
            state.closed_exposures_by_dep[did] = []
            state.frozen_closed_exposures_by_dep[did] = []

        raw_advs = snap["advisories"]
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
                    "pub_seq",
                    "exploited_day",
                    "exploited_seq",
                    "amended_day",
                    "withdrawn_day",
                    "events",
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
            pseq = a["pub_seq"]
            eday = a["exploited_day"]
            eseq = a["exploited_seq"]
            aday = a["amended_day"]
            wday = a["withdrawn_day"]
            if not is_strict_int(sev) or not (0 <= sev <= 100):
                raise validation_error("invalid advisory severity")
            if not is_strict_int(lik) or not (0 <= lik <= 1000):
                raise validation_error("invalid advisory likelihood")
            if not is_strict_int(pday) or pday < 0 or not is_strict_int(pseq) or pseq < 0:
                raise validation_error("invalid advisory published_day")
            if eday is not None and (not is_strict_int(eday) or eday < 0):
                raise validation_error("invalid advisory exploited_day")
            if eseq is not None and (not is_strict_int(eseq) or eseq < 0):
                raise validation_error("invalid advisory exploited_seq")
            if aday is not None and (not is_strict_int(aday) or aday < 0):
                raise validation_error("invalid advisory amended_day")
            if wday is not None and (not is_strict_int(wday) or wday < 0):
                raise validation_error("invalid advisory withdrawn_day")
            raw_evs = a["events"]
            if not isinstance(raw_evs, list) or not raw_evs:
                raise validation_error("invalid advisory events")
            evs = []
            for ev in raw_evs:
                if not isinstance(ev, list) or len(ev) != 5:
                    raise validation_error("invalid advisory event")
                ev_d, ev_s, ev_kind, ev_ranges, ev_sev = ev
                if (
                    not is_strict_int(ev_d)
                    or ev_d < 0
                    or not is_strict_int(ev_s)
                    or ev_s < 0
                    or ev_kind not in ("publish", "amend", "withdraw")
                    or not is_strict_int(ev_sev)
                    or not (0 <= ev_sev <= 100)
                ):
                    raise validation_error("invalid advisory event entry")
                if not isinstance(ev_ranges, list) or not (1 <= len(ev_ranges) <= 10):
                    raise validation_error("invalid advisory event ranges")
                v_ranges = [validate_range(r, eco) for r in ev_ranges]
                evs.append(
                    (ev_d, ev_s, ev_kind, v_ranges, _parse_ranges(v_ranges, eco), ev_sev)
                )

            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": _parse_ranges(ranges, eco),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "pub_seq": pseq,
                "exploited_day": eday,
                "exploited_seq": eseq,
                "amended_day": aday,
                "withdrawn_day": wday,
                "events": evs,
            }
            state.advisories_by_package.setdefault((eco, pkg), []).append(aid)

        raw_exps = snap["exposures"]
        if not isinstance(raw_exps, list):
            raise validation_error("invalid exposures")
        for e in raw_exps:
            check_dict_keys(
                e,
                {"deployment_id", "advisory_id", "ecosystem", "package", "opened_day", "open_seq"},
                label="exposure",
            )
            did = validate_id_str(e["deployment_id"], "deployment_id")
            aid = validate_id_str(e["advisory_id"], "advisory_id")
            eco = e["ecosystem"]
            if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                raise validation_error("invalid exposure ecosystem")
            pkg = validate_package_str(e["package"], "package")
            oday = e["opened_day"]
            oseq = e["open_seq"]
            if not is_strict_int(oday) or oday < 0 or not is_strict_int(oseq) or oseq < 0:
                raise validation_error("invalid exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("exposure references unknown deployment or advisory")
            state.open_exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": oday,
                "open_seq": oseq,
                "closed_day": None,
                "close_seq": None,
            }
            state.open_exposures_by_dep[did].add(aid)

        for field_name, target_map in (
            ("closed_exposures", state.closed_exposures_by_dep),
            ("frozen_closed_exposures", state.frozen_closed_exposures_by_dep),
        ):
            raw_closed = snap[field_name]
            if not isinstance(raw_closed, list):
                raise validation_error(f"invalid {field_name}")
            for e in raw_closed:
                check_dict_keys(
                    e,
                    {
                        "deployment_id",
                        "advisory_id",
                        "ecosystem",
                        "package",
                        "opened_day",
                        "open_seq",
                        "closed_day",
                        "close_seq",
                    },
                    label=field_name,
                )
                did = validate_id_str(e["deployment_id"], "deployment_id")
                aid = validate_id_str(e["advisory_id"], "advisory_id")
                eco = e["ecosystem"]
                if not isinstance(eco, str) or eco not in ECOSYSTEM_SET:
                    raise validation_error("invalid closed exposure ecosystem")
                pkg = validate_package_str(e["package"], "package")
                oday = e["opened_day"]
                oseq = e["open_seq"]
                cday = e["closed_day"]
                cseq = e["close_seq"]
                if (
                    not is_strict_int(oday)
                    or oday < 0
                    or not is_strict_int(oseq)
                    or oseq < 0
                    or not is_strict_int(cday)
                    or cday < oday
                    or not is_strict_int(cseq)
                    or cseq < 0
                ):
                    raise validation_error("invalid closed exposure days")
                if did not in state.deployments or aid not in state.advisories:
                    raise validation_error("closed exposure references unknown deployment or advisory")
                target_map[did].append(
                    {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "opened_day": oday,
                        "open_seq": oseq,
                        "closed_day": cday,
                        "close_seq": cseq,
                    }
                )

        raw_accs = snap["acceptances"]
        if not isinstance(raw_accs, list):
            raise validation_error("invalid acceptances")
        for acc in raw_accs:
            check_dict_keys(
                acc, {"deployment_id", "advisory_id", "from", "until", "seq"}, label="acceptance"
            )
            did = validate_id_str(acc["deployment_id"], "deployment_id")
            aid = validate_id_str(acc["advisory_id"], "advisory_id")
            fday, uday, aseq = acc["from"], acc["until"], acc["seq"]
            if (
                not is_strict_int(fday)
                or fday < 0
                or not is_strict_int(uday)
                or uday < fday
                or not is_strict_int(aseq)
                or aseq < 0
            ):
                raise validation_error("invalid acceptance values")
            state.acceptances.setdefault((did, aid), []).append((fday, uday, aseq))
            state.acceptance_deps.add(did)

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
        state.sorted_dep_ids = sorted(state.deployments.keys())
        return state

    @classmethod
    def _validate_advisories_list_compat(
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
            pranges = _parse_ranges(ranges, eco)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": pranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "pub_seq": 0,
                "exploited_day": eday,
                "exploited_seq": 0 if eday is not None else None,
                "amended_day": None,
                "withdrawn_day": None,
                "events": [(pday, 0, "publish", ranges, pranges, sev)],
            }
            state.advisories_by_package.setdefault((eco, pkg), []).append(aid)
        return max_day

    @classmethod
    def from_stage3_snapshot_dict(cls, snap: Any) -> "ExposureState":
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
            label="stage3 snapshot",
        )
        state = cls._load_common_header(snap)
        min_day = snap["min_as_of_day"]
        if not is_strict_int(min_day) or min_day < 0 or min_day > state.highest_accepted_day:
            raise validation_error("invalid min_as_of_day")

        max_day = cls._load_releases_and_yanks(state, snap, require_requires=True)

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
            if lsd is not None:
                if not is_strict_int(lsd) or lsd < 0:
                    raise validation_error("invalid last_scan_day")
                max_day = max(max_day, lsd)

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
                max_day = max(max_day, fday)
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
                max_day = max(max_day, cday)
                crit_hist.append([cday, 0, cval])

            if not isinstance(d["win_history"], list) or not d["win_history"]:
                raise validation_error("invalid win_history")
            win_hist: list[list[Any]] = []
            for item in d["win_history"]:
                if not isinstance(item, list) or len(item) != 2:
                    raise validation_error("invalid win_history entry")
                wday, wval = item
                if not is_strict_int(wday) or wday < 0:
                    raise validation_error("invalid win_history day")
                max_day = max(max_day, wday)
                win_hist.append([wday, 0, validate_windows(wval)])

            if not isinstance(d["scan_history"], list):
                raise validation_error("invalid scan_history")
            scans_list: list[tuple[int, int, dict[tuple[str, str], str]]] = []
            scan_days: list[int] = []
            prev_pmap: dict[tuple[str, str], str] = {}
            for item in d["scan_history"]:
                if not isinstance(item, list) or len(item) != 2:
                    raise validation_error("invalid scan_history entry")
                sday, spkgs = item
                if not is_strict_int(sday) or sday < 0:
                    raise validation_error("invalid scan_history day")
                max_day = max(max_day, sday)
                if spkgs is None:
                    pmap = prev_pmap
                else:
                    if not isinstance(spkgs, list):
                        raise validation_error("invalid scan_history packages")
                    pmap = {}
                    for sp in spkgs:
                        check_dict_keys(sp, {"ecosystem", "package", "version"}, label="scan package")
                        seco = sp["ecosystem"]
                        if not isinstance(seco, str) or seco not in ECOSYSTEM_SET:
                            raise validation_error("invalid scan package ecosystem")
                        spkg = validate_package_str(sp["package"], "package")
                        parse_version(sp["version"], seco, "version")
                        pmap[(seco, spkg)] = sp["version"]
                    prev_pmap = pmap
                scans_list.append((sday, 0, pmap))
                scan_days.append(sday)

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
                "scans": scans_list,
                "scan_days": scan_days,
                "imported_floor_day": None,
                "imported_pkgs_at_floor": dict(pkgs_map),
                "imported_open_at_floor": {},
            }
            state.open_exposures_by_dep[did] = set()
            state.closed_exposures_by_dep[did] = []
            state.frozen_closed_exposures_by_dep[did] = []

        max_day = cls._validate_advisories_list_compat(state, snap["advisories"], max_day)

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
            max_day = max(max_day, oday)
            state.open_exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": oday,
                "open_seq": 0,
                "closed_day": None,
                "close_seq": None,
            }
            state.open_exposures_by_dep[did].add(aid)
            state.deployments[did]["imported_open_at_floor"][aid] = oday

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
            max_day = max(max_day, cday)
            state.frozen_closed_exposures_by_dep[did].append(
                {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "opened_day": oday,
                    "open_seq": 0,
                    "closed_day": cday,
                    "close_seq": 0,
                }
            )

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
        floor = state.highest_accepted_day
        for dep in state.deployments.values():
            dep["imported_floor_day"] = floor
        state.min_as_of_day = floor
        state.min_known_day = floor
        state.min_scan_day = floor
        state.sorted_dep_ids = sorted(state.deployments.keys())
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
                "crit_history": [[0, 0, crit]],
                "win_history": [[0, 0, list(windows)]],
                "scans": [(lsd, 0, pkgs_map)] if lsd is not None else [],
                "scan_days": [lsd] if lsd is not None else [],
                "imported_floor_day": None,
                "imported_pkgs_at_floor": dict(pkgs_map),
                "imported_open_at_floor": {},
            }
            state.open_exposures_by_dep[did] = set()
            state.closed_exposures_by_dep[did] = []
            state.frozen_closed_exposures_by_dep[did] = []

        max_day = cls._validate_advisories_list_compat(state, snap["advisories"], max_day)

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
            state.open_exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": oday,
                "open_seq": 0,
                "closed_day": None,
                "close_seq": None,
            }
            state.open_exposures_by_dep[did].add(aid)
            state.deployments[did]["imported_open_at_floor"][aid] = oday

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
        floor = state.highest_accepted_day
        for dep in state.deployments.values():
            dep["imported_floor_day"] = floor
        state.min_as_of_day = floor
        state.min_known_day = floor
        state.min_scan_day = floor
        state.sorted_dep_ids = sorted(state.deployments.keys())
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
            idx = bisect_left(lst, (vk, r["version"]))
            lst.insert(idx, (vk, r["version"]))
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
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": pkgs_map,
                "last_scan_day": lsd,
                "freezes": [],
                "crit_history": [[0, 0, crit]],
                "win_history": [[0, 0, list(windows)]],
                "scans": [(lsd, 0, pkgs_map)] if lsd is not None else [],
                "scan_days": [lsd] if lsd is not None else [],
                "imported_floor_day": None,
                "imported_pkgs_at_floor": dict(pkgs_map),
                "imported_open_at_floor": {},
            }
            state.open_exposures_by_dep[did] = set()
            state.closed_exposures_by_dep[did] = []
            state.frozen_closed_exposures_by_dep[did] = []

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
            pranges = _parse_ranges(ranges, "plain")
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": pranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "pub_seq": 0,
                "exploited_day": eday,
                "exploited_seq": 0 if eday is not None else None,
                "amended_day": None,
                "withdrawn_day": None,
                "events": [(pday, 0, "publish", ranges, pranges, sev)],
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
                "opened_day": oday,
                "open_seq": 0,
                "closed_day": None,
                "close_seq": None,
            }
            state.open_exposures_by_dep[did].add(aid)
            state.deployments[did]["imported_open_at_floor"][aid] = oday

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
        floor = state.highest_accepted_day
        for dep in state.deployments.values():
            dep["imported_floor_day"] = floor
        state.min_as_of_day = floor
        state.min_known_day = floor
        state.min_scan_day = floor
        state.sorted_dep_ids = sorted(state.deployments.keys())
        return state

    def _recompute_deployment_exposures(self, dep_id: str) -> None:
        dep = self.deployments[dep_id]
        for aid in self.open_exposures_by_dep[dep_id]:
            self.open_exposures.pop((dep_id, aid), None)
        self.open_exposures_by_dep[dep_id].clear()
        closed_list = self.closed_exposures_by_dep[dep_id]
        closed_list.clear()

        imp_floor = dep["imported_floor_day"]
        imp_pkgs = dep["imported_pkgs_at_floor"]
        imp_open = dep["imported_open_at_floor"]

        all_pkeys: set[tuple[str, str]] = set()
        if imp_pkgs is not None:
            all_pkeys.update(imp_pkgs.keys())
        for sday, sseq, pmap in dep["scans"]:
            if imp_floor is not None and sseq == 0:
                continue
            all_pkeys.update(pmap.keys())
        for aid in imp_open:
            adv = self.advisories[aid]
            all_pkeys.add((adv["ecosystem"], adv["package"]))

        if imp_floor is None:
            post_scans = dep["scans"]
        else:
            post_scans = [sc for sc in dep["scans"] if sc[1] >= 1]

        for pkey in all_pkeys:
            adv_ids = self.advisories_by_package.get(pkey)
            if not adv_ids:
                continue
            eco, pkg = pkey

            # Compress consecutive identical versions across post_scans for this pkey
            init_ver_str = imp_pkgs.get(pkey) if (imp_floor is not None and imp_pkgs is not None) else None
            init_ver_k = self._vk(eco, init_ver_str) if init_ver_str is not None else None
            pkg_changes: list[tuple[int, int, Any | None]] = []
            prev_vk = init_ver_k if imp_floor is not None else object()
            for sday, sseq, pmap in post_scans:
                vs = pmap.get(pkey)
                vk = self._vk(eco, vs) if vs is not None else None
                if vk != prev_vk:
                    pkg_changes.append((sday, sseq, vk))
                    prev_vk = vk

            for aid in adv_ids:
                adv = self.advisories[aid]
                if imp_floor is None:
                    cur_vk: Any | None = None
                    cur_ranges: list[tuple[Any | None, Any | None]] | None = None
                    open_start: tuple[int, int] | None = None
                    adv_evs = adv["events"]
                else:
                    cur_vk = init_ver_k
                    if adv["pub_seq"] == 0:
                        base_ev = None
                        for ev in adv["events"]:
                            if ev[1] == 0:
                                base_ev = ev
                            else:
                                break
                        cur_ranges = (
                            None if (base_ev is None or base_ev[2] == "withdraw") else base_ev[4]
                        )
                    else:
                        cur_ranges = None
                    open_day_imp = imp_open.get(aid)
                    open_start = (open_day_imp, 0) if open_day_imp is not None else None
                    adv_evs = [ev for ev in adv["events"] if ev[1] >= 1]

                si = 0
                ai = 0
                ns = len(pkg_changes)
                na = len(adv_evs)
                while si < ns or ai < na:
                    take_scan = False
                    if si < ns and ai < na:
                        sc = pkg_changes[si]
                        ae = adv_evs[ai]
                        if (sc[0], sc[1]) < (ae[0], ae[1]):
                            take_scan = True
                    elif si < ns:
                        take_scan = True

                    if take_scan:
                        ev_d, ev_s, new_vk = pkg_changes[si]
                        cur_vk = new_vk
                        si += 1
                    else:
                        ae = adv_evs[ai]
                        ev_d, ev_s = ae[0], ae[1]
                        cur_ranges = None if ae[2] == "withdraw" else ae[4]
                        ai += 1

                    holds = (
                        cur_vk is not None
                        and cur_ranges is not None
                        and version_in_ranges(cur_vk, cur_ranges)
                    )
                    if holds and open_start is None:
                        open_start = (ev_d, ev_s)
                    elif not holds and open_start is not None:
                        closed_list.append(
                            {
                                "deployment_id": dep_id,
                                "advisory_id": aid,
                                "ecosystem": eco,
                                "package": pkg,
                                "opened_day": open_start[0],
                                "open_seq": open_start[1],
                                "closed_day": ev_d,
                                "close_seq": ev_s,
                            }
                        )
                        open_start = None

                if open_start is not None:
                    self.open_exposures[(dep_id, aid)] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "opened_day": open_start[0],
                        "open_seq": open_start[1],
                        "closed_day": None,
                        "close_seq": None,
                    }
                    self.open_exposures_by_dep[dep_id].add(aid)

    def _compute_dep_open_at_known(
        self, dep_id: str, d: int, cutoff: int
    ) -> list[tuple[str, int]]:
        dep = self.deployments[dep_id]
        imp_floor = dep["imported_floor_day"]
        if imp_floor is not None and cutoff == 0:
            if d < imp_floor:
                return []
            return list(dep["imported_open_at_floor"].items())

        pkgs_map, _lsd = self._deployment_scan_at(dep, d, cutoff)
        if not pkgs_map:
            return []

        # Collect scans for this deployment with s_day <= d and s_seq <= cutoff (excluding seq==0 if imported)
        scans = dep["scans"]
        scan_days = dep["scan_days"]
        upper_idx = bisect_right(scan_days, d)
        dep_scans: list[tuple[int, int, dict[tuple[str, str], str]]] = []
        for idx in range(upper_idx):
            sday, sseq, pmap = scans[idx]
            if sseq <= cutoff and (imp_floor is None or sseq >= 1):
                dep_scans.append((sday, sseq, pmap))

        imp_open = dep["imported_open_at_floor"]
        out: list[tuple[str, int]] = []
        for pkey, ver_str in pkgs_map.items():
            adv_ids = self.advisories_by_package.get(pkey)
            if not adv_ids:
                continue
            eco, _pkg = pkey
            end_vk = self._vk(eco, ver_str)
            for aid in adv_ids:
                adv = self.advisories[aid]
                active, end_ranges, _sev = self._advisory_state_at(adv, d, cutoff)
                if not active or end_ranges is None:
                    continue
                if not version_in_ranges(end_vk, end_ranges):
                    continue

                # Walk backwards through dep_scans and adv_evs to find opened_day
                adv_evs = [
                    ev
                    for ev in adv["events"]
                    if ev[0] <= d and ev[1] <= cutoff and (imp_floor is None or ev[1] >= 1)
                ]
                si = len(dep_scans) - 1
                ai = len(adv_evs) - 1
                opened_day = d
                if si < 0 and ai < 0:
                    if imp_floor is not None and aid in imp_open:
                        out.append((aid, imp_open[aid]))
                    continue

                while si >= 0 or ai >= 0:
                    take_scan = False
                    if si >= 0 and ai >= 0:
                        sc = dep_scans[si]
                        ae = adv_evs[ai]
                        if (sc[0], sc[1]) > (ae[0], ae[1]):
                            take_scan = True
                    elif si >= 0:
                        take_scan = True

                    if take_scan:
                        opened_day = dep_scans[si][0]
                        si -= 1
                    else:
                        opened_day = adv_evs[ai][0]
                        ai -= 1

                    # Evaluate Rule 2 immediately BEFORE the stepped-over moment
                    if si >= 0:
                        prev_vs = dep_scans[si][2].get(pkey)
                        prev_vk = self._vk(eco, prev_vs) if prev_vs is not None else None
                    elif imp_floor is not None and dep["imported_pkgs_at_floor"] is not None:
                        prev_vs = dep["imported_pkgs_at_floor"].get(pkey)
                        prev_vk = self._vk(eco, prev_vs) if prev_vs is not None else None
                    else:
                        prev_vk = None

                    if ai >= 0:
                        prev_ae = adv_evs[ai]
                        prev_ranges = None if prev_ae[2] == "withdraw" else prev_ae[4]
                    elif imp_floor is not None and adv["pub_seq"] == 0:
                        base_ev = None
                        for ev in adv["events"]:
                            if ev[1] == 0:
                                base_ev = ev
                            else:
                                break
                        prev_ranges = (
                            None if (base_ev is None or base_ev[2] == "withdraw") else base_ev[4]
                        )
                    else:
                        prev_ranges = None

                    if (
                        prev_vk is None
                        or prev_ranges is None
                        or not version_in_ranges(prev_vk, prev_ranges)
                    ):
                        break
                else:
                    # Reached floor without breaking: exposure was already open at floor
                    if imp_floor is not None and aid in imp_open:
                        opened_day = imp_open[aid]

                out.append((aid, opened_day))
        return out

    def exposures_at_day(
        self, d: int, known: int | None
    ) -> tuple[dict[str, list[tuple[str, int]]] | None, int | None]:
        """
        When known is None or cutoff == last_seq, returns (None, None) so callers use fast stored intervals.
        When cutoff < last_seq, returns (override_by_dep, cutoff) for deployments affected by late scans <= d.
        """
        if known is None:
            return None, None
        cutoff = self.cutoff_for_known(known)
        if cutoff >= self.last_seq:
            return None, None

        cache_key = (d, cutoff)
        cached = self.known_snapshot_cache.get(cache_key)
        if cached is not None:
            return cached, cutoff

        affected_deps: set[str] = set()
        for lday, lseq, ldid in self.late_scan_events:
            if lday <= d and lseq > cutoff:
                affected_deps.add(ldid)

        overrides: dict[str, list[tuple[str, int]]] = {}
        for dep_id in affected_deps:
            overrides[dep_id] = self._compute_dep_open_at_known(dep_id, d, cutoff)

        self.known_snapshot_cache[cache_key] = overrides
        return overrides, cutoff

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
            self._advance_day_and_seq(day)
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
            return

        if op == "release":
            day = payload["day"]
            self._advance_day_and_seq(day)
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ver = payload["version"]
            raw_reqs = payload.get("requires", [])
            pkey = (eco, pkg)
            vk = self._vk(eco, ver)
            self.releases.setdefault(pkey, {})[vk] = ver
            lst = self.releases_sorted.setdefault(pkey, [])
            idx = bisect_left(lst, (vk, ver))
            lst.insert(idx, (vk, ver))
            self.release_days[(eco, pkg, ver)] = day
            self.release_requires[(eco, pkg, vk)] = (raw_reqs, _parse_requires(raw_reqs, eco))
            return

        if op == "yank":
            day = payload["day"]
            self._advance_day_and_seq(day)
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ver = payload["version"]
            pkey = (eco, pkg)
            vk = self._vk(eco, ver)
            self.yanked_keys.setdefault(pkey, set()).add(vk)
            self.yanks[(eco, pkg, ver)] = day
            return

        if op in ("advisory", "amendment", "withdrawal", "exploited", "scan", "change", "acceptance"):
            self.summary_epoch += 1
            if len(self.summary_cache) > 1024:
                self.summary_cache.clear()

        if op == "advisory":
            day = payload["day"]
            seq = self._advance_day_and_seq(day)
            aid = payload["advisory_id"]
            eco = payload["ecosystem"]
            pkg = payload["package"]
            ranges = payload["ranges"]
            parsed_ranges = _parse_ranges(ranges, eco)
            sev = payload["severity"]
            lik = payload["likelihood"]
            self.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": parsed_ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": day,
                "pub_seq": seq,
                "exploited_day": None,
                "exploited_seq": None,
                "amended_day": None,
                "withdrawn_day": None,
                "events": [(day, seq, "publish", ranges, parsed_ranges, sev)],
            }
            pkey = (eco, pkg)
            self.advisories_by_package.setdefault(pkey, []).append(aid)
            for dep_id, dep in self.deployments.items():
                ver = dep["packages"].get(pkey)
                if ver is not None and version_in_ranges(self._vk(eco, ver), parsed_ranges):
                    self.open_exposures[(dep_id, aid)] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "opened_day": day,
                        "open_seq": seq,
                        "closed_day": None,
                        "close_seq": None,
                    }
                    self.open_exposures_by_dep[dep_id].add(aid)
            return

        if op == "amendment":
            day = payload["day"]
            seq = self._advance_day_and_seq(day)
            aid = payload["advisory_id"]
            adv = self.advisories[aid]
            eco = adv["ecosystem"]
            pkg = adv["package"]
            pkey = (eco, pkg)
            if "ranges" in payload:
                adv["ranges"] = payload["ranges"]
                adv["parsed_ranges"] = _parse_ranges(payload["ranges"], eco)
            if "severity" in payload:
                adv["severity"] = payload["severity"]
            adv["amended_day"] = day
            adv["events"].append(
                (day, seq, "amend", adv["ranges"], adv["parsed_ranges"], adv["severity"])
            )
            if "ranges" in payload:
                pr = adv["parsed_ranges"]
                for dep_id, dep in self.deployments.items():
                    ver = dep["packages"].get(pkey)
                    currently_exposed = ver is not None and version_in_ranges(
                        self._vk(eco, ver), pr
                    )
                    was_open = (dep_id, aid) in self.open_exposures
                    if was_open and not currently_exposed:
                        closed_exp = self.open_exposures.pop((dep_id, aid))
                        self.open_exposures_by_dep[dep_id].discard(aid)
                        closed_exp["closed_day"] = day
                        closed_exp["close_seq"] = seq
                        self.closed_exposures_by_dep[dep_id].append(closed_exp)
                    elif not was_open and currently_exposed:
                        self.open_exposures[(dep_id, aid)] = {
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "opened_day": day,
                            "open_seq": seq,
                            "closed_day": None,
                            "close_seq": None,
                        }
                        self.open_exposures_by_dep[dep_id].add(aid)
            return

        if op == "withdrawal":
            day = payload["day"]
            seq = self._advance_day_and_seq(day)
            aid = payload["advisory_id"]
            adv = self.advisories[aid]
            adv["withdrawn_day"] = day
            adv["events"].append(
                (day, seq, "withdraw", adv["ranges"], adv["parsed_ranges"], adv["severity"])
            )
            for dep_id in list(self.deployments.keys()):
                if (dep_id, aid) in self.open_exposures:
                    closed_exp = self.open_exposures.pop((dep_id, aid))
                    self.open_exposures_by_dep[dep_id].discard(aid)
                    closed_exp["closed_day"] = day
                    closed_exp["close_seq"] = seq
                    self.closed_exposures_by_dep[dep_id].append(closed_exp)
            return

        if op == "exploited":
            day = payload["day"]
            seq = self._advance_day_and_seq(day)
            aid = payload["advisory_id"]
            since = payload.get("since")
            adv = self.advisories[aid]
            adv["exploited_day"] = since if since is not None else day
            adv["exploited_seq"] = seq
            return

        if op == "scan":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            prev_highest = self.highest_accepted_day
            seq = self._advance_day_and_seq(day)
            if day < prev_highest:
                self.late_scan_events.append((day, seq, dep_id))

            dep = self.deployments[dep_id]
            pkgs_map = {(p["ecosystem"], p["package"]): p["version"] for p in payload["packages"]}
            # Reuse existing dict reference if identical to latest scan to keep memory tiny
            if dep["scans"] and dep["scans"][-1][2] == pkgs_map:
                pkgs_map = dep["scans"][-1][2]

            scans = dep["scans"]
            scan_days = dep["scan_days"]
            if not scans or day >= scans[-1][0]:
                scans.append((day, seq, pkgs_map))
                scan_days.append(day)
                dep["packages"] = pkgs_map
                dep["last_scan_day"] = day
            else:
                ins_idx = bisect_right(scan_days, day)
                scans.insert(ins_idx, (day, seq, pkgs_map))
                scan_days.insert(ins_idx, day)

            if day >= prev_highest:
                to_close: list[str] = []
                for e_aid in self.open_exposures_by_dep[dep_id]:
                    adv = self.advisories[e_aid]
                    pkey = (adv["ecosystem"], adv["package"])
                    cur_ver = pkgs_map.get(pkey)
                    if cur_ver is None or not version_in_ranges(
                        self._vk(adv["ecosystem"], cur_ver), adv["parsed_ranges"]
                    ):
                        to_close.append(e_aid)
                for e_aid in to_close:
                    closed_exp = self.open_exposures.pop((dep_id, e_aid))
                    self.open_exposures_by_dep[dep_id].discard(e_aid)
                    closed_exp["closed_day"] = day
                    closed_exp["close_seq"] = seq
                    self.closed_exposures_by_dep[dep_id].append(closed_exp)

                for (eco, pkg), ver in pkgs_map.items():
                    ver_k = self._vk(eco, ver)
                    for aid in self.advisories_by_package.get((eco, pkg), ()):
                        if (dep_id, aid) in self.open_exposures:
                            continue
                        adv = self.advisories[aid]
                        if adv["withdrawn_day"] is not None:
                            continue
                        if version_in_ranges(ver_k, adv["parsed_ranges"]):
                            self.open_exposures[(dep_id, aid)] = {
                                "deployment_id": dep_id,
                                "advisory_id": aid,
                                "ecosystem": eco,
                                "package": pkg,
                                "opened_day": day,
                                "open_seq": seq,
                                "closed_day": None,
                                "close_seq": None,
                            }
                            self.open_exposures_by_dep[dep_id].add(aid)
            else:
                self._recompute_deployment_exposures(dep_id)
            return

        if op == "change":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            seq = self._advance_day_and_seq(day)
            dep = self.deployments[dep_id]
            if "criticality" in payload:
                dep["criticality"] = payload["criticality"]
                dep["crit_history"].append([day, seq, payload["criticality"]])
            if "windows" in payload:
                dep["windows"] = list(payload["windows"])
                dep["win_history"].append([day, seq, list(payload["windows"])])
            return

        if op == "freeze":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            self._advance_day_and_seq(day)
            self.deployments[dep_id]["freezes"].append(
                {"from": payload["from"], "until": payload["until"], "day": day}
            )
            return

        if op == "acceptance":
            dep_id = payload["deployment_id"]
            adv_id = payload["advisory_id"]
            day = payload["day"]
            until = payload["until"]
            seq = self._advance_day_and_seq(day)
            self.acceptances.setdefault((dep_id, adv_id), []).append((day, until, seq))
            self.acceptance_deps.add(dep_id)
            return

        if op == "plan":
            day = payload["day"]
            self._advance_day_and_seq(day)
            slots = payload["slots"]
            upgrades = payload["upgrades"]
            self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}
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
            EXPORT_MAC_KEY_S4,
            canonical_json(snap).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return 200, {"format": EXPORT_FORMAT_S4, "state": snap, "mac": mac}

    def test_import(self, body: dict[str, Any]) -> tuple[int, None]:
        check_dict_keys(body, {"format", "state", "mac"}, label="export bundle")
        fmt = body["format"]
        if not isinstance(fmt, str) or not isinstance(body["mac"], str):
            raise validation_error("unrecognized export format")
        if not isinstance(body["state"], dict):
            raise validation_error("invalid export state")

        if fmt == EXPORT_FORMAT_S4:
            mac_key = EXPORT_MAC_KEY_S4
            loader = ExposureState.from_snapshot_dict
        elif fmt == EXPORT_FORMAT_S3:
            mac_key = EXPORT_MAC_KEY_S3
            loader = ExposureState.from_stage3_snapshot_dict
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

    def _collect_open_exposures_page(
        self,
        d: int,
        as_of: int | None,
        known: int | None,
        limit: int,
        after: tuple[str, str] | None,
        dep_filter: str | None = None,
        eco_filter: str | None = None,
        team_filter: str | None = None,
    ) -> tuple[list[tuple[str, str, int]], bool, int | None]:
        overrides, cutoff = self.state.exposures_at_day(d, known) if as_of is not None else (None, None)
        if dep_filter is not None:
            dep_ids: Any = [dep_filter]
        elif after is not None:
            start_idx = bisect_left(self.state.sorted_dep_ids, after[0])
            dep_ids = self.state.sorted_dep_ids[start_idx:]
        else:
            dep_ids = self.state.sorted_dep_ids

        results: list[tuple[str, str, int]] = []
        deployments = self.state.deployments
        advisories = self.state.advisories
        open_by_dep = self.state.open_exposures_by_dep
        open_exps = self.state.open_exposures

        for dep_id in dep_ids:
            if team_filter is not None and deployments[dep_id]["team_id"] != team_filter:
                continue
            after_adv = after[1] if (after is not None and dep_id == after[0]) else None
            dep_items: list[tuple[str, int]] = []

            if as_of is None:
                for aid in open_by_dep[dep_id]:
                    if after_adv is not None and aid <= after_adv:
                        continue
                    exp = open_exps[(dep_id, aid)]
                    if eco_filter is not None and exp["ecosystem"] != eco_filter:
                        continue
                    dep_items.append((aid, exp["opened_day"]))
            elif overrides is not None and dep_id in overrides:
                for aid, oday in overrides[dep_id]:
                    if after_adv is not None and aid <= after_adv:
                        continue
                    if eco_filter is not None and advisories[aid]["ecosystem"] != eco_filter:
                        continue
                    dep_items.append((aid, oday))
            else:
                for aid in open_by_dep[dep_id]:
                    if after_adv is not None and aid <= after_adv:
                        continue
                    exp = open_exps[(dep_id, aid)]
                    if exp["opened_day"] <= d:
                        if eco_filter is not None and exp["ecosystem"] != eco_filter:
                            continue
                        dep_items.append((aid, exp["opened_day"]))
                closed_list = self.state.closed_exposures_by_dep[dep_id]
                if closed_list:
                    for exp in closed_list:
                        aid = exp["advisory_id"]
                        if after_adv is not None and aid <= after_adv:
                            continue
                        if exp["opened_day"] <= d and exp["closed_day"] > d:
                            if eco_filter is not None and exp["ecosystem"] != eco_filter:
                                continue
                            dep_items.append((aid, exp["opened_day"]))
                frozen_list = self.state.frozen_closed_exposures_by_dep[dep_id]
                if frozen_list:
                    for exp in frozen_list:
                        aid = exp["advisory_id"]
                        if after_adv is not None and aid <= after_adv:
                            continue
                        if exp["opened_day"] <= d and exp["closed_day"] > d:
                            if eco_filter is not None and exp["ecosystem"] != eco_filter:
                                continue
                            dep_items.append((aid, exp["opened_day"]))

            if dep_items:
                dep_items.sort(key=lambda it: it[0])
                for aid, oday in dep_items:
                    results.append((dep_id, aid, oday))
                    if len(results) > limit:
                        return results[:limit], True, cutoff

        return results, False, cutoff

    def get_exposures(
        self,
        auth_header: str | None,
        query_params: dict[str, list[str]],
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        dep_filter, eco_filter, limit, after, as_of, known = validate_exposures_query(
            query_params,
            self.state.min_as_of_day,
            self.state.min_known_day,
            self.state.highest_accepted_day,
        )
        if dep_filter is not None:
            dep = self.state.deployments.get(dep_filter)
            if dep is None or (caller[1] == "team" and dep["team_id"] != caller[2]):
                raise ApiError(404, "not_found", f"unknown deployment '{dep_filter}'")

        d = self.state.highest_accepted_day if as_of is None else as_of
        team_filter = caller[2] if caller[1] == "team" else None
        page, has_more, cutoff = self._collect_open_exposures_page(
            d,
            as_of,
            known,
            limit,
            after,
            dep_filter=dep_filter,
            eco_filter=eco_filter,
            team_filter=team_filter,
        )

        pkgs_cache: dict[str, dict[tuple[str, str], str]] = {}
        via_cache: dict[str, dict[tuple[str, str], list[str]]] = {}
        sev_cache: dict[str, int] = {}
        exposures_out = []
        for dep_id, adv_id, oday in page:
            adv = self.state.advisories[adv_id]
            eco = adv["ecosystem"]
            pkg = adv["package"]
            if dep_id not in pkgs_cache:
                pkgs_map = (
                    self.state.deployments[dep_id]["packages"]
                    if as_of is None
                    else self.state.deployment_packages_as_of(
                        self.state.deployments[dep_id], d, cutoff
                    )
                )
                pkgs_cache[dep_id] = pkgs_map
                via_cache[dep_id] = compute_via_for_packages(
                    pkgs_map, self.state.release_requires
                )
            pkgs_map = pkgs_cache[dep_id]
            via_list = via_cache[dep_id].get((eco, pkg), [])
            ver_str = pkgs_map[(eco, pkg)]

            if as_of is None:
                sev = adv["severity"]
                is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            else:
                sev = sev_cache.get(adv_id)
                if sev is None:
                    _active, _pr, sev = self.state._advisory_state_at(adv, d, cutoff)
                    sev_cache[adv_id] = sev
                exp_seq_ok = cutoff is None or (
                    adv["exploited_seq"] is not None and adv["exploited_seq"] <= cutoff
                )
                is_exploited = (
                    exp_seq_ok
                    and adv["exploited_day"] is not None
                    and adv["exploited_day"] <= d
                )

            fix_by = oday + fix_by_offset(sev)
            acc_until = self.state.accepted_until_on_day(dep_id, adv_id, d, cutoff)
            is_overdue = False if acc_until is not None else (d > fix_by)

            exposures_out.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver_str,
                    "via": via_list,
                    "opened_day": oday,
                    "fix_by": fix_by,
                    "exploited": is_exploited,
                    "overdue": is_overdue,
                    "accepted_until": acc_until,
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
        as_of, known = validate_summary_query(
            query_params or {},
            self.state.min_as_of_day,
            self.state.min_known_day,
            self.state.highest_accepted_day,
        )
        d = self.state.highest_accepted_day if as_of is None else as_of
        overrides, cutoff = (
            self.state.exposures_at_day(d, known) if as_of is not None else (None, None)
        )
        cache_key = (
            (-1 if cutoff is not None else self.state.summary_epoch),
            d,
            cutoff,
        )
        cached = self.state.summary_cache.get(cache_key)
        if cached is not None:
            return 200, dict(cached)

        open_count = 0
        overdue_count = 0
        exploited_open = 0
        risk = 0

        adv_info_cache: dict[str, tuple[int, bool, int]] = {}
        advisories = self.state.advisories
        for aid, adv in advisories.items():
            if as_of is None:
                sev = adv["severity"]
                is_exp = adv["exploited_day"] is not None and adv["exploited_day"] <= d
            else:
                _active, _pr, sev = self.state._advisory_state_at(adv, d, cutoff)
                exp_seq_ok = cutoff is None or (
                    adv["exploited_seq"] is not None and adv["exploited_seq"] <= cutoff
                )
                is_exp = (
                    exp_seq_ok
                    and adv["exploited_day"] is not None
                    and adv["exploited_day"] <= d
                )
            adv_info_cache[aid] = (sev, is_exp, fix_by_offset(sev))

        acceptance_deps = self.state.acceptance_deps
        acceptances = self.state.acceptances
        deployments = self.state.deployments
        open_by_dep = self.state.open_exposures_by_dep
        open_exps = self.state.open_exposures
        closed_by_dep = self.state.closed_exposures_by_dep
        frozen_by_dep = self.state.frozen_closed_exposures_by_dep

        def accum(dep_id: str, aid: str, oday: int, crit: int, has_acc: bool) -> None:
            nonlocal open_count, overdue_count, exploited_open, risk
            sev, is_exp, fbo = adv_info_cache[aid]
            open_count += 1
            if is_exp:
                exploited_open += 1
            if has_acc:
                accs = acceptances.get((dep_id, aid))
                if accs:
                    if cutoff is None:
                        for f, u, _s in accs:
                            if f <= d <= u:
                                return
                    else:
                        for f, u, s in accs:
                            if s <= cutoff and f <= d <= u:
                                return
            is_ov = d > (oday + fbo)
            if is_ov:
                overdue_count += 1
            exp_mult = 10 if is_exp else 1
            ov_mult = 5 if is_ov else 1
            risk += crit * sev * exp_mult * ov_mult

        if as_of is None:
            for dep_id, dep in deployments.items():
                crit = dep["criticality"]
                has_acc = dep_id in acceptance_deps
                for aid in open_by_dep[dep_id]:
                    accum(dep_id, aid, open_exps[(dep_id, aid)]["opened_day"], crit, has_acc)
        else:
            for dep_id, dep in deployments.items():
                crit = self.state._latest_history_at(dep["crit_history"], d, cutoff)
                has_acc = dep_id in acceptance_deps
                if overrides is not None and dep_id in overrides:
                    for aid, oday in overrides[dep_id]:
                        accum(dep_id, aid, oday, crit, has_acc)
                    continue
                for aid in open_by_dep[dep_id]:
                    oday = open_exps[(dep_id, aid)]["opened_day"]
                    if oday <= d:
                        accum(dep_id, aid, oday, crit, has_acc)
                cl = closed_by_dep[dep_id]
                if cl:
                    for exp in cl:
                        if exp["opened_day"] <= d and exp["closed_day"] > d:
                            accum(dep_id, exp["advisory_id"], exp["opened_day"], crit, has_acc)
                fl = frozen_by_dep[dep_id]
                if fl:
                    for exp in fl:
                        if exp["opened_day"] <= d and exp["closed_day"] > d:
                            accum(dep_id, exp["advisory_id"], exp["opened_day"], crit, has_acc)

        res = {
            "day": d,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_open,
            "risk": risk,
        }
        self.state.summary_cache[cache_key] = res
        return 200, dict(res)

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
                "amended_day": None,
                "withdrawn_day": None,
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

    def post_advisory_amendments(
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
        adv = self.state.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"unknown advisory '{advisory_id}'")

        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        data = validate_amendment_body(raw_dict, adv["ecosystem"])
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

        if adv["withdrawn_day"] is not None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "withdrawn", f"advisory '{advisory_id}' is withdrawn"),
            )

        adv_view = self.state.advisory_view(advisory_id)
        op_payload: dict[str, Any] = {"advisory_id": advisory_id, "day": day}
        if "ranges" in data:
            adv_view["ranges"] = data["ranges"]
            op_payload["ranges"] = data["ranges"]
        if "severity" in data:
            adv_view["severity"] = data["severity"]
            op_payload["severity"] = data["severity"]
        adv_view["amended_day"] = day

        return self._commit_mutation(
            "amendment",
            op_payload,
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"advisory": adv_view},
        )

    def post_advisory_withdrawal(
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
        adv = self.state.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"unknown advisory '{advisory_id}'")

        idem_key = self._validate_idem_header(idem_values)
        raw_dict = parse_fn(raw_body)
        day = validate_withdrawal_body(raw_dict)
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

        if adv["withdrawn_day"] is not None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "withdrawn", f"advisory '{advisory_id}' is already withdrawn"),
            )

        adv_view = self.state.advisory_view(advisory_id)
        adv_view["withdrawn_day"] = day
        return self._commit_mutation(
            "withdrawal",
            {"advisory_id": advisory_id, "day": day},
            caller[0],
            idem_key,
            path,
            body_canon,
            200,
            {"advisory": adv_view},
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
        day, since = validate_exploited_body(raw_dict)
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
        if adv["withdrawn_day"] is not None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "withdrawn", f"advisory '{advisory_id}' is withdrawn"),
            )

        if adv["exploited_day"] is not None:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_exploited", f"advisory '{advisory_id}' already exploited"),
            )

        if since is not None and since < adv["published_day"]:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "before_publication", "since is before advisory publication"),
            )

        eff_day = since if since is not None else day
        adv_view = self.state.advisory_view(advisory_id)
        adv_view["exploited_day"] = eff_day
        op_payload: dict[str, Any] = {"advisory_id": advisory_id, "day": day}
        if since is not None:
            op_payload["since"] = since
        return self._commit_mutation(
            "exploited",
            op_payload,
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
        min_allowed_scan = max(self.state.min_scan_day, self.state.highest_accepted_day - 14)
        if day < min_allowed_scan:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "stale_time", "scan day is too far in the past"),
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
        scans = dep["scans"]
        if not scans or day >= scans[-1][0]:
            sorted_pkgs = sorted(data["packages"], key=lambda p: (p["ecosystem"], p["package"]))
            dep_view = {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": sorted_pkgs,
                "last_scan_day": day,
            }
        else:
            dep_view = self.state.deployment_view(deployment_id)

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

    def post_acceptances(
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
        data = validate_acceptance_body(raw_dict)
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

        adv_id = data["advisory_id"]
        if (dep_id, adv_id) not in self.state.open_exposures:
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(
                    409,
                    "not_exposed",
                    f"deployment '{dep_id}' has no open exposure to '{adv_id}'",
                ),
            )

        resp = {
            "acceptance": {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "from": day,
                "until": data["until"],
            }
        }
        return self._commit_mutation(
            "acceptance",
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
