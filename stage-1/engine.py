from bisect import bisect_right, insort
import hashlib
import hmac
from typing import Any

from store import DurableStore
from validation import (
    ApiError,
    canonical_json,
    check_dict_keys,
    is_strict_int,
    parse_version,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_id_str,
    validate_package_str,
    validate_plan_body,
    validate_range,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_windows,
    validation_error,
)

EXPORT_FORMAT = "exposure-stage1-v1"
EXPORT_MAC_KEY = b"exposure-stage1-export-integrity-v1"
COMPACTION_WAL_THRESHOLD = 2000


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_ranges(
    ver_t: tuple[int, int, int],
    parsed_ranges: list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]],
) -> bool:
    for intro, fixed in parsed_ranges:
        if (intro is None or ver_t >= intro) and (fixed is None or ver_t < fixed):
            return True
    return False


def _parse_ranges(
    ranges: list[dict[str, str | None]],
) -> list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]]:
    out: list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]] = []
    for r in ranges:
        intro = parse_version(r["introduced"], "introduced") if r["introduced"] is not None else None
        fixed = parse_version(r["fixed"], "fixed") if r["fixed"] is not None else None
        out.append((intro, fixed))
    return out


class ExposureState:
    def __init__(self) -> None:
        self.highest_accepted_day: int = 0
        self.role_tokens: dict[str, str] = {}
        self.team_tokens: dict[str, str] = {}
        self.token_to_caller: dict[str, tuple[str, str, str | None]] = {}
        self.used_tokens: set[str] = set()
        self.teams: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        self.releases: dict[str, set[str]] = {}
        self.releases_sorted: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.release_days: dict[tuple[str, str], int] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisories_by_package: dict[str, list[str]] = {}
        self.open_exposures: dict[tuple[str, str], dict[str, Any]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}

    @classmethod
    def from_reset_data(cls, data: dict[str, Any]) -> "ExposureState":
        state = cls()
        state.highest_accepted_day = 0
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
            }
        return state

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "highest_accepted_day": self.highest_accepted_day,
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
                        {"package": pkg, "version": dep["packages"][pkg]}
                        for pkg in sorted(dep["packages"].keys())
                    ],
                    "last_scan_day": dep["last_scan_day"],
                }
                for dep in (self.deployments[k] for k in sorted(self.deployments.keys()))
            ],
            "releases": [
                {"package": pkg, "version": ver, "day": day}
                for (pkg, ver), day in sorted(self.release_days.items())
            ],
            "advisories": [
                {
                    "advisory_id": adv["advisory_id"],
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
                dict(self.open_exposures[k])
                for k in sorted(self.open_exposures.keys())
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
    def from_snapshot_dict(cls, snap: Any) -> "ExposureState":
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
            label="snapshot",
        )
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

        raw_rels = snap["releases"]
        if not isinstance(raw_rels, list):
            raise validation_error("invalid releases")
        for r in raw_rels:
            check_dict_keys(r, {"package", "version", "day"}, label="release")
            pkg = validate_package_str(r["package"], "package")
            vt = parse_version(r["version"], "version")
            rday = r["day"]
            if not is_strict_int(rday) or rday < 0:
                raise validation_error("invalid release day")
            state.releases.setdefault(pkg, set()).add(r["version"])
            lst = state.releases_sorted.setdefault(pkg, [])
            insort(lst, (vt, r["version"]))
            state.release_days[(pkg, r["version"])] = rday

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
            if lsd is not None and (not is_strict_int(lsd) or lsd < 0):
                raise validation_error("invalid last_scan_day")
            pkgs_map: dict[str, str] = {}
            if not isinstance(d["packages"], list):
                raise validation_error("invalid deployment packages")
            for p in d["packages"]:
                check_dict_keys(p, {"package", "version"}, label="deployment package")
                pname = validate_package_str(p["package"], "package")
                parse_version(p["version"], "version")
                pkgs_map[pname] = p["version"]
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": pkgs_map,
                "last_scan_day": lsd,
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
            ranges = [validate_range(r) for r in a["ranges"]]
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
            state.advisories[aid] = {
                "advisory_id": aid,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": _parse_ranges(ranges),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "exploited_day": eday,
            }
            state.advisories_by_package.setdefault(pkg, []).append(aid)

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
            parse_version(e["version"], "version")
            oday = e["opened_day"]
            fb = e["fix_by"]
            if not is_strict_int(oday) or oday < 0 or not is_strict_int(fb) or fb < oday:
                raise validation_error("invalid exposure days")
            if did not in state.deployments or aid not in state.advisories:
                raise validation_error("exposure references unknown deployment or advisory")
            state.open_exposures[(did, aid)] = dict(e)

        raw_plans = snap["plans"]
        if not isinstance(raw_plans, list):
            raise validation_error("invalid plans")
        for pl in raw_plans:
            check_dict_keys(pl, {"day", "slots", "upgrades"}, label="plan")
            pday = pl["day"]
            slots = pl["slots"]
            if not is_strict_int(pday) or pday < 0 or not is_strict_int(slots) or not (0 <= slots <= 1000):
                raise validation_error("invalid plan header")
            if not isinstance(pl["upgrades"], list):
                raise validation_error("invalid plan upgrades")
            state.plans[pday] = pl

        raw_idem = snap["idempotency"]
        if not isinstance(raw_idem, list):
            raise validation_error("invalid idempotency list")
        for item in raw_idem:
            check_dict_keys(
                item,
                {"caller_id", "key", "path", "body_canonical", "status", "response"},
                label="idempotency record",
            )
            state.idempotency[(item["caller_id"], item["key"])] = {
                "path": item["path"],
                "body_canonical": item["body_canonical"],
                "status": item["status"],
                "response": item["response"],
            }

        return state

    def deployment_view(self, dep_id: str) -> dict[str, Any]:
        dep = self.deployments[dep_id]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": [
                {"package": pkg, "version": dep["packages"][pkg]}
                for pkg in sorted(dep["packages"].keys())
            ],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv_id: str) -> dict[str, Any]:
        adv = self.advisories[adv_id]
        return {
            "advisory_id": adv["advisory_id"],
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
            pkg = payload["package"]
            ver = payload["version"]
            day = payload["day"]
            self.releases.setdefault(pkg, set()).add(ver)
            lst = self.releases_sorted.setdefault(pkg, [])
            insort(lst, (parse_version(ver, "version"), ver))
            self.release_days[(pkg, ver)] = day
            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "advisory":
            aid = payload["advisory_id"]
            pkg = payload["package"]
            ranges = payload["ranges"]
            parsed_ranges = _parse_ranges(ranges)
            sev = payload["severity"]
            lik = payload["likelihood"]
            day = payload["day"]
            self.advisories[aid] = {
                "advisory_id": aid,
                "package": pkg,
                "ranges": ranges,
                "parsed_ranges": parsed_ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": day,
                "exploited_day": None,
            }
            self.advisories_by_package.setdefault(pkg, []).append(aid)
            fb_day = day + fix_by_offset(sev)
            for dep_id, dep in self.deployments.items():
                ver = dep["packages"].get(pkg)
                if ver is not None and version_in_ranges(parse_version(ver), parsed_ranges):
                    self.open_exposures[(dep_id, aid)] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": fb_day,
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
            pkgs_map = {p["package"]: p["version"] for p in payload["packages"]}
            dep = self.deployments[dep_id]
            dep["packages"] = pkgs_map
            dep["last_scan_day"] = day

            # Close exposures no longer holding on this deployment
            to_close: list[tuple[str, str]] = []
            for (e_dep, e_aid), exp in self.open_exposures.items():
                if e_dep != dep_id:
                    continue
                adv = self.advisories[e_aid]
                cur_ver = pkgs_map.get(adv["package"])
                if cur_ver is None or not version_in_ranges(
                    parse_version(cur_ver), adv["parsed_ranges"]
                ):
                    to_close.append((e_dep, e_aid))
                else:
                    exp["version"] = cur_ver
            for key in to_close:
                del self.open_exposures[key]

            # Open new exposures for packages now running
            for pkg, ver in pkgs_map.items():
                ver_t = parse_version(ver)
                for aid in self.advisories_by_package.get(pkg, ()):
                    if (dep_id, aid) in self.open_exposures:
                        continue
                    adv = self.advisories[aid]
                    if version_in_ranges(ver_t, adv["parsed_ranges"]):
                        self.open_exposures[(dep_id, aid)] = {
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "package": pkg,
                            "version": ver,
                            "opened_day": day,
                            "fix_by": day + fix_by_offset(adv["severity"]),
                        }

            self.highest_accepted_day = max(self.highest_accepted_day, day)
            return

        if op == "change":
            dep_id = payload["deployment_id"]
            day = payload["day"]
            dep = self.deployments[dep_id]
            if "criticality" in payload:
                dep["criticality"] = payload["criticality"]
            if "windows" in payload:
                dep["windows"] = list(payload["windows"])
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
            EXPORT_MAC_KEY,
            canonical_json(snap).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return 200, {"format": EXPORT_FORMAT, "state": snap, "mac": mac}

    def test_import(self, body: dict[str, Any]) -> tuple[int, None]:
        check_dict_keys(body, {"format", "state", "mac"}, label="export bundle")
        if body["format"] != EXPORT_FORMAT or not isinstance(body["mac"], str):
            raise validation_error("unrecognized export format")
        if not isinstance(body["state"], dict):
            raise validation_error("invalid export state")
        expected_mac = hmac.new(
            EXPORT_MAC_KEY,
            canonical_json(body["state"]).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(body["mac"], expected_mac):
            raise validation_error("invalid export signature")
        new_state = ExposureState.from_snapshot_dict(body["state"])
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
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        dep = self.state.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")
        if caller[1] == "team" and dep["team_id"] != caller[2]:
            raise ApiError(404, "not_found", f"unknown deployment '{deployment_id}'")
        return 200, {"deployment": self.state.deployment_view(deployment_id)}

    def get_exposures(
        self,
        auth_header: str | None,
        query_params: dict[str, list[str]],
    ) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"team", "ops"})
        dep_filter, limit, after = validate_exposures_query(query_params)
        if dep_filter is not None:
            dep = self.state.deployments.get(dep_filter)
            if dep is None or (caller[1] == "team" and dep["team_id"] != caller[2]):
                raise ApiError(404, "not_found", f"unknown deployment '{dep_filter}'")

        d = self.state.highest_accepted_day
        matching: list[tuple[tuple[str, str], dict[str, Any]]] = []
        for (dep_id, adv_id), exp in self.state.open_exposures.items():
            if dep_filter is not None and dep_id != dep_filter:
                continue
            if caller[1] == "team" and self.state.deployments[dep_id]["team_id"] != caller[2]:
                continue
            if after is not None and (dep_id, adv_id) <= after:
                continue
            matching.append(((dep_id, adv_id), exp))

        matching.sort(key=lambda item: item[0])
        has_more = len(matching) > limit
        page = matching[:limit]
        exposures_out = []
        for _, exp in page:
            adv = self.state.advisories[exp["advisory_id"]]
            exposures_out.append(
                {
                    "deployment_id": exp["deployment_id"],
                    "advisory_id": exp["advisory_id"],
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": d > exp["fix_by"],
                }
            )
        return 200, {"exposures": exposures_out, "has_more": has_more}

    def get_summary(self, auth_header: str | None) -> tuple[int, dict[str, Any]]:
        caller = self._authenticate(auth_header)
        self._require_role(caller, {"ops"})
        d = self.state.highest_accepted_day
        open_count = len(self.state.open_exposures)
        overdue_count = 0
        exploited_open = 0
        risk = 0
        for (dep_id, adv_id), exp in self.state.open_exposures.items():
            dep = self.state.deployments[dep_id]
            adv = self.state.advisories[adv_id]
            is_exploited = adv["exploited_day"] is not None
            is_overdue = d > exp["fix_by"]
            if is_exploited:
                exploited_open += 1
            if is_overdue:
                overdue_count += 1
            exp_mult = 10 if (is_exploited and adv["exploited_day"] <= d) else 1
            ov_mult = 5 if is_overdue else 1
            risk += dep["criticality"] * adv["severity"] * exp_mult * ov_mult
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

        pkg = data["package"]
        ver = data["version"]
        if ver in self.state.releases.get(pkg, set()):
            return self._persist_idem_failure(
                caller[0],
                idem_key,
                path,
                body_canon,
                ApiError(409, "already_released", f"{pkg} {ver} already released"),
            )

        resp = {"release": {"package": pkg, "version": ver, "day": day}}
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
            pkg = entry["package"]
            ver = entry["version"]
            if ver not in self.state.releases.get(pkg, set()):
                return self._persist_idem_failure(
                    caller[0],
                    idem_key,
                    path,
                    body_canon,
                    ApiError(409, "unknown_release", f"unreleased package {pkg} {ver}"),
                )

        dep = self.state.deployments[deployment_id]
        sorted_pkgs = sorted(data["packages"], key=lambda p: p["package"])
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

    def _compute_plan_upgrades(self, day: int, slots: int) -> list[dict[str, str]]:
        if slots == 0:
            return []
        weekday = day % 7

        # Group open exposures on eligible deployments by (deployment_id, package)
        grouped: dict[tuple[str, str], list[tuple[str, int]]] = {}
        for (dep_id, adv_id), exp in self.state.open_exposures.items():
            dep = self.state.deployments[dep_id]
            if weekday not in dep["windows"]:
                continue
            adv = self.state.advisories[adv_id]
            exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
            ov_mult = 5 if day > exp["fix_by"] else 1
            base_weight = adv["severity"] * exp_mult * ov_mult
            grouped.setdefault((dep_id, exp["package"]), []).append((adv_id, base_weight))

        # Precompute safe version bitmasks per advisory_id lazily
        adv_safe_mask: dict[str, int] = {}
        # Memoize (pkg, cur_ver_str, tuple_adv_weights) -> (best_base_weight, best_count, best_ver_str)
        memo: dict[tuple[str, str, tuple[tuple[str, int], ...]], tuple[int, int, str]] = {}

        candidates: list[tuple[int, int, str, str, str]] = []
        for (dep_id, pkg), adv_weights in grouped.items():
            rels = self.state.releases_sorted.get(pkg)
            if not rels:
                continue
            cur_ver_str = self.state.deployments[dep_id]["packages"][pkg]
            adv_key = tuple(sorted(adv_weights))
            memo_key = (pkg, cur_ver_str, adv_key)
            cached = memo.get(memo_key)
            if cached is None:
                cur_ver_t = parse_version(cur_ver_str)
                start_idx = bisect_right(rels, (cur_ver_t, "\uffff"))
                if start_idx >= len(rels):
                    cached = (0, 0, "")
                else:
                    above_mask = ((1 << len(rels)) - 1) ^ ((1 << start_idx) - 1)
                    union_mask = 0
                    adv_masks: list[tuple[int, int]] = []
                    for aid, bw in adv_key:
                        m = adv_safe_mask.get(aid)
                        if m is None:
                            pr = self.state.advisories[aid]["parsed_ranges"]
                            m = 0
                            for idx, (cand_t, _) in enumerate(rels):
                                if not version_in_ranges(cand_t, pr):
                                    m |= 1 << idx
                            adv_safe_mask[aid] = m
                        masked = m & above_mask
                        if masked:
                            union_mask |= masked
                            adv_masks.append((masked, bw))

                    if not union_mask:
                        cached = (0, 0, "")
                    else:
                        best_bw = -1
                        best_count = 0
                        best_ver_str = ""
                        um = union_mask
                        while um:
                            lsb = um & -um
                            idx = lsb.bit_length() - 1
                            um ^= lsb
                            closed_bw = 0
                            closed_cnt = 0
                            for masked, bw in adv_masks:
                                if masked & lsb:
                                    closed_bw += bw
                                    closed_cnt += 1
                            if closed_cnt > 0 and (
                                closed_bw > best_bw
                                or (closed_bw == best_bw and closed_cnt > best_count)
                            ):
                                best_bw = closed_bw
                                best_count = closed_cnt
                                best_ver_str = rels[idx][1]
                        cached = (best_bw, best_count, best_ver_str) if best_count > 0 else (0, 0, "")
                memo[memo_key] = cached

            best_bw, best_count, best_ver_str = cached
            if best_count > 0:
                crit = self.state.deployments[dep_id]["criticality"]
                candidates.append((-(best_bw * crit), -best_count, dep_id, pkg, best_ver_str))

        candidates.sort()
        return [
            {"deployment_id": dep_id, "package": pkg, "version": ver_str}
            for _, _, dep_id, pkg, ver_str in candidates[:slots]
        ]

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
