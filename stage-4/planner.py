from bisect import bisect_left, bisect_right
from collections import deque
import heapq
from typing import Any

from validation import fix_by_offset, parse_version


def version_in_ranges(
    ver_k: Any,
    parsed_ranges: list[tuple[Any | None, Any | None]],
) -> bool:
    for intro, fixed in parsed_ranges:
        if (intro is None or ver_k >= intro) and (fixed is None or ver_k < fixed):
            return True
    return False


def is_frozen(dep: dict[str, Any], day: int) -> bool:
    for f in dep["freezes"]:
        if f["from"] <= day <= f["until"]:
            return True
    return False


def compute_via_for_packages(
    pkgs_map: dict[tuple[str, str], str],
    release_requires: dict[tuple[str, str, Any], tuple[Any, list[tuple[str, tuple[Any | None, Any | None]]]]],
) -> dict[tuple[str, str], list[str]]:
    """Compute sorted top-level `via` package names for every (ecosystem, package) running."""
    eco_to_pkgs: dict[str, dict[str, Any]] = {}
    for (eco, pkg), ver_str in pkgs_map.items():
        eco_to_pkgs.setdefault(eco, {})[pkg] = parse_version(ver_str, eco, "version")

    result: dict[tuple[str, str], list[str]] = {}
    for eco, pkg_to_vk in eco_to_pkgs.items():
        adj: dict[str, list[str]] = {p: [] for p in pkg_to_vk}
        indeg: dict[str, int] = {p: 0 for p in pkg_to_vk}
        for u, vk in pkg_to_vk.items():
            rel_entry = release_requires.get((eco, u, vk))
            if rel_entry is None:
                continue
            for v, _pr in rel_entry[1]:
                if v in pkg_to_vk:
                    adj[u].append(v)
                    indeg[v] += 1

        top_level = sorted(p for p, deg in indeg.items() if deg == 0)
        reached_by: dict[str, list[str]] = {p: [] for p in pkg_to_vk}
        for top_pkg in top_level:
            seen = {top_pkg}
            stack = [top_pkg]
            while stack:
                cur = stack.pop()
                reached_by[cur].append(top_pkg)
                for nxt in adj[cur]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)

        for pkg, via_list in reached_by.items():
            result[(eco, pkg)] = via_list
    return result


def _rule3_allows_single(
    eco: str,
    pkg: str,
    cand_vk: Any,
    cand_reqs: list[tuple[str, tuple[Any | None, Any | None]]],
    dep_pkgs: dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]],
    u_map: dict[tuple[str, str], tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]],
    base_inc: dict[str, list[tuple[str, tuple[Any | None, Any | None]]]] | None = None,
) -> bool:
    for req_pkg, pr in cand_reqs:
        if req_pkg not in dep_pkgs:
            return False
        up = u_map.get((eco, req_pkg))
        target_vk = up[0] if up is not None else dep_pkgs[req_pkg][0]
        if not version_in_ranges(target_vk, [pr]):
            return False

    if base_inc is not None:
        for q, pr in base_inc.get(pkg, ()):
            if (eco, q) not in u_map and not version_in_ranges(cand_vk, [pr]):
                return False
        for (u_eco_name, q), (_uvk, _ustr, u_reqs) in u_map.items():
            if u_eco_name == eco and q != pkg:
                for req_pkg, pr in u_reqs:
                    if req_pkg == pkg and not version_in_ranges(cand_vk, [pr]):
                        return False
    else:
        for q, (_r_vk, _r_str, r_reqs) in dep_pkgs.items():
            if q == pkg:
                continue
            up_q = u_map.get((eco, q))
            q_reqs = up_q[2] if up_q is not None else r_reqs
            for req_pkg, pr in q_reqs:
                if req_pkg == pkg and not version_in_ranges(cand_vk, [pr]):
                    return False

    return True


def _find_min_upgrade_set(
    eco: str,
    p0: str,
    dep_pkgs: dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]],
    u_map: dict[tuple[str, str], tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]],
    get_non_yanked: Any,
    pkg_rel_keys: dict[tuple[str, str], list[Any]],
    get_range_mask: Any,
    adv_mask_p0: int,
    remaining_slots: int,
    shared_slots: set[tuple[str, str, Any]],
    shared_slot_pkeys: set[tuple[str, str]],
    base_inc: dict[str, list[tuple[str, tuple[Any | None, Any | None]]]],
    rev_cand_sources: dict[tuple[str, str], set[str]],
    comp_cache: dict[tuple[Any, ...], tuple[str, Any, int]],
    dep_raw_env: dict[str, Any],
    get_pkg_rel_meta: Any,
    shared_idx_mask: dict[tuple[str, str], int],
    global_base_cache: dict[tuple[Any, ...], tuple[list[Any], int]],
    global_stay_cache: dict[tuple[str, str, Any, str], int],
    global_out_union: dict[tuple[str, str, int, str], int],
) -> dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] | None:
    if (eco, p0) in u_map:
        return None
    if remaining_slots == 0 and eco == "plain":
        return None

    dep_pkg_set = dep_raw_env["dep_pkg_set"]
    u_eco = dep_raw_env["u_eco"]
    all_avail = dep_raw_env["all_avail"]
    avail_set = dep_raw_env["avail_set"]
    if len(avail_set) < 2:
        return None

    fixed_reqs_on = dep_raw_env["fixed_reqs_on"]
    base_cands_map = dep_raw_env["base_cands"]
    base_dom_map = dep_raw_env["base_dom"]
    base_sh_map = dep_raw_env["base_sh"]
    cand_nbrs_map = dep_raw_env["cand_nbrs"]
    cand_out_targets_map = dep_raw_env["cand_out_targets"]
    stay_compat_cache = dep_raw_env["stay_compat"]
    no_u_eco = not u_eco
    rem_pos = remaining_slots > 0

    def get_base_cands(p: str) -> tuple[list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]], int]], int, int]:
        cached = base_cands_map.get(p)
        if cached is not None:
            return cached, base_dom_map[p], base_sh_map[p]
        pkey = (eco, p)
        cur_vk = dep_pkgs[p][0]
        if rem_pos and no_u_eco and not fixed_reqs_on[p]:
            _om, out_sorted, _rev = get_pkg_rel_meta(pkey)
            olen = len(out_sorted)
            if olen == 0:
                missing_tup: tuple[str, ...] = ()
            elif olen == 1:
                rp0 = out_sorted[0]
                missing_tup = () if rp0 in dep_pkg_set else out_sorted
            else:
                missing_tup = tuple(rp for rp in out_sorted if rp not in dep_pkg_set)
            gkey = (eco, p, cur_vk, missing_tup)
            gc = global_base_cache.get(gkey)
            if gc is not None:
                cands_p, dom_m = gc
                sh_m = 0 if eco == "plain" else (dom_m & shared_idx_mask.get(pkey, 0))
                base_cands_map[p] = cands_p
                base_dom_map[p] = dom_m
                base_sh_map[p] = sh_m
                return cands_p, dom_m, sh_m
            rels = get_non_yanked(pkey)
            keys = pkg_rel_keys.get(pkey, [])
            start_idx = bisect_right(keys, cur_vk)
            cands_p = []
            dom_m = 0
            if not missing_tup:
                for idx in range(start_idx, len(rels)):
                    vk, vstr, reqs = rels[idx]
                    cands_p.append((vk, vstr, reqs, idx))
                    dom_m |= 1 << idx
            else:
                missing_set = set(missing_tup)
                for idx in range(start_idx, len(rels)):
                    vk, vstr, reqs = rels[idx]
                    if any(rp in missing_set for rp, _pr in reqs):
                        continue
                    cands_p.append((vk, vstr, reqs, idx))
                    dom_m |= 1 << idx
            global_base_cache[gkey] = (cands_p, dom_m)
            sh_m = 0 if eco == "plain" else (dom_m & shared_idx_mask.get(pkey, 0))
            base_cands_map[p] = cands_p
            base_dom_map[p] = dom_m
            base_sh_map[p] = sh_m
            return cands_p, dom_m, sh_m

        rels = get_non_yanked(pkey)
        keys = pkg_rel_keys.get(pkey, [])
        start_idx = bisect_right(keys, cur_vk)
        n_rels = len(rels)
        fixed_mask = ((1 << n_rels) - 1) ^ ((1 << start_idx) - 1) if start_idx < n_rels else 0
        sh_avail_mask = 0 if eco == "plain" else shared_idx_mask.get(pkey, 0)
        if not rem_pos:
            fixed_mask &= sh_avail_mask
        if fixed_mask:
            for pr in fixed_reqs_on[p]:
                fixed_mask &= get_range_mask(pkey, pr)

        cands_p = []
        dom_m = 0
        um = fixed_mask
        while um:
            lsb = um & -um
            idx = lsb.bit_length() - 1
            um ^= lsb
            vk, vstr, reqs = rels[idx]
            ok = True
            for req_pkg, pr in reqs:
                if req_pkg not in dep_pkg_set:
                    ok = False
                    break
                if req_pkg in u_eco and not version_in_ranges(u_eco[req_pkg][0], [pr]):
                    ok = False
                    break
            if not ok:
                continue
            cands_p.append((vk, vstr, reqs, idx))
            dom_m |= lsb
        sh_m = dom_m & sh_avail_mask
        base_cands_map[p] = cands_p
        base_dom_map[p] = dom_m
        base_sh_map[p] = sh_m
        return cands_p, dom_m, sh_m

    def get_raw_cands(p: str) -> list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]], int]]:
        cands_p, _dm, _sm = get_base_cands(p)
        if p != p0:
            return cands_p
        return [it for it in cands_p if (adv_mask_p0 >> it[3]) & 1]

    p0_base, p0_base_dom, p0_base_sh = get_base_cands(p0)
    p0_dom_init = p0_base_dom & adv_mask_p0
    if p0_dom_init == 0:
        return None
    p0_sh_init = p0_base_sh & adv_mask_p0

    avail_shared_cnt = dep_raw_env["avail_shared_cnt"]
    max_lb_k = min(len(avail_set), remaining_slots + avail_shared_cnt)
    if max_lb_k < 2:
        return None

    def get_nbrs_info(p: str) -> tuple[set[str], list[str], list[dict[str, int]]]:
        cached = cand_nbrs_map.get(p)
        if cached is not None:
            return cached
        cur_pkey = (eco, p)
        out_masks_by_ridx, out_sorted, _rev = get_pkg_rel_meta(cur_pkey)
        nbrs: set[str] = set()
        for rp, _pr in dep_pkgs[p][2]:
            if rp in avail_set and rp != p:
                nbrs.add(rp)
        for q, _pr in base_inc.get(p, ()):
            if q in avail_set and q != p:
                nbrs.add(q)
        for q in rev_cand_sources.get(cur_pkey, ()):
            if q in avail_set and q != p:
                nbrs.add(q)
        out_targets_in_avail: list[str] = []
        for rp in out_sorted:
            if rp in avail_set and rp != p:
                nbrs.add(rp)
                out_targets_in_avail.append(rp)
        res = (nbrs, out_targets_in_avail, out_masks_by_ridx)
        cand_nbrs_map[p] = res
        return res

    def get_stay_compat_on_cur(q: str, cur_p: str) -> int:
        ckey = (q, cur_p)
        res = stay_compat_cache.get(ckey)
        if res is not None:
            return res
        cur_dom = base_dom_map[cur_p]
        if cur_dom == 0:
            stay_compat_cache[ckey] = 0
            return 0
        r_q_vk = dep_pkgs[q][0]
        gkey = (eco, q, r_q_vk, cur_p)
        full_mask = global_stay_cache.get(gkey)
        if full_mask is None:
            cur_pkey = (eco, cur_p)
            rels = get_non_yanked(cur_pkey)
            surv = (1 << len(rels)) - 1
            for rp, pr in dep_pkgs[q][2]:
                if rp == cur_p:
                    surv &= get_range_mask(cur_pkey, pr)
            if surv:
                valid = 0
                m = surv
                while m:
                    lsb = m & -m
                    ridx_c = lsb.bit_length() - 1
                    m ^= lsb
                    reqs_c = rels[ridx_c][2]
                    ok_rq = True
                    for rp_c, pr_c in reqs_c:
                        if rp_c == q and not version_in_ranges(r_q_vk, [pr_c]):
                            ok_rq = False
                            break
                    if ok_rq:
                        valid |= lsb
                surv = valid
            global_stay_cache[gkey] = surv
            full_mask = surv
        res = cur_dom & full_mask
        stay_compat_cache[ckey] = res
        return res

    # Lazy forced-closure lower bound starting from p0 (pure pre-cached bitmask ops!).
    lb_forced: set[str] = {p0}
    lb_dom: dict[str, int] = {p0: p0_dom_init}
    lb_sh_mask: dict[str, int] = {p0: p0_sh_init}
    lb_has_sh: dict[str, bool] = {p0: p0_sh_init != 0}
    lb_min_slots = 0 if lb_has_sh[p0] else 1
    if lb_min_slots > remaining_slots:
        return None

    lb_q = deque([p0])
    lb_in_q = {p0}
    while lb_q:
        cur_p = lb_q.popleft()
        lb_in_q.discard(cur_p)
        dom_cur = lb_dom[cur_p]
        if dom_cur == 0:
            return None
        nbrs, out_targets_in_avail, out_masks_by_ridx = get_nbrs_info(cur_p)

        for q in nbrs:
            if q not in lb_dom:
                q_dom = base_dom_map.get(q)
                if q_dom is None:
                    _qc, q_dom, q_sh = get_base_cands(q)
                else:
                    q_sh = base_sh_map[q]
                if q == p0:
                    q_dom &= adv_mask_p0
                    q_sh &= adv_mask_p0
                lb_dom[q] = q_dom
                lb_sh_mask[q] = q_sh

            if q not in lb_forced:
                if (dom_cur & get_stay_compat_on_cur(q, cur_p)) == 0:
                    lb_forced.add(q)
                    if lb_dom[q] == 0:
                        return None
                    q_sh = (lb_dom[q] & lb_sh_mask[q]) != 0
                    lb_has_sh[q] = q_sh
                    if not q_sh:
                        lb_min_slots += 1
                    if len(lb_forced) > max_lb_k or lb_min_slots > remaining_slots:
                        return None
                    if q not in lb_in_q:
                        lb_q.append(q)
                        lb_in_q.add(q)

        for q in out_targets_in_avail:
            q_dom_cur = lb_dom[q]
            if q_dom_cur:
                ukey = (eco, cur_p, dom_cur, q)
                union_m = global_out_union.get(ukey)
                if union_m is None:
                    union_m = 0
                    m = dom_cur
                    while m:
                        lsb = m & -m
                        ridx_c = lsb.bit_length() - 1
                        m ^= lsb
                        q_mask = out_masks_by_ridx[ridx_c].get(q)
                        if q_mask is None:
                            union_m = -1
                            break
                        union_m |= q_mask
                    global_out_union[ukey] = union_m
                allowed_q = q_dom_cur if union_m < 0 else (q_dom_cur & union_m)
                if allowed_q != q_dom_cur:
                    lb_dom[q] = allowed_q
                    if q in lb_forced:
                        if allowed_q == 0:
                            return None
                        new_sh = (allowed_q & lb_sh_mask[q]) != 0
                        if lb_has_sh[q] and not new_sh:
                            lb_has_sh[q] = False
                            lb_min_slots += 1
                            if lb_min_slots > remaining_slots:
                                return None
                        if q not in lb_in_q:
                            lb_q.append(q)
                            lb_in_q.add(q)

    # Expand connected component lazily from p0 (reusing already-built base_cands).
    comp_set = {p0}
    comp_q = deque([p0])
    while comp_q:
        cur_p = comp_q.popleft()
        cur_pkey = (eco, cur_p)
        nbrs = set()
        for rp, _pr in dep_pkgs[cur_p][2]:
            if rp in avail_set and rp != cur_p:
                nbrs.add(rp)
        for _vk_c, _vs_c, reqs_c, _ridx in get_raw_cands(cur_p):
            for rp, _pr in reqs_c:
                if rp in avail_set and rp != cur_p:
                    nbrs.add(rp)
        for q, _pr in base_inc.get(cur_p, ()):
            if q in avail_set and q != cur_p:
                nbrs.add(q)
        for q in rev_cand_sources.get(cur_pkey, ()):
            if q in avail_set and q != cur_p:
                for rp, _pr in dep_pkgs[q][2]:
                    if rp == cur_p:
                        nbrs.add(q)
                        break
                else:
                    for _vk_q, _vs_q, reqs_q, _rq in get_raw_cands(q):
                        if any(rp == cur_p for rp, _pr in reqs_q):
                            nbrs.add(q)
                            break
        for nxt_p in nbrs:
            if nxt_p not in comp_set:
                comp_set.add(nxt_p)
                comp_q.append(nxt_p)

    avail_pkgs = [p0] + [p for p in all_avail if p != p0 and p in comp_set]
    if len(avail_pkgs) < 2:
        return None

    # Component-scoped cache check (ignores unrelated packages outside comp_set!)
    comp_dep_sig = tuple(sorted((p, dep_pkgs[p][0]) for p in comp_set))
    comp_u_pkgs = set()
    for p in comp_set:
        for rp, _pr in dep_pkgs[p][2]:
            if rp in u_eco:
                comp_u_pkgs.add(rp)
        for _vk_c, _vs_c, reqs_c, _ridx in get_raw_cands(p):
            for rp, _pr in reqs_c:
                if rp in u_eco:
                    comp_u_pkgs.add(rp)
    for u_p, (_uvk, _ustr, u_reqs) in u_eco.items():
        if any(rp in comp_set for rp, _pr in u_reqs):
            comp_u_pkgs.add(u_p)
    comp_u_sig = tuple(sorted((up, u_eco[up][0]) for up in comp_u_pkgs))
    comp_sh_sig = (
        tuple(sorted((p, vk) for (e, p, vk) in shared_slots if e == eco and p in comp_set))
        if eco != "plain"
        else ()
    )
    cc_key = (eco, p0, adv_mask_p0, comp_dep_sig, comp_u_sig, comp_sh_sig)
    cc_hit = comp_cache.get(cc_key)
    if cc_hit is not None:
        ckind, cval, ccost = cc_hit
        if ckind == "fail" and remaining_slots <= ccost:
            return None
        if ckind == "ok" and ccost <= remaining_slots:
            return cval

    comp_max_free = sum(
        1
        for p in avail_pkgs
        if (p0_sh_init if p == p0 else base_sh_map[p]) != 0
    )
    max_comp_k = min(len(avail_pkgs), remaining_slots + comp_max_free)
    if max_comp_k < 2 or len(lb_forced) > max_comp_k:
        comp_cache[cc_key] = ("fail", None, remaining_slots)
        return None

    # Deduplicate candidates in component using precomputed rel-index range bitmasks!
    incoming_ranges: dict[str, list[tuple[Any | None, Any | None]]] = {p: [] for p in avail_pkgs}
    incoming_seen: dict[str, set[tuple[Any | None, Any | None]]] = {p: set() for p in avail_pkgs}
    for p in avail_pkgs:
        for req_pkg, pr in dep_pkgs[p][2]:
            if req_pkg in incoming_seen and pr not in incoming_seen[req_pkg]:
                incoming_seen[req_pkg].add(pr)
                incoming_ranges[req_pkg].append(pr)
        for _vk, _vstr, reqs, _rel_idx in get_raw_cands(p):
            for req_pkg, pr in reqs:
                if req_pkg in incoming_seen and pr not in incoming_seen[req_pkg]:
                    incoming_seen[req_pkg].add(pr)
                    incoming_ranges[req_pkg].append(pr)

    cands: dict[str, list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]], bool, int]]] = {}
    for p in avail_pkgs:
        pkey = (eco, p)
        ranges_p = incoming_ranges[p]
        rmasks = [get_range_mask(pkey, pr) for pr in ranges_p]
        seen_eq: set[tuple[bool, int, tuple[tuple[str, tuple[Any | None, Any | None]], ...]]] = set()
        deduped: list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]], bool, int]] = []
        sh_mask_p = p0_sh_init if p == p0 else base_sh_map[p]
        for vk, vstr, reqs, rel_idx in get_raw_cands(p):
            is_sh = bool((sh_mask_p >> rel_idx) & 1)
            in_mask = 0
            for bit_i, rmask in enumerate(rmasks):
                if (rmask >> rel_idx) & 1:
                    in_mask |= 1 << bit_i
            out_key = tuple(sorted((rp, pr) for rp, pr in reqs if rp in comp_set))
            eq_key = (is_sh, in_mask, out_key)
            if eq_key not in seen_eq:
                seen_eq.add(eq_key)
                deduped.append((vk, vstr, reqs, is_sh, rel_idx))
        if eco != "plain":
            deduped.sort(key=lambda item: (0 if item[3] else 1))
        cands[p] = deduped

    n = len(avail_pkgs)
    idx_of = {p: i for i, p in enumerate(avail_pkgs)}

    edge_pairs: set[tuple[int, int]] = set()
    for i, p in enumerate(avail_pkgs):
        for rp, _pr in dep_pkgs[p][2]:
            j = idx_of.get(rp)
            if j is not None and j != i:
                edge_pairs.add((i, j))
                edge_pairs.add((j, i))
        for _vk, _vstr, reqs, _sh, _ridx in cands[p]:
            for rp, _pr in reqs:
                j = idx_of.get(rp)
                if j is not None and j != i:
                    edge_pairs.add((i, j))
                    edge_pairs.add((j, i))

    neighbors: list[list[int]] = [[] for _ in range(n)]
    for i, j in edge_pairs:
        neighbors[i].append(j)

    stay_compat_mask: list[dict[int, int]] = [{} for _ in range(n)]
    compat_mask: list[list[dict[int, int]]] = [
        [{} for _ in range(len(cands[avail_pkgs[i]]))] for i in range(n)
    ]

    stay_reqs_by_target: list[dict[int, list[tuple[Any | None, Any | None]]]] = [
        {} for _ in range(n)
    ]
    for i, p in enumerate(avail_pkgs):
        for rp, pr in dep_pkgs[p][2]:
            j = idx_of.get(rp)
            if j is not None and j != i:
                stay_reqs_by_target[i].setdefault(j, []).append(pr)

    cand_reqs_by_target: list[list[dict[int, list[tuple[Any | None, Any | None]]]]] = [
        [] for _ in range(n)
    ]
    for i, p in enumerate(avail_pkgs):
        lst_i: list[dict[int, list[tuple[Any | None, Any | None]]]] = []
        for _vk, _vstr, reqs, _sh, _ridx in cands[p]:
            rmap: dict[int, list[tuple[Any | None, Any | None]]] = {}
            for rp, pr in reqs:
                j = idx_of.get(rp)
                if j is not None and j != i:
                    rmap.setdefault(j, []).append(pr)
            lst_i.append(rmap)
        cand_reqs_by_target[i] = lst_i

    for i, j in edge_pairs:
        pi, pj = avail_pkgs[i], avail_pkgs[j]
        pkey_i = (eco, pi)
        pkey_j = (eco, pj)
        r_i_vk = dep_pkgs[pi][0]

        pr_mask_on_j: dict[tuple[Any | None, Any | None], int] = {}
        for pr in stay_reqs_by_target[i].get(j, ()):
            if pr not in pr_mask_on_j:
                rm = get_range_mask(pkey_j, pr)
                m = 0
                for idx_j, item_j in enumerate(cands[pj]):
                    if (rm >> item_j[4]) & 1:
                        m |= 1 << idx_j
                pr_mask_on_j[pr] = m
        for rmap in cand_reqs_by_target[i]:
            for pr in rmap.get(j, ()):
                if pr not in pr_mask_on_j:
                    rm = get_range_mask(pkey_j, pr)
                    m = 0
                    for idx_j, item_j in enumerate(cands[pj]):
                        if (rm >> item_j[4]) & 1:
                            m |= 1 << idx_j
                    pr_mask_on_j[pr] = m

        pr_mask_on_i: dict[tuple[Any | None, Any | None], int] = {}
        for rmap in cand_reqs_by_target[j]:
            for pr in rmap.get(i, ()):
                if pr not in pr_mask_on_i:
                    rm = get_range_mask(pkey_i, pr)
                    m = 0
                    for idx_i, item_i in enumerate(cands[pi]):
                        if (rm >> item_i[4]) & 1:
                            m |= 1 << idx_i
                    pr_mask_on_i[pr] = m

        all_j_mask = (1 << len(cands[pj])) - 1
        all_i_mask = (1 << len(cands[pi])) - 1

        j_allows_i: list[int] = []
        for idx_j in range(len(cands[pj])):
            m = all_i_mask
            for pr in cand_reqs_by_target[j][idx_j].get(i, ()):
                m &= pr_mask_on_i[pr]
            j_allows_i.append(m)

        s_mask = all_j_mask
        for pr in stay_reqs_by_target[i].get(j, ()):
            s_mask &= pr_mask_on_j[pr]
        valid_s = 0
        m = s_mask
        while m:
            lsb = m & -m
            idx_j = lsb.bit_length() - 1
            m ^= lsb
            r_j_on_i = cand_reqs_by_target[j][idx_j].get(i)
            if not r_j_on_i or all(version_in_ranges(r_i_vk, [pr]) for pr in r_j_on_i):
                valid_s |= lsb
        stay_compat_mask[i][j] = valid_s

        for idx_i in range(len(cands[pi])):
            ij_mask = all_j_mask
            for pr in cand_reqs_by_target[i][idx_i].get(j, ()):
                ij_mask &= pr_mask_on_j[pr]
            c_mask = 0
            bit_i = 1 << idx_i
            m = ij_mask
            while m:
                lsb = m & -m
                idx_j = lsb.bit_length() - 1
                m ^= lsb
                if j_allows_i[idx_j] & bit_i:
                    c_mask |= lsb
            compat_mask[i][idx_i][j] = c_mask

    shared_mask: list[int] = []
    for i, p in enumerate(avail_pkgs):
        sm = 0
        for idx_i, item in enumerate(cands[p]):
            if item[3]:
                sm |= 1 << idx_i
        shared_mask.append(sm)

    def propagate(stay_bits: list[bool], dom_masks: list[int], max_k: int | None) -> bool:
        queue = deque(range(n))
        in_queue = [True] * n
        while queue:
            j = queue.popleft()
            in_queue[j] = False
            dom_j = dom_masks[j]
            if not stay_bits[j] and dom_j == 0:
                return False

            if not stay_bits[j]:
                for i in neighbors[j]:
                    if stay_bits[i]:
                        if (dom_j & stay_compat_mask[i][j]) == 0:
                            stay_bits[i] = False
                            if not in_queue[i]:
                                queue.append(i)
                                in_queue[i] = True
                    allowed = 0
                    m = dom_j
                    cmap_j = compat_mask[j]
                    while m:
                        lsb = m & -m
                        idx_j = lsb.bit_length() - 1
                        m ^= lsb
                        allowed |= cmap_j[idx_j][i]
                    new_dom = dom_masks[i] & allowed
                    if new_dom != dom_masks[i]:
                        dom_masks[i] = new_dom
                        if not stay_bits[i] and new_dom == 0:
                            return False
                        if not in_queue[i]:
                            queue.append(i)
                            in_queue[i] = True
            else:
                for i in neighbors[j]:
                    allowed = stay_compat_mask[j][i]
                    m = dom_j
                    cmap_j = compat_mask[j]
                    while m:
                        lsb = m & -m
                        idx_j = lsb.bit_length() - 1
                        m ^= lsb
                        allowed |= cmap_j[idx_j][i]
                    new_dom = dom_masks[i] & allowed
                    if new_dom != dom_masks[i]:
                        dom_masks[i] = new_dom
                        if not stay_bits[i] and new_dom == 0:
                            return False
                        if not in_queue[i]:
                            queue.append(i)
                            in_queue[i] = True

            if not queue and max_k is not None:
                forced_cnt = 0
                min_slots = 0
                for i in range(n):
                    if not stay_bits[i]:
                        forced_cnt += 1
                        if (dom_masks[i] & shared_mask[i]) == 0:
                            min_slots += 1
                if forced_cnt > max_k or min_slots > remaining_slots:
                    return False
                if forced_cnt == max_k:
                    for i in range(n):
                        if stay_bits[i] and dom_masks[i] != 0:
                            dom_masks[i] = 0
                            if not in_queue[i]:
                                queue.append(i)
                                in_queue[i] = True

        forced_cnt = 0
        min_slots = 0
        for i in range(n):
            if not stay_bits[i]:
                forced_cnt += 1
                if (dom_masks[i] & shared_mask[i]) == 0:
                    min_slots += 1
        if max_k is not None and forced_cnt > max_k:
            return False
        if min_slots > remaining_slots:
            return False
        return True

    root_stay = [True] * n
    root_stay[idx_of[p0]] = False
    root_dom = [(1 << len(cands[avail_pkgs[i]])) - 1 for i in range(n)]
    if not propagate(root_stay, root_dom, max_k=None):
        comp_cache[cc_key] = ("fail", None, remaining_slots)
        return None

    root_forced = sum(1 for s in root_stay if not s)
    free_shared_pkgs = sum(1 for i in range(n) if (root_dom[i] & shared_mask[i]) != 0)
    max_possible_k = min(n, remaining_slots + free_shared_pkgs)
    start_k = max(2, root_forced)
    if start_k > max_possible_k:
        comp_cache[cc_key] = ("fail", None, remaining_slots)
        return None

    for max_k in range(start_k, max_possible_k + 1):
        node_budget = [100000]

        def dfs(
            stay_bits: list[bool],
            dom_masks: list[int],
        ) -> dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] | None:
            node_budget[0] -= 1
            if node_budget[0] < 0:
                return None

            if not propagate(stay_bits, dom_masks, max_k=max_k):
                return None

            best_i = -1
            best_cnt = 1 << 30
            for i in range(n):
                if not stay_bits[i]:
                    cnt = dom_masks[i].bit_count()
                    if cnt > 1 and cnt < best_cnt:
                        best_cnt = cnt
                        best_i = i

            if best_i < 0:
                sol: dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] = {}
                for i in range(n):
                    if not stay_bits[i]:
                        idx = dom_masks[i].bit_length() - 1
                        cand = cands[avail_pkgs[i]][idx]
                        sol[avail_pkgs[i]] = (cand[0], cand[1], cand[2])
                return sol

            m = dom_masks[best_i]
            while m:
                lsb = m & -m
                m ^= lsb
                nxt_stay = stay_bits[:]
                nxt_dom = dom_masks[:]
                nxt_dom[best_i] = lsb
                res = dfs(nxt_stay, nxt_dom)
                if res is not None:
                    return res
            return None

        res = dfs(root_stay[:], root_dom[:])
        if res is not None:
            sol_cost = (
                len(res)
                if eco == "plain"
                else sum(1 for up_p, (up_vk, _s, _r) in res.items() if (eco, up_p, up_vk) not in shared_slots)
            )
            comp_cache[cc_key] = ("ok", res, sol_cost)
            return res

    comp_cache[cc_key] = ("fail", None, remaining_slots)
    return None


def compute_plan_upgrades(state: Any, day: int, slots: int) -> list[dict[str, str]]:
    if slots == 0:
        return []
    weekday = day % 7

    eligible_deps: set[str] = {
        did
        for did, dep in state.deployments.items()
        if weekday in dep["windows"] and not is_frozen(dep, day)
    }
    if not eligible_deps:
        return []

    grouped: dict[tuple[str, str, str], list[tuple[str, int]]] = {}
    ranked_exposures: list[tuple[int, str, str, str, str]] = []
    for (dep_id, adv_id), exp in state.open_exposures.items():
        if dep_id not in eligible_deps:
            continue
        if state.is_accepted_on_day(dep_id, adv_id, day):
            continue
        dep = state.deployments[dep_id]
        adv = state.advisories[adv_id]
        fix_by = exp["opened_day"] + fix_by_offset(adv["severity"])
        exp_mult = (
            10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        )
        ov_mult = 5 if day > fix_by else 1
        base_weight = adv["severity"] * exp_mult * ov_mult
        weight = dep["criticality"] * base_weight
        eco = exp["ecosystem"]
        pkg = exp["package"]
        grouped.setdefault((dep_id, eco, pkg), []).append((adv_id, base_weight))
        ranked_exposures.append((-weight, dep_id, adv_id, eco, pkg))

    if not grouped:
        return []

    # Sort by (-weight, dep_id, adv_id); (-weight, dep_id, adv_id) is unique per exposure.
    ranked_exposures.sort()
    dep_exposures: dict[str, list[tuple[int, str, str, str, str]]] = {}
    for item in ranked_exposures:
        dep_exposures.setdefault(item[1], []).append(item)

    pkg_non_yanked: dict[
        tuple[str, str], list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]]
    ] = {}
    pkg_rel_keys: dict[tuple[str, str], list[Any]] = {}
    adv_safe_mask: dict[str, int] = {}
    range_rel_mask_cache: dict[tuple[tuple[str, str], tuple[Any | None, Any | None]], int] = {}

    def get_non_yanked(
        pkey: tuple[str, str],
    ) -> list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]]:
        rels = pkg_non_yanked.get(pkey)
        if rels is not None:
            return rels
        all_rels = state.releases_sorted.get(pkey)
        if not all_rels:
            pkg_non_yanked[pkey] = []
            pkg_rel_keys[pkey] = []
            return []
        yanked = state.yanked_keys.get(pkey, set())
        eco, pkg = pkey
        rels_out: list[tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] = []
        keys_out: list[Any] = []
        for vk, vs in all_rels:
            if vk not in yanked:
                req_entry = state.release_requires.get((eco, pkg, vk))
                parsed_reqs = req_entry[1] if req_entry is not None else []
                rels_out.append((vk, vs, parsed_reqs))
                keys_out.append(vk)
        pkg_non_yanked[pkey] = rels_out
        pkg_rel_keys[pkey] = keys_out
        return rels_out

    def get_range_mask(pkey: tuple[str, str], pr: tuple[Any | None, Any | None]) -> int:
        ckey = (pkey, pr)
        m = range_rel_mask_cache.get(ckey)
        if m is not None:
            return m
        get_non_yanked(pkey)
        keys = pkg_rel_keys[pkey]
        if not keys:
            range_rel_mask_cache[ckey] = 0
            return 0
        intro, fixed = pr
        lo = bisect_left(keys, intro) if intro is not None else 0
        hi = bisect_left(keys, fixed) if fixed is not None else len(keys)
        if hi <= lo:
            m = 0
        else:
            m = ((1 << hi) - 1) ^ ((1 << lo) - 1)
        range_rel_mask_cache[ckey] = m
        return m

    def get_adv_mask(adv_id: str, pkey: tuple[str, str]) -> int:
        m = adv_safe_mask.get(adv_id)
        if m is not None:
            return m
        rels = get_non_yanked(pkey)
        bad_mask = 0
        for pr in state.advisories[adv_id]["parsed_ranges"]:
            bad_mask |= get_range_mask(pkey, pr)
        m = ((1 << len(rels)) - 1) ^ bad_mask
        adv_safe_mask[adv_id] = m
        return m

    # Precompute static reverse-requirement sources across all releases for lazy component discovery.
    rev_cand_sources: dict[tuple[str, str], set[str]] = {}
    for (r_eco, r_src_pkg, _r_vk), (_raw, p_reqs) in state.release_requires.items():
        for req_pkg, _pr in p_reqs:
            rev_cand_sources.setdefault((r_eco, req_pkg), set()).add(r_src_pkg)

    pkg_rel_meta_cache: dict[tuple[str, str], tuple[list[dict[str, int]], tuple[str, ...], tuple[str, ...]]] = {}

    def get_pkg_rel_meta(pkey: tuple[str, str]) -> tuple[list[dict[str, int]], tuple[str, ...], tuple[str, ...]]:
        cached = pkg_rel_meta_cache.get(pkey)
        if cached is not None:
            return cached
        eco_name, pkg_name = pkey
        rels = get_non_yanked(pkey)
        out_masks_by_ridx: list[dict[str, int]] = []
        out_targets_set: set[str] = set()
        for _vk_c, _vs_c, reqs_c in rels:
            om: dict[str, int] = {}
            for rp, pr in reqs_c:
                if rp != pkg_name:
                    out_targets_set.add(rp)
                    rm = get_range_mask((eco_name, rp), pr)
                    om[rp] = om[rp] & rm if rp in om else rm
            out_masks_by_ridx.append(om)
        out_sorted = tuple(sorted(out_targets_set))
        meta = (out_masks_by_ridx, out_sorted, ())
        pkg_rel_meta_cache[pkey] = meta
        return meta

    global_base_cache: dict[tuple[Any, ...], tuple[list[Any], int]] = {}
    global_stay_cache: dict[tuple[str, str, Any, str], int] = {}
    global_out_union: dict[tuple[str, str, int, str], int] = {}
    parsed_vk_cache: dict[tuple[str, str], Any] = {}
    shared_idx_mask: dict[tuple[str, str], int] = {}

    # Build per-deployment running package state per ecosystem only for eligible deployments with exposures.
    exposed_dep_ecos: set[tuple[str, str]] = {(d, e) for (d, e, _p) in grouped.keys()}
    dep_ecos: dict[
        str, dict[str, dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]]]
    ] = {}
    dep_base_inc: dict[tuple[str, str], dict[str, list[tuple[str, tuple[Any | None, Any | None]]]]] = {}
    dep_pkg_names: dict[tuple[str, str], tuple[str, ...]] = {}
    for dep_id, eco in exposed_dep_ecos:
        dep_map = dep_ecos.setdefault(dep_id, {})
        eco_map: dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] = {}
        inc_map: dict[str, list[tuple[str, tuple[Any | None, Any | None]]]] = {}
        for (p_eco, pkg), ver_str in state.deployments[dep_id]["packages"].items():
            if p_eco == eco:
                vkey = (eco, ver_str)
                vk = parsed_vk_cache.get(vkey)
                if vk is None:
                    vk = parse_version(ver_str, eco, "version")
                    parsed_vk_cache[vkey] = vk
                req_entry = state.release_requires.get((eco, pkg, vk))
                parsed_reqs = req_entry[1] if req_entry is not None else []
                eco_map[pkg] = (vk, ver_str, parsed_reqs)
                for req_pkg, pr in parsed_reqs:
                    if req_pkg != pkg:
                        inc_map.setdefault(req_pkg, []).append((pkg, pr))
        dep_map[eco] = eco_map
        dep_base_inc[(dep_id, eco)] = inc_map
        dep_pkg_names[(dep_id, eco)] = tuple(sorted(eco_map.keys()))

    plan_upgrades: dict[
        str, dict[tuple[str, str], tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]]
    ] = {did: {} for did in dep_ecos}
    dep_epoch: dict[str, int] = {did: 0 for did in dep_ecos}
    shared_slots: set[tuple[str, str, Any]] = set()
    shared_slot_pkeys: set[tuple[str, str]] = set()
    shared_pkey_epoch: dict[tuple[str, str], int] = {}
    shared_eco_count: dict[str, int] = {"wren": 0, "heron": 0, "crane": 0}
    dep_eco_sig: dict[tuple[str, str], tuple[tuple[str, Any], ...]] = {
        (dep_id, eco): tuple(sorted((pkg, info[0]) for pkg, info in eco_map.items()))
        for dep_id, eco_dict in dep_ecos.items()
        for eco, eco_map in eco_dict.items()
    }
    dep_u_sig: dict[tuple[str, str], tuple[tuple[str, Any], ...]] = {
        k: () for k in exposed_dep_ecos
    }
    dep_sh_sig_cache: dict[tuple[str, str], tuple[int, tuple[int, ...]]] = {}
    solve_cache: dict[tuple[Any, ...], tuple[str, Any, int]] = {}
    comp_cache: dict[tuple[Any, ...], tuple[str, Any, int]] = {}
    used_slots = 0
    upgrades_out: list[dict[str, str]] = []

    def commit_upgrade(
        dep_id: str,
        eco: str,
        pkg: str,
        vk: Any,
        ver_str: str,
        parsed_reqs: list[tuple[str, tuple[Any | None, Any | None]]],
    ) -> None:
        nonlocal used_slots
        plan_upgrades[dep_id][(eco, pkg)] = (vk, ver_str, parsed_reqs)
        dep_epoch[dep_id] += 1
        dep_u_sig[(dep_id, eco)] = tuple(
            sorted((p, up[0]) for (e, p), up in plan_upgrades[dep_id].items() if e == eco)
        )
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, vk)
            if skey not in shared_slots:
                shared_slots.add(skey)
                pkey = (eco, pkg)
                shared_slot_pkeys.add(pkey)
                shared_pkey_epoch[pkey] = shared_pkey_epoch.get(pkey, 0) + 1
                shared_eco_count[eco] += 1
                get_non_yanked(pkey)
                keys = pkg_rel_keys[pkey]
                rel_idx = bisect_left(keys, vk)
                if rel_idx < len(keys) and keys[rel_idx] == vk:
                    shared_idx_mask[pkey] = shared_idx_mask.get(pkey, 0) | (1 << rel_idx)
                used_slots += 1
        upgrades_out.append(
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": ver_str,
            }
        )

    # Phase 1: Rule-3-guarded greedy single-upgrade & shared-slot pass (multi-round so unlocked chains advance in batches).
    while used_slots < slots:
        heap: list[tuple[int, int, int, str, str, Any, str]] = []
        bucket_deps: dict[tuple[str, str, int], dict[str, tuple[int, int]]] = {}
        bucket_totals: dict[tuple[str, str, int], list[int]] = {}
        dep_to_indices: dict[tuple[str, str, str], list[tuple[int, int, int]]] = {}

        for (dep_id, eco, pkg), adv_weights in grouped.items():
            pkey = (eco, pkg)
            if pkey in plan_upgrades[dep_id]:
                continue
            rels = get_non_yanked(pkey)
            if not rels:
                continue
            dep_pkgs = dep_ecos[dep_id][eco]
            cur_vk = dep_pkgs[pkg][0]
            start_idx = bisect_right(pkg_rel_keys[pkey], cur_vk)
            if start_idx >= len(rels):
                continue

            above_mask = ((1 << len(rels)) - 1) ^ ((1 << start_idx) - 1)
            union_mask = 0
            adv_masks: list[tuple[int, int]] = []
            for aid, bw in adv_weights:
                masked = get_adv_mask(aid, pkey) & above_mask
                if masked:
                    union_mask |= masked
                    adv_masks.append((masked, bw))
            if not union_mask:
                continue

            crit = state.deployments[dep_id]["criticality"]
            u_map = plan_upgrades[dep_id]
            base_inc = dep_base_inc[(dep_id, eco)]

            # Bitmask-filter candidates by un-upgraded incoming stay requirements before iterating bits
            base_allowed = union_mask
            for q, pr in base_inc.get(pkg, ()):
                if (eco, q) not in u_map:
                    base_allowed &= get_range_mask(pkey, pr)
            if not base_allowed:
                continue

            if eco == "plain":
                best_bw = -1
                best_count = 0
                best_ver_str = ""
                um = base_allowed
                while um:
                    lsb = um & -um
                    idx = lsb.bit_length() - 1
                    um ^= lsb
                    vk, vstr, parsed_reqs = rels[idx]
                    if not _rule3_allows_single(eco, pkg, vk, parsed_reqs, dep_pkgs, u_map, base_inc):
                        continue
                    closed_bw = 0
                    closed_cnt = 0
                    for masked, bw in adv_masks:
                        if masked & lsb:
                            closed_bw += bw
                            closed_cnt += 1
                    if closed_cnt > 0 and (
                        closed_bw > best_bw or (closed_bw == best_bw and closed_cnt > best_count)
                    ):
                        best_bw = closed_bw
                        best_count = closed_cnt
                        best_ver_str = vstr
                if best_count > 0:
                    heapq.heappush(
                        heap,
                        (-(best_bw * crit), -best_count, 0, dep_id, "plain", pkg, best_ver_str),
                    )
            else:
                d_indices: list[tuple[int, int, int]] = []
                um = base_allowed
                while um:
                    lsb = um & -um
                    idx = lsb.bit_length() - 1
                    um ^= lsb
                    vk, _vstr, parsed_reqs = rels[idx]
                    if not _rule3_allows_single(eco, pkg, vk, parsed_reqs, dep_pkgs, u_map, base_inc):
                        continue
                    closed_bw = 0
                    closed_cnt = 0
                    for masked, bw in adv_masks:
                        if masked & lsb:
                            closed_bw += bw
                            closed_cnt += 1
                    if closed_cnt > 0:
                        w = closed_bw * crit
                        bkey = (eco, pkg, idx)
                        dmap = bucket_deps.get(bkey)
                        if dmap is None:
                            bucket_deps[bkey] = {dep_id: (w, closed_cnt)}
                            bucket_totals[bkey] = [w, closed_cnt]
                        else:
                            dmap[dep_id] = (w, closed_cnt)
                            tot = bucket_totals[bkey]
                            tot[0] += w
                            tot[1] += closed_cnt
                        d_indices.append((idx, w, closed_cnt))
                if d_indices:
                    dep_to_indices[(dep_id, eco, pkg)] = d_indices

        for (eco, pkg, idx), (total_w, total_cnt) in bucket_totals.items():
            if total_cnt > 0:
                heapq.heappush(heap, (-total_w, -total_cnt, 1, eco, pkg, idx, ""))

        round_added = False
        while used_slots < slots and heap:
            neg_w, neg_cnt, kind, f3, f4, f5, f6 = heapq.heappop(heap)
            if kind == 0:
                dep_id = f3
                pkg = f5
                ver_str = f6
                if ("plain", pkg) in plan_upgrades[dep_id]:
                    continue
                vk = parse_version(ver_str, "plain", "version")
                req_entry = state.release_requires.get(("plain", pkg, vk))
                parsed_reqs = req_entry[1] if req_entry is not None else []
                if not _rule3_allows_single(
                    "plain", pkg, vk, parsed_reqs, dep_ecos[dep_id]["plain"], plan_upgrades[dep_id], dep_base_inc[(dep_id, "plain")]
                ):
                    continue
                commit_upgrade(dep_id, "plain", pkg, vk, ver_str, parsed_reqs)
                round_added = True
            else:
                eco = f3
                pkg = f4
                idx = f5
                bkey = (eco, pkg, idx)
                tot = bucket_totals.get(bkey)
                if tot is None or tot[1] <= 0:
                    continue
                cur_w, cur_cnt = tot[0], tot[1]
                if -neg_w != cur_w or -neg_cnt != cur_cnt:
                    heapq.heappush(heap, (-cur_w, -cur_cnt, 1, eco, pkg, idx, ""))
                    continue

                vk, ver_str, parsed_reqs = pkg_non_yanked[(eco, pkg)][idx]
                active_deps: list[str] = []
                stale_deps: list[str] = []
                for dep_id in list(bucket_deps[bkey].keys()):
                    if (eco, pkg) in plan_upgrades[dep_id] or not _rule3_allows_single(
                        eco, pkg, vk, parsed_reqs, dep_ecos[dep_id][eco], plan_upgrades[dep_id], dep_base_inc[(dep_id, eco)]
                    ):
                        stale_deps.append(dep_id)
                    else:
                        active_deps.append(dep_id)

                if stale_deps:
                    for dep_id in stale_deps:
                        ow, oc = bucket_deps[bkey].pop(dep_id)
                        tot[0] -= ow
                        tot[1] -= oc
                    if tot[1] > 0:
                        heapq.heappush(heap, (-tot[0], -tot[1], 1, eco, pkg, idx, ""))
                    continue

                tot[0] = 0
                tot[1] = 0
                bucket_deps[bkey].clear()
                for dep_id in active_deps:
                    commit_upgrade(dep_id, eco, pkg, vk, ver_str, parsed_reqs)
                    round_added = True
                    for other_idx, ow, oc in dep_to_indices.pop((dep_id, eco, pkg), ()):
                        if other_idx == idx:
                            continue
                        obkey = (eco, pkg, other_idx)
                        omap = bucket_deps.get(obkey)
                        if omap is not None and dep_id in omap:
                            del omap[dep_id]
                            otot = bucket_totals[obkey]
                            otot[0] -= ow
                            otot[1] -= oc

        if not round_added:
            break

    dep_raw_cache: dict[tuple[str, str], tuple[tuple[int, bool, int], dict[str, Any]]] = {}

    def get_dep_raw_env(dep_id: str, eco: str, rem_slots: int) -> dict[str, Any]:
        key = (dep_id, eco)
        is_zero = rem_slots == 0
        cur_sh_cnt = shared_eco_count.get(eco, 0) if eco != "plain" else 0
        sh_cnt = cur_sh_cnt if is_zero else -1
        env_sig = (dep_epoch[dep_id], is_zero, sh_cnt)
        cached = dep_raw_cache.get(key)
        if cached is not None and cached[0] == env_sig:
            env = cached[1]
            if not is_zero and eco != "plain" and cur_sh_cnt != env["sh_cnt"]:
                env["sh_cnt"] = cur_sh_cnt
                env["avail_shared_cnt"] = sum(
                    1 for p in env["all_avail"] if (eco, p) in shared_slot_pkeys
                )
                base_sh = env["base_sh"]
                for p_cached, dom_val in env["base_dom"].items():
                    base_sh[p_cached] = dom_val & shared_idx_mask.get((eco, p_cached), 0)
            return env
        dep_pkgs = dep_ecos[dep_id][eco]
        u_map = plan_upgrades[dep_id]
        u_eco: dict[str, tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]]] = {}
        all_avail: list[str] = []
        for pkg in dep_pkgs:
            up = u_map.get((eco, pkg))
            if up is not None:
                u_eco[pkg] = up
            else:
                all_avail.append(pkg)
        fixed_reqs_on: dict[str, list[tuple[Any | None, Any | None]]] = {p: [] for p in all_avail}
        for _u_pkg, (_uvk, _ustr, u_reqs) in u_eco.items():
            for req_pkg, pr in u_reqs:
                if req_pkg in fixed_reqs_on:
                    fixed_reqs_on[req_pkg].append(pr)
        avail_shared_cnt = (
            sum(1 for p in all_avail if (eco, p) in shared_slot_pkeys)
            if eco != "plain"
            else 0
        )
        env = {
            "sh_cnt": cur_sh_cnt,
            "dep_pkg_set": set(dep_pkgs.keys()),
            "u_eco": u_eco,
            "all_avail": all_avail,
            "avail_set": set(all_avail),
            "fixed_reqs_on": fixed_reqs_on,
            "avail_shared_cnt": avail_shared_cnt,
            "base_cands": {},
            "base_dom": {},
            "base_sh": {},
            "cand_nbrs": {},
            "cand_out_targets": {},
            "stay_compat": {},
        }
        dep_raw_cache[key] = (env_sig, env)
        return env

    # Phase 2: Exact Stage 3 starting-policy walk (handles unlocked single upgrades,
    # 0-slot shared extensions, and coordinated multi-package upgrades per Rule 4).
    failed_single: dict[tuple[str, str], tuple[int, int]] = {}
    failed_multi: dict[tuple[str, str, str, int], tuple[int, int]] = {}

    # Track which deployments / ecosystems could possibly yield a newly valid single upgrade.
    # If Phase 1 exited with used_slots < slots, no single upgrade was valid anywhere at that point.
    dirty_single_deps: set[str] = set()
    dirty_single_ecos: set[str] = {"wren", "heron", "crane"} if used_slots == slots else set()
    active_ranked = [
        item for item in ranked_exposures
        if (item[3], item[4]) not in plan_upgrades[item[1]]
    ]

    def try_single_for_entry(
        dep_id: str, adv_id: str, eco: str, pkg: str, seen_skipped: set[str]
    ) -> tuple[bool, bool]:
        pkey = (eco, pkg)
        if pkey in plan_upgrades[dep_id]:
            return False, False

        rem_slots = slots - used_slots
        if rem_slots == 0 and pkey not in shared_slot_pkeys:
            seen_skipped.add(dep_id)
            return False, False

        ssig = (dep_epoch[dep_id], shared_eco_count[eco] if rem_slots == 0 else -1)
        if failed_single.get((dep_id, adv_id)) == ssig:
            seen_skipped.add(dep_id)
            return False, False

        rels = get_non_yanked(pkey)
        if not rels:
            failed_single[(dep_id, adv_id)] = ssig
            seen_skipped.add(dep_id)
            return False, False

        dep_pkgs = dep_ecos[dep_id][eco]
        cur_vk = dep_pkgs[pkg][0]
        start_idx = bisect_right(pkg_rel_keys[pkey], cur_vk)
        if start_idx >= len(rels):
            failed_single[(dep_id, adv_id)] = ssig
            seen_skipped.add(dep_id)
            return False, False

        above_mask = ((1 << len(rels)) - 1) ^ ((1 << start_idx) - 1)
        cand_mask = get_adv_mask(adv_id, pkey) & above_mask
        chosen: tuple[Any, str, list[tuple[str, tuple[Any | None, Any | None]]]] | None = None
        base_inc = dep_base_inc[(dep_id, eco)]
        um = cand_mask
        while um:
            lsb = um & -um
            idx = lsb.bit_length() - 1
            um ^= lsb
            vk, ver_str, parsed_reqs = rels[idx]
            if rem_slots == 0 and (eco, pkg, vk) not in shared_slots:
                continue
            if _rule3_allows_single(eco, pkg, vk, parsed_reqs, dep_pkgs, plan_upgrades[dep_id], base_inc):
                chosen = (vk, ver_str, parsed_reqs)
                break

        if chosen is not None:
            prev_eco_cnt = shared_eco_count.get(eco, 0)
            commit_upgrade(dep_id, eco, pkg, chosen[0], chosen[1], chosen[2])
            dirty_single_deps.add(dep_id)
            new_sh = eco != "plain" and shared_eco_count[eco] > prev_eco_cnt
            if new_sh and used_slots == slots:
                dirty_single_ecos.add(eco)
            return True, new_sh
        failed_single[(dep_id, adv_id)] = ssig
        seen_skipped.add(dep_id)
        return False, False

    while active_ranked:
        # 1. Single-upgrade walk (only if something could have unlocked singles)
        if dirty_single_deps or dirty_single_ecos:
            added_single_restart = False
            seen_skipped_dep: set[str] = set()
            scan_all_singles = bool(dirty_single_ecos)
            check_deps = set(dirty_single_deps)
            dirty_single_deps.clear()
            dirty_single_ecos.clear()

            if scan_all_singles:
                for _neg_w, dep_id, adv_id, eco, pkg in active_ranked:
                    added, new_sh = try_single_for_entry(dep_id, adv_id, eco, pkg, seen_skipped_dep)
                    if added and (dep_id in seen_skipped_dep or (new_sh and used_slots == slots)):
                        added_single_restart = True
                        break
            else:
                for dep_id in sorted(check_deps):
                    for _neg_w, d_id, adv_id, eco, pkg in dep_exposures.get(dep_id, ()):
                        added, _new_sh = try_single_for_entry(d_id, adv_id, eco, pkg, seen_skipped_dep)
                        if added and (d_id in seen_skipped_dep):
                            added_single_restart = True
                            break
                    if added_single_restart:
                        break

            if added_single_restart or dirty_single_deps or dirty_single_ecos:
                continue

        # 2. Multi-upgrade walk
        active_ranked = [
            item for item in active_ranked
            if (item[3], item[4]) not in plan_upgrades[item[1]]
        ]
        if not active_ranked:
            break

        added_any_multi = False
        need_restart = False
        seen_multi_skipped_ecos: set[str] = set()

        for _neg_w, dep_id, adv_id, eco, pkg in active_ranked:
            pkey = (eco, pkg)
            if pkey in plan_upgrades[dep_id]:
                continue
            rem_slots = slots - used_slots
            if rem_slots == 0 and pkey not in shared_slot_pkeys:
                if eco != "plain":
                    seen_multi_skipped_ecos.add(eco)
                continue

            msig = (dep_epoch[dep_id], shared_eco_count[eco] if eco != "plain" else -1)
            rels = pkg_non_yanked.get(pkey)
            if rels is None:
                rels = get_non_yanked(pkey)
            if not rels:
                continue

            adv_mask_p0 = adv_safe_mask.get(adv_id)
            if adv_mask_p0 is None:
                adv_mask_p0 = get_adv_mask(adv_id, pkey)
            fm_key = (dep_id, eco, pkg, adv_mask_p0)
            if failed_multi.get(fm_key) == msig:
                if eco != "plain":
                    seen_multi_skipped_ecos.add(eco)
                continue

            u_sig = dep_u_sig[(dep_id, eco)]
            if eco == "plain":
                dep_sh_sig: tuple[int, ...] = ()
            else:
                sh_cnt = shared_eco_count[eco]
                cached_sh = dep_sh_sig_cache.get((dep_id, eco))
                if cached_sh is not None and cached_sh[0] == sh_cnt:
                    dep_sh_sig = cached_sh[1]
                else:
                    dep_sh_sig = tuple(
                        shared_pkey_epoch.get((eco, p), 0) for p in dep_pkg_names[(dep_id, eco)]
                    )
                    dep_sh_sig_cache[(dep_id, eco)] = (sh_cnt, dep_sh_sig)
            sc_key = (
                eco,
                pkg,
                adv_mask_p0,
                dep_eco_sig[(dep_id, eco)],
                u_sig,
                dep_sh_sig,
            )
            cached_entry = solve_cache.get(sc_key)
            if cached_entry is not None:
                c_kind, c_val, c_cost = cached_entry
                if c_kind == "fail" and rem_slots <= c_cost:
                    failed_multi[fm_key] = msig
                    if eco != "plain":
                        seen_multi_skipped_ecos.add(eco)
                    continue
                if c_kind == "ok" and c_cost <= rem_slots:
                    sol = c_val
                else:
                    sol = _find_min_upgrade_set(
                        eco=eco,
                        p0=pkg,
                        dep_pkgs=dep_ecos[dep_id][eco],
                        u_map=plan_upgrades[dep_id],
                        get_non_yanked=get_non_yanked,
                        pkg_rel_keys=pkg_rel_keys,
                        get_range_mask=get_range_mask,
                        adv_mask_p0=adv_mask_p0,
                        remaining_slots=rem_slots,
                        shared_slots=shared_slots,
                        shared_slot_pkeys=shared_slot_pkeys,
                        base_inc=dep_base_inc[(dep_id, eco)],
                        rev_cand_sources=rev_cand_sources,
                        comp_cache=comp_cache,
                        dep_raw_env=get_dep_raw_env(dep_id, eco, rem_slots),
                        get_pkg_rel_meta=get_pkg_rel_meta,
                        shared_idx_mask=shared_idx_mask,
                        global_base_cache=global_base_cache,
                        global_stay_cache=global_stay_cache,
                        global_out_union=global_out_union,
                    )
                    if sol is None:
                        solve_cache[sc_key] = ("fail", None, rem_slots)
                    else:
                        sol_cost = (
                            len(sol)
                            if eco == "plain"
                            else sum(1 for up_p, (up_vk, _s, _r) in sol.items() if (eco, up_p, up_vk) not in shared_slots)
                        )
                        solve_cache[sc_key] = ("ok", sol, sol_cost)
            else:
                sol = _find_min_upgrade_set(
                    eco=eco,
                    p0=pkg,
                    dep_pkgs=dep_ecos[dep_id][eco],
                    u_map=plan_upgrades[dep_id],
                    get_non_yanked=get_non_yanked,
                    pkg_rel_keys=pkg_rel_keys,
                    get_range_mask=get_range_mask,
                    adv_mask_p0=adv_mask_p0,
                    remaining_slots=rem_slots,
                    shared_slots=shared_slots,
                    shared_slot_pkeys=shared_slot_pkeys,
                    base_inc=dep_base_inc[(dep_id, eco)],
                    rev_cand_sources=rev_cand_sources,
                    comp_cache=comp_cache,
                    dep_raw_env=get_dep_raw_env(dep_id, eco, rem_slots),
                    get_pkg_rel_meta=get_pkg_rel_meta,
                    shared_idx_mask=shared_idx_mask,
                    global_base_cache=global_base_cache,
                    global_stay_cache=global_stay_cache,
                    global_out_union=global_out_union,
                )
                if sol is None:
                    solve_cache[sc_key] = ("fail", None, rem_slots)
                else:
                    sol_cost = (
                        len(sol)
                        if eco == "plain"
                        else sum(1 for up_p, (up_vk, _s, _r) in sol.items() if (eco, up_p, up_vk) not in shared_slots)
                    )
                    solve_cache[sc_key] = ("ok", sol, sol_cost)
            if sol is not None:
                prev_eco_cnt = shared_eco_count.get(eco, 0)
                for up_pkg in sorted(sol.keys()):
                    vk, ver_str, parsed_reqs = sol[up_pkg]
                    commit_upgrade(dep_id, eco, up_pkg, vk, ver_str, parsed_reqs)
                added_any_multi = True
                dirty_single_deps.add(dep_id)
                new_shared = eco != "plain" and shared_eco_count[eco] > prev_eco_cnt
                if new_shared and used_slots == slots:
                    dirty_single_ecos.add(eco)
                if new_shared and eco in seen_multi_skipped_ecos:
                    need_restart = True
                    break
                continue
            failed_multi[fm_key] = msig
            if eco != "plain":
                seen_multi_skipped_ecos.add(eco)

        if need_restart or (added_any_multi and (dirty_single_deps or dirty_single_ecos)):
            continue
        if not added_any_multi:
            break

    return upgrades_out
