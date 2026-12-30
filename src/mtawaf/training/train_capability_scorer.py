"""Train Model B (depth-3 PureNumpyBooster) over Engine 4 online statistical BOLA features.

Simulates 8 generic multi-archetype API applications using live CapabilityTracker instances
(via _feature_hook for zero train/serve skew), splits train/val by *app instance* so validation
apps are completely unseen, calibrates threshold for minimal benign FPR, and saves the JSON bundle.
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from typing import Any

import numpy as np

from mtawaf.engines.capability import BOLA_FEATURE_NAMES, CapabilityTracker
from mtawaf.engines.crs_abuse import PureNumpyBooster
from mtawaf.normalizer import extract_bearer_principal
from mtawaf.schema import RequestEvent
from mtawaf.training.train_gbdt import _recall_at_fpr_numpy, _roc_auc_numpy


def _tok(rng: random.Random, kind: str, idx: int, app_seed: int) -> str:
    if kind == "int":
        return str(1000 + idx)
    if kind == "prefixed":
        return f"R{app_seed}-{100 + idx}"
    if kind == "uuid":
        h = hashlib.sha256(f"{app_seed}:uuid:{idx}:{rng.getrandbits(16)}".encode()).hexdigest()
        return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"
    return hashlib.sha256(f"{app_seed}:hex:{idx}".encode()).hexdigest()[:24]


def _jwt_principal(iss: str, sub: str) -> str:
    import base64

    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    jwt = f"{enc({'alg': 'RS256'})}.{enc({'iss': iss, 'sub': sub})}.sig"
    return extract_bearer_principal({"Authorization": f"Bearer {jwt}"}) or ""


def _simulate_app(app_idx: int, rng: random.Random) -> tuple[list[tuple[float, ...]], list[int], list[str]]:
    """Simulate one synthetic app across 8 generic protocol archetypes and record feature rows."""
    x_rows: list[tuple[float, ...]] = []
    y_rows: list[int] = []
    tags: list[str] = []

    current_label: list[int] = [0]
    current_tag: list[str] = ["none"]

    def _hook(feats: tuple[float, ...], _meta: dict[str, Any]) -> None:
        x_rows.append(feats)
        y_rows.append(current_label[0])
        tags.append(current_tag[0])

    ct = CapabilityTracker({"scorer": "bayesian", "bola_posterior_threshold": 0.48})
    ct._feature_hook = _hook

    t = 1_740_000_000.0 + app_idx * 10_000.0
    host = f"app-{app_idx}.sim.local"
    nouns = ("alpha", "beta", "gamma", "delta", "node", "entry", "item", "unit", "slot", "doc", "proj", "rec")
    p_noun = rng.choice(nouns[:6])
    c_noun = rng.choice(nouns[6:])
    id_kind = rng.choice(("int", "prefixed", "uuid", "hex"))
    n_users = rng.randint(6, 12)
    users = [f"u{app_idx}_{i}" for i in range(n_users)]
    ips = [f"198.51.{(app_idx % 200) + 1}.{10 + i}" for i in range(n_users)]

    def step(
        ev: RequestEvent,
        label: int,
        tag: str,
        *,
        resp_headers: dict[str, str] | None = None,
        resp_body: str = "",
        ct_type: str = "application/json",
    ) -> None:
        current_label[0] = label
        current_tag[0] = tag
        ct.score_request(ev)
        ct.observe_response(ev, response_headers=resp_headers, response_body=resp_body, content_type=ct_type)

    # Archetype 1: Flat private collection -> item + BOLA reads/writes
    user_objs: dict[str, list[str]] = {}
    for i, u in enumerate(users):
        t += 0.2
        objs = [_tok(rng, id_kind, i * 10 + j, app_idx * 31) for j in range(3)]
        user_objs[u] = objs
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="GET", host=host, path=f"/api/{p_noun}", actor_id=u, status=200),
            0,
            "arch1_list",
            resp_headers={"cache-control": "private, no-store"},
            resp_body=json.dumps({"rows": [{"k": o, "count": 12 + (i % 5), "code": 19} for o in objs]}),
        )
        # User accesses own 2 objects -> confirms flow edge
        for o in objs[:2]:
            t += 0.1
            step(
                RequestEvent(ts=t, client_ip=ips[i], method="GET", host=host, path=f"/api/{p_noun}/{o}", actor_id=u, status=200),
                0,
                "arch1_own",
                resp_headers={"cache-control": "private, no-store"},
            )
        # Some users also legitimately create via POST 201 -> Location
        if i % 2 == 0:
            new_o = _tok(rng, id_kind, 500 + i, app_idx * 31)
            user_objs[u].append(new_o)
            t += 0.1
            step(
                RequestEvent(ts=t, client_ip=ips[i], method="POST", host=host, path=f"/api/{p_noun}", actor_id=u, status=201),
                0,
                "arch1_create",
                resp_headers={"location": f"/api/{p_noun}/{new_o}", "cache-control": "private"},
            )
            t += 0.1
            step(
                RequestEvent(ts=t, client_ip=ips[i], method="GET", host=host, path=f"/api/{p_noun}/{new_o}", actor_id=u, status=200),
                0,
                "arch1_created_own",
                resp_headers={"cache-control": "private"},
            )

    # Cross-owner BOLA attacks on Archetype 1 (read & write)
    for atk_i in range(min(4, n_users - 1)):
        victim_u = users[atk_i]
        att_u = users[(atk_i + 1) % n_users]
        att_ip = ips[(atk_i + 1) % n_users]
        for o in user_objs[victim_u][:2]:
            t += 0.1
            m = rng.choice(("GET", "PUT", "DELETE", "PATCH"))
            step(
                RequestEvent(ts=t, client_ip=att_ip, method=m, host=host, path=f"/api/{p_noun}/{o}", actor_id=att_u, status=200),
                1,
                f"arch1_bola_{m}",
            )

    # Archetype 2: Shared parent container -> private leaf (/g/{g}/r/{r})
    shared_groups = [str(10 + (g % 3)) for g in range(3)]
    leaf_owner_map: list[tuple[str, str, str, str]] = []
    for i, u in enumerate(users):
        grp = shared_groups[i % len(shared_groups)]
        leaf_id = _tok(rng, rng.choice(("int", "hex", "uuid")), 900 + i, app_idx * 47)
        leaf_owner_map.append((u, ips[i], grp, leaf_id))
        t += 0.1
        # User creates leaf inside shared group (returns metadata scalars matching grp too!)
        step(
            RequestEvent(
                ts=t,
                client_ip=ips[i],
                method="POST",
                host=host,
                path=f"/v1/{p_noun}/{grp}/{c_noun}/{leaf_id}",
                actor_id=u,
                status=201,
            ),
            0,
            "arch2_create_in_shared_parent",
            resp_body=json.dumps({"grp": int(grp), "total": 82, "code": 19}),
        )
        t += 0.1
        step(
            RequestEvent(
                ts=t,
                client_ip=ips[i],
                method="GET",
                host=host,
                path=f"/v1/{p_noun}/{grp}/{c_noun}/{leaf_id}",
                actor_id=u,
                status=200,
            ),
            0,
            "arch2_own_leaf",
        )
    # Cross-user access in same shared parent to OTHER user's leaf
    for k in range(min(4, len(leaf_owner_map) - 1)):
        vu, _vip, grp, vleaf = leaf_owner_map[k]
        au, aip, _, _ = leaf_owner_map[k + 1]
        if au != vu:
            t += 0.1
            step(
                RequestEvent(
                    ts=t,
                    client_ip=aip,
                    method=rng.choice(("GET", "PUT", "DELETE")),
                    host=host,
                    path=f"/v1/{p_noun}/{grp}/{c_noun}/{vleaf}",
                    actor_id=au,
                    status=200,
                ),
                1,
                "arch2_bola_leaf",
            )

    # Archetype 3: Private parent -> shared ordinal child (/u/{u}/slot/{1..4})
    rev_users: list[tuple[str, str, str]] = []
    for i, u in enumerate(users):
        pid = _tok(rng, rng.choice(("int", "uuid", "prefixed")), 1400 + i, app_idx * 53)
        rev_users.append((u, ips[i], pid))
        t += 0.1
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="POST", host=host, path=f"/owner/{pid}", actor_id=u, status=201),
            0,
            "arch3_own_parent_create",
            resp_headers={"cache-control": "private"},
        )
        for slot_idx in (1, 2, 3, 4):
            t += 0.05
            step(
                RequestEvent(
                    ts=t,
                    client_ip=ips[i],
                    method="GET",
                    host=host,
                    path=f"/owner/{pid}/tab/{slot_idx}",
                    actor_id=u,
                    status=200,
                ),
                0,
                "arch3_own_shared_child",
                resp_headers={"cache-control": "private"},
            )
    # Cross-user theft of private parent via child URL
    for k in range(min(4, len(rev_users) - 1)):
        _vu, _vip, vpid = rev_users[k]
        au, aip, _ = rev_users[k + 1]
        t += 0.1
        step(
            RequestEvent(
                ts=t,
                client_ip=aip,
                method=rng.choice(("GET", "PATCH")),
                host=host,
                path=f"/owner/{vpid}/tab/{rng.randint(1, 3)}",
                actor_id=au,
                status=200,
            ),
            1,
            "arch3_bola_parent",
        )

    # Archetype 4: Public catalog & static assets with query cache-busters
    for i in range(6):
        u = users[i % n_users]
        ip = ips[i % n_users]
        t += 0.05
        step(
            RequestEvent(
                ts=t,
                client_ip=ip,
                method="GET",
                host=host,
                path=f"/catalog/{200 + i}",
                actor_id=u,
                status=200,
            ),
            0,
            "arch4_public_catalog",
            resp_headers={"cache-control": "public, max-age=3600"},
        )
        t += 0.05
        step(
            RequestEvent(
                ts=t,
                client_ip=ip,
                method="GET",
                host=host,
                path="/static/app.css",
                query=f"v={10 + (i % 2)}",
                actor_id=u,
                status=200,
            ),
            0,
            "arch4_static_cb",
        )

    # Archetype 5: Unrelated JSON metadata scalar collisions (19, 82, 12, 200)
    for i in range(6):
        u = users[i % n_users]
        ip = ips[i % n_users]
        scalar = str(rng.choice((12, 19, 24, 82)))
        t += 0.1
        step(
            RequestEvent(
                ts=t,
                client_ip=ip,
                method="GET",
                host=host,
                path=f"/meta/{scalar}/summary",
                actor_id=u,
                status=200,
            ),
            0,
            "arch5_scalar_collision",
            resp_body=json.dumps({"total": int(scalar), "limit": 20, "version": 12}),
        )

    # Archetype 6: Rotating opaque ?token= connector (same IP+JA4 -> benign) vs external attacker (BOLA)
    conn_ip = f"203.0.113.{10 + (app_idx % 200)}"
    conn_ja4 = f"t13d_conn_{app_idx}"
    rot_obj = _tok(rng, "hex", 2000, app_idx * 71)
    for r_i in range(4):
        raw_t = f"{10000000 + app_idx * 100 + r_i}-{9876543210 + r_i}-en"
        bp = extract_bearer_principal({}, f"token={raw_t}")
        t += 0.5
        step(
            RequestEvent(
                ts=t,
                client_ip=conn_ip,
                tls_ja4=conn_ja4,
                method="GET" if r_i > 0 else "POST",
                host=host,
                path=f"/svc/{p_noun}/{19}/{c_noun}/{rot_obj}",
                query=f"token={raw_t}",
                bearer_principal=bp,
                status=200 if r_i > 0 else 201,
            ),
            0,
            "arch6_rotating_opaque_benign",
            resp_body=json.dumps({"dept": 19, "count": 82, "id": rot_obj}),
        )
    # External attacker IP attempts to read/write rot_obj using another opaque token
    ext_tok = f"99999999-{app_idx}-evil-token-999"
    ext_bp = extract_bearer_principal({}, f"token={ext_tok}")
    t += 0.5
    step(
        RequestEvent(
            ts=t,
            client_ip=f"192.0.2.{50 + (app_idx % 180)}",
            tls_ja4="t13d_att",
            method=rng.choice(("GET", "PUT")),
            host=host,
            path=f"/svc/{p_noun}/{19}/{c_noun}/{rot_obj}",
            query=f"token={ext_tok}",
            bearer_principal=ext_bp,
            status=200,
        ),
        1,
        "arch6_rotating_opaque_ext_bola",
    )

    # Archetype 7: Shared NAT (same IP + same JA4) with distinct JWT principals
    nat_ip = f"198.18.0.{1 + (app_idx % 200)}"
    nat_ja4 = f"t13d_nat_{app_idx}"
    iss = f"https://idp-{app_idx}.sim.local"
    jwt_a = _jwt_principal(iss, f"emp-a-{app_idx}")
    jwt_b = _jwt_principal(iss, f"emp-b-{app_idx}")
    nat_oid_a = _tok(rng, "uuid", 3001, app_idx * 97)
    nat_oid_b = _tok(rng, "uuid", 3002, app_idx * 97)
    t += 0.2
    step(
        RequestEvent(
            ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="POST", host=host,
            path=f"/hr/{c_noun}/{nat_oid_a}", bearer_principal=jwt_a, status=201,
        ),
        0,
        "arch7_nat_jwt_a_create",
        resp_headers={"cache-control": "private"},
    )
    t += 0.2
    step(
        RequestEvent(
            ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="POST", host=host,
            path=f"/hr/{c_noun}/{nat_oid_b}", bearer_principal=jwt_b, status=201,
        ),
        0,
        "arch7_nat_jwt_b_create",
        resp_headers={"cache-control": "private"},
    )
    t += 0.2
    step(
        RequestEvent(
            ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="GET", host=host,
            path=f"/hr/{c_noun}/{nat_oid_a}", bearer_principal=jwt_a, status=200,
        ),
        0,
        "arch7_nat_jwt_a_own",
        resp_headers={"cache-control": "private"},
    )
    t += 0.2
    step(
        RequestEvent(
            ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method=rng.choice(("GET", "DELETE")), host=host,
            path=f"/hr/{c_noun}/{nat_oid_a}", bearer_principal=jwt_b, status=200,
        ),
        1,
        "arch7_nat_jwt_bola",
        resp_headers={"cache-control": "private"},
    )

    # Archetype 8: Cold-start high-entropy capability theft vs cold-start low-entropy scalar collision
    cs_host = f"cold-{app_idx}.sim.local"
    cs_tok = _tok(rng, rng.choice(("uuid", "hex")), 4001, app_idx * 101)
    t += 0.2
    step(
        RequestEvent(ts=t, client_ip=ips[0], method="GET", host=cs_host, path="/init", actor_id=users[0], status=200),
        0,
        "arch8_cs_emit",
        resp_body=json.dumps({"ref": cs_tok, "num": 42}),
    )
    t += 0.2
    step(
        RequestEvent(ts=t, client_ip=ips[1], method="GET", host=cs_host, path="/meta/42/info", actor_id=users[1], status=200),
        0,
        "arch8_cs_scalar_fp",
    )
    t += 0.2
    step(
        RequestEvent(
            ts=t, client_ip=ips[1], method=rng.choice(("PUT", "DELETE")), host=cs_host,
            path=f"/items/{cs_tok}", actor_id=users[1], status=200,
        ),
        1,
        "arch8_cs_entropy_write_theft",
    )

    # Archetype 9 (hard negatives): Cold-start shared UUID/hex read (NO Cache-Control header)
    # + mixed multi-tenant team sharing (50% shared, 50% exclusive)
    sh_host = f"shared-uuid-{app_idx}.sim.local"
    sh_uuid = _tok(rng, rng.choice(("uuid", "hex")), 4501, app_idx * 109)
    t += 0.2
    step(
        RequestEvent(ts=t, client_ip=ips[0], method="GET", host=sh_host, path="/feed", actor_id=users[0], status=200),
        0,
        "arch9_shared_uuid_emit",
        resp_body=json.dumps({"item": sh_uuid}),
    )
    t += 0.2
    step(
        RequestEvent(ts=t, client_ip=ips[1], method="GET", host=sh_host, path=f"/feed/{sh_uuid}", actor_id=users[1], status=200),
        0,
        "arch9_cold_shared_uuid_get_benign",
    )
    # Mixed multi-tenant: 3 teammates share 3 items, while another team creates exclusive items
    mt_host = f"mt-{app_idx}.sim.local"
    for ti in range(3):
        for item_i in range(3):
            t += 0.05
            step(
                RequestEvent(ts=t, client_ip=ips[ti], method="GET", host=mt_host,
                             path=f"/ws/10/entries/{6000 + item_i}", actor_id=users[ti], status=200),
                0,
                "arch9_mt_shared_read",
                resp_headers={"cache-control": "private"},
            )
    for item_j in range(2):
        eid = _tok(rng, rng.choice(("int", "hex")), 6500 + item_j, app_idx * 113)
        t += 0.05
        step(
            RequestEvent(ts=t, client_ip=ips[4], method="POST", host=mt_host,
                         path=f"/ws/20/entries/{eid}", actor_id=users[4], status=201),
            0,
            "arch9_mt_exclusive_create",
            resp_headers={"cache-control": "private"},
        )
        t += 0.05
        step(
            RequestEvent(ts=t, client_ip=ips[5 % n_users], method=rng.choice(("GET", "PATCH")), host=mt_host,
                         path=f"/ws/20/entries/{eid}", actor_id=users[5 % n_users], status=200),
            1,
            "arch9_mt_cross_tenant_bola",
            resp_headers={"cache-control": "private"},
        )

    return x_rows, y_rows, tags


def train_capability_gbdt(
    *,
    n_apps: int = 120,
    seed: int = 20261229,
    out_path: str | Path = "src/mtawaf/engines/capability_gbdt_v1.json",
) -> dict[str, Any]:
    rng = random.Random(seed)
    x_tr, y_tr = [], []
    x_va, y_va = [], []
    split_app = int(n_apps * 0.75)

    for app_idx in range(n_apps):
        xr, yr, _ = _simulate_app(app_idx, rng)
        if app_idx < split_app:
            x_tr.extend(xr)
            y_tr.extend(yr)
        else:
            x_va.extend(xr)
            y_va.extend(yr)

    x_train = np.asarray(x_tr, dtype=np.float64)
    y_train = np.asarray(y_tr, dtype=np.float64)
    x_val = np.asarray(x_va, dtype=np.float64)
    y_val = np.asarray(y_va, dtype=np.float64)

    # Also inject synthetic cold-start/borderline hard-negative & hard-positive corner cases
    rng_np = np.random.default_rng(seed + 1)
    # Hard negatives: shared slots with direct/unconfirmed owner signals
    n_hn = 250
    hn = np.column_stack([
        rng_np.uniform(0.7, 1.0, n_hn),   # f0 principal_stability
        rng_np.choice([0.0, 1.0], n_hn, p=[0.4, 0.6]),  # f1 direct_excl
        rng_np.uniform(0.0, 0.5, n_hn),   # f2 confirmed_issuer
        rng_np.uniform(0.0, 0.9, n_hn),   # f3 unconfirmed_uniq
        rng_np.uniform(0.02, 0.35, n_hn), # f4 low excl_post (shared!)
        rng_np.uniform(0.45, 1.0, n_hn),  # f5 high shared_rate
        rng_np.uniform(0.02, 0.4, n_hn),  # f6 low diversity
        rng_np.uniform(0.2, 0.9, n_hn),   # f7 leaf_ratio
        rng_np.uniform(0.0, 0.45, n_hn),  # f8 low privacy
        rng_np.uniform(0.05, 0.9, n_hn),  # f9 surprisal
        rng_np.choice([0.0, 0.25, 1.0], n_hn),  # f10 write
        rng_np.uniform(0.0, 0.2, n_hn),   # f11 prior errs
    ])
    x_train = np.vstack([x_train, hn])
    y_train = np.concatenate([y_train, np.zeros(n_hn, dtype=np.float64)])

    booster = PureNumpyBooster(n_estimators=85, learning_rate=0.12, max_depth=3, min_leaf=14, l2_reg=3.5)
    booster.fit(x_train, y_train)

    p_val = booster.predict_proba(x_val)
    auc = _roc_auc_numpy(y_val, p_val)
    rec_05 = _recall_at_fpr_numpy(y_val, p_val, 0.005)
    rec_01 = _recall_at_fpr_numpy(y_val, p_val, 0.001)

    # Calibrate threshold centered in the safe margin (prefer FPR==0, default midpoint around 0.50)
    best_thr = 0.50
    best_score = -1.0
    pos_mask = y_val >= 0.5
    neg_mask = ~pos_mask
    for thr in np.linspace(0.35, 0.80, 46):
        preds = p_val >= thr
        fpr = float(preds[neg_mask].mean()) if neg_mask.any() else 0.0
        tpr = float(preds[pos_mask].mean()) if pos_mask.any() else 0.0
        if fpr <= 0.005:
            # Tiny preference for threshold near 0.50 on exact ties for maximum margin
            score = tpr - 20.0 * fpr - 0.01 * abs(float(thr) - 0.50)
            if score > best_score:
                best_score = score
                best_thr = float(thr)

    preds_final = p_val >= best_thr
    val_fpr = float(preds_final[neg_mask].mean()) if neg_mask.any() else 0.0
    val_tpr = float(preds_final[pos_mask].mean()) if pos_mask.any() else 0.0

    # Feature split frequencies
    feat_counts = {name: 0 for name in BOLA_FEATURE_NAMES}
    for tree in booster.trees:
        for j, _t, _l, _r in tree:
            if j >= 0:
                feat_counts[BOLA_FEATURE_NAMES[j]] += 1

    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    booster.save(out_p)
    # Attach metadata cleanly into JSON
    meta = json.loads(out_p.read_text(encoding="utf-8"))
    meta["schema_version"] = "mtawaf.capability_gbdt.v1"
    meta["feature_names"] = list(BOLA_FEATURE_NAMES)
    meta["recommended_threshold"] = round(best_thr, 4)
    meta["val_auc"] = round(auc, 6)
    meta["val_tpr"] = round(val_tpr, 6)
    meta["val_fpr"] = round(val_fpr, 6)
    meta["n_train_rows"] = int(len(y_train))
    meta["n_val_rows"] = int(len(y_val))
    meta["n_train_pos"] = int(y_train.sum())
    meta["n_val_pos"] = int(y_val.sum())
    meta["feature_splits"] = feat_counts
    out_p.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    return {
        "out_path": str(out_p),
        "n_train": int(len(y_train)),
        "n_val": int(len(y_val)),
        "n_train_pos": int(y_train.sum()),
        "n_val_pos": int(y_val.sum()),
        "val_auc": auc,
        "val_tpr": val_tpr,
        "val_fpr": val_fpr,
        "val_rec_at_0_5pct_fpr": rec_05,
        "val_rec_at_0_1pct_fpr": rec_01,
        "recommended_threshold": best_thr,
        "feature_splits": feat_counts,
    }


if __name__ == "__main__":
    rep = train_capability_gbdt(out_path=Path(__file__).resolve().parent.parent / "engines" / "capability_gbdt_v1.json")
    print(json.dumps(rep, indent=2))
