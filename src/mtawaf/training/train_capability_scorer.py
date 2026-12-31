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
from mtawaf.engines.gbdt import PureNumpyBooster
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

    # Archetype 10: GraphQL Relay/Cursor & nested node flow -> REST detail (own vs cross-user theft)
    gql_host = f"gql-{app_idx}.sim.local"
    gql_nodes: list[tuple[str, str, str]] = []
    for i in range(min(4, n_users)):
        nid = _tok(rng, rng.choice(("uuid", "prefixed", "hex")), 7000 + i, app_idx * 127)
        cursor = hashlib.sha256(f"{app_idx}:cur:{i}".encode()).hexdigest()[:20]
        gql_nodes.append((users[i], ips[i], nid))
        t += 0.1
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="POST", host=gql_host, path="/graphql", actor_id=users[i], status=200),
            0,
            "arch10_gql_emit",
            resp_headers={"cache-control": "private, no-store"},
            resp_body=json.dumps({"data": {"viewer": {"edges": [{"cursor": cursor, "node": {"id": nid, "kind": c_noun}}]}}}),
        )
        t += 0.1
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="GET", host=gql_host, path=f"/api/nodes/{nid}", actor_id=users[i], status=200),
            0,
            "arch10_gql_own_node",
            resp_headers={"cache-control": "private"},
        )
    if len(gql_nodes) >= 2:
        _vu, _vip, vnid = gql_nodes[0]
        au, aip, _ = gql_nodes[1]
        t += 0.1
        step(
            RequestEvent(ts=t, client_ip=aip, method=rng.choice(("GET", "DELETE", "PATCH")), host=gql_host,
                         path=f"/api/nodes/{vnid}", actor_id=au, status=200),
            1,
            "arch10_gql_cross_owner_bola",
            resp_headers={"cache-control": "private"},
        )

    # Archetype 11: Batch / multi-ID query & sub-resource action
    bat_host = f"batch-{app_idx}.sim.local"
    bat_ids_a = [_tok(rng, id_kind, 7500 + j, app_idx * 131) for j in range(3)]
    bat_ids_b = [_tok(rng, id_kind, 7600 + j, app_idx * 131) for j in range(2)]
    t += 0.1
    step(
        RequestEvent(ts=t, client_ip=ips[0], method="GET", host=bat_host, path="/api/orders", actor_id=users[0], status=200),
        0,
        "arch11_batch_list_a",
        resp_headers={"cache-control": "private"},
        resp_body=json.dumps({"items": [{"id": x} for x in bat_ids_a]}),
    )
    t += 0.1
    step(
        RequestEvent(ts=t, client_ip=ips[0], method="GET", host=bat_host, path="/api/orders",
                     query="&".join(f"id={x}" for x in bat_ids_a[:2]), actor_id=users[0], status=200),
        0,
        "arch11_batch_own_multi_id",
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    step(
        RequestEvent(ts=t, client_ip=ips[0], method="POST", host=bat_host,
                     path=f"/api/orders/{bat_ids_a[0]}/cancel", actor_id=users[0], status=200),
        0,
        "arch11_batch_own_action",
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    step(
        RequestEvent(ts=t, client_ip=ips[1], method="GET", host=bat_host, path="/api/orders",
                     query=f"id={bat_ids_b[0]}&id={bat_ids_a[0]}", actor_id=users[1], status=200),
        1,
        "arch11_batch_mixed_bola",
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    step(
        RequestEvent(ts=t, client_ip=ips[1], method="POST", host=bat_host,
                     path=f"/api/orders/{bat_ids_a[0]}/cancel", actor_id=users[1], status=200),
        1,
        "arch11_batch_action_bola",
        resp_headers={"cache-control": "private"},
    )

    # Archetype 12 (Hard negative): Single-principal automated CI/SDK CRUD lifecycle with self-404s
    ci_host = f"ci-{app_idx}.sim.local"
    ci_ip = f"198.51.200.{1 + (app_idx % 200)}"
    ci_id = f"ci{app_idx % 999:03d}{rng.randint(100000, 999999)}"
    for st_code, meth in ((404, "GET"), (200, "PUT"), (200, "GET"), (200, "DELETE"), (404, "GET")):
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ci_ip, method=meth, host=ci_host,
                         path=f"/depts/1/records/{ci_id}", actor_id=f"ci_bot_{app_idx}", status=st_code),
            0,
            "arch12_ci_crud_lifecycle_benign",
        )

    # Archetype 13: Low-and-slow cross-department horizontal BOLA
    dep_host = f"depts-{app_idx}.sim.local"
    dept_objs: list[tuple[str, str, str, str]] = []
    for i in range(min(4, n_users)):
        d_id = str(1 + i)
        r_id = f"pt{rng.randint(100000, 999999)}"
        dept_objs.append((users[i], ips[i], d_id, r_id))
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="POST", host=dep_host,
                         path=f"/depts/{d_id}/records/{r_id}", actor_id=users[i], status=201),
            0,
            "arch13_dept_create",
            resp_headers={"cache-control": "private, no-store"},
        )
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ips[i], method="GET", host=dep_host,
                         path=f"/depts/{d_id}/records/{r_id}", actor_id=users[i], status=200),
            0,
            "arch13_dept_own",
            resp_headers={"cache-control": "private, no-store"},
        )
    for k in range(min(3, len(dept_objs) - 1)):
        _vu, _vip, vd, vr = dept_objs[k]
        au, aip, _, _ = dept_objs[-1]
        if au != _vu:
            t += 12.0  # low-and-slow
            step(
                RequestEvent(ts=t, client_ip=aip, method=rng.choice(("GET", "PUT")), host=dep_host,
                             path=f"/depts/{vd}/records/{vr}", actor_id=au, status=200),
                1,
                "arch13_low_slow_cross_dept_bola",
                resp_headers={"cache-control": "private, no-store"},
            )

    # Archetype 14: Collaborative multi-user team inside shared department saving child forms on shared records
    # vs cross-department / external attacker trying to mutate those same records.
    collab_host = f"collab-{app_idx}.sim.local"
    shared_dept = str(200 + (app_idx % 50))
    other_dept = str(500 + (app_idx % 50))
    team_users = users[: min(3, n_users)]
    shared_recs = [_tok(rng, rng.choice(("int", "prefixed", "hex")), 8100 + j, app_idx * 139) for j in range(3)]
    # Team members establish membership in shared_dept and save child forms on shared records
    for rec_id in shared_recs:
        # First team member views/creates record and saves initial form
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ips[0], method="GET", host=collab_host,
                         path=f"/app/units/{shared_dept}/records/{rec_id}", actor_id=team_users[0], status=200),
            0,
            "arch14_team_member0_view",
            resp_body=json.dumps({"unit": int(shared_dept), "record": rec_id}),
        )
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ips[0], method="POST", host=collab_host,
                         path=f"/app/units/{shared_dept}/records/{rec_id}/forms", query="autosubmit=true",
                         actor_id=team_users[0], status=201),
            0,
            "arch14_team_member0_form_post",
        )
    # Teammates 1 & 2 first touch their own record in shared_dept, then collaborate on shared_recs via sub-collection POST
    for ti_idx, tu in enumerate(team_users[1:], start=1):
        own_rec = _tok(rng, "hex", 8300 + ti_idx, app_idx * 139)
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=ips[ti_idx], method="POST", host=collab_host,
                         path=f"/app/units/{shared_dept}/records/{own_rec}/forms", query="autosubmit=true",
                         actor_id=tu, status=201),
            0,
            "arch14_teammate_init_unit",
        )
        for rec_id in shared_recs[:2]:
            t += 0.2
            step(
                RequestEvent(ts=t, client_ip=ips[ti_idx], method="POST", host=collab_host,
                             path=f"/app/units/{shared_dept}/records/{rec_id}/forms", query="autosubmit=true",
                             actor_id=tu, status=201),
                0,
                "arch14_teammate_collab_subpost_benign",
            )
    # Outsider from other_dept attempts terminal PUT/DELETE or unauthorized subpost on shared_recs[2] (still single-owner!)
    outsider_u = users[-1]
    outsider_ip = ips[-1]
    if outsider_u not in team_users:
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=outsider_ip, method="POST", host=collab_host,
                         path=f"/app/units/{other_dept}/records/out999/forms", actor_id=outsider_u, status=201),
            0,
            "arch14_outsider_own_dept",
        )
        t += 0.2
        step(
            RequestEvent(ts=t, client_ip=outsider_ip, method=rng.choice(("PUT", "DELETE", "POST")), host=collab_host,
                         path=f"/app/units/{shared_dept}/records/{shared_recs[2]}", actor_id=outsider_u, status=200),
            1,
            "arch14_outsider_cross_unit_bola",
        )

    return x_rows, y_rows, tags


def _simulate_chunk(args: tuple[int, int, int]) -> tuple[list[tuple[float, ...]], list[int]]:
    start_idx, end_idx, base_seed = args
    x_all: list[tuple[float, ...]] = []
    y_all: list[int] = []
    for idx in range(start_idx, end_idx):
        xr, yr, _ = _simulate_app(idx, random.Random(base_seed + idx * 17))
        x_all.extend(xr)
        y_all.extend(yr)
    return x_all, y_all


def _distill_with_gpu_teachers(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    seed: int,
) -> tuple[np.ndarray, float]:
    """Train a 3-seed PyTorch MLP ensemble on CUDA and return (p_teacher_train, teacher_val_auc)."""
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    class BolaTeacherMLP(nn.Module):
        def __init__(self, in_dim: int = 12) -> None:
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(in_dim, 128),
                nn.LayerNorm(128),
                nn.SiLU(),
                nn.Dropout(0.10),
                nn.Linear(128, 128),
                nn.LayerNorm(128),
                nn.SiLU(),
                nn.Dropout(0.10),
                nn.Linear(128, 64),
                nn.SiLU(),
                nn.Linear(64, 1),
            )

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            return self.net(x).squeeze(-1)

    xt = torch.from_numpy(x_train.astype(np.float32))
    yt = torch.from_numpy(y_train.astype(np.float32))
    xv = torch.from_numpy(x_val.astype(np.float32)).to(device)
    ds = TensorDataset(xt, yt)
    loader = DataLoader(ds, batch_size=2048, shuffle=True)

    p_tr_sum = np.zeros(len(y_train), dtype=np.float64)
    p_va_sum = np.zeros(len(y_val), dtype=np.float64)
    n_teachers = 3
    for ti in range(n_teachers):
        torch.manual_seed(seed + ti * 101)
        model = BolaTeacherMLP(x_train.shape[1]).to(device)
        opt = torch.optim.AdamW(model.parameters(), lr=3e-3, weight_decay=1e-4)
        sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=18)
        criterion = nn.BCEWithLogitsLoss()
        for _ep in range(18):
            model.train()
            for bx, by in loader:
                bx, by = bx.to(device), by.to(device)
                opt.zero_grad(set_to_none=True)
                loss = criterion(model(bx), by)
                loss.backward()
                opt.step()
            sched.step()
        model.eval()
        with torch.no_grad():
            va_p = torch.sigmoid(model(xv)).cpu().numpy().astype(np.float64)
            tr_ps = []
            for s in range(0, len(xt), 8192):
                tr_ps.append(torch.sigmoid(model(xt[s : s + 8192].to(device))).cpu().numpy().astype(np.float64))
            tr_p = np.concatenate(tr_ps)
        p_tr_sum += tr_p
        p_va_sum += va_p
        print(f"  [BOLA teacher {ti+1}/{n_teachers}] val_auc={_roc_auc_numpy(y_val, va_p):.6f}", flush=True)

    p_tr = p_tr_sum / n_teachers
    p_va = p_va_sum / n_teachers
    t_auc = _roc_auc_numpy(y_val, p_va)
    print(f"  [BOLA ensemble] val_auc={t_auc:.6f}", flush=True)
    return p_tr, t_auc


def train_capability_gbdt(
    *,
    n_apps: int = 120,
    seed: int = 20261229,
    out_path: str | Path = "src/mtawaf/engines/capability_gbdt_v2.json",
    use_gpu: bool = False,
    workers: int = 1,
    n_estimators: int = 140,
    max_depth: int = 4,
    schema_version: str = "mtawaf.capability_gbdt.v2",
) -> dict[str, Any]:
    from concurrent.futures import ProcessPoolExecutor

    x_tr: list[tuple[float, ...]] = []
    y_tr: list[int] = []
    x_va: list[tuple[float, ...]] = []
    y_va: list[int] = []
    split_app = int(n_apps * 0.75)

    if workers > 1 and n_apps >= 100:
        chunk_sz = max(25, (n_apps + workers - 1) // workers)
        ranges = []
        for s in range(0, n_apps, chunk_sz):
            e = min(n_apps, s + chunk_sz)
            if s < split_app < e:
                ranges.append((s, split_app, seed))
                ranges.append((split_app, e, seed))
            else:
                ranges.append((s, e, seed))
        print(f"Simulating {n_apps} API topologies across {workers} workers ({len(ranges)} chunks)...", flush=True)
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for (s, e, _), (xr, yr) in zip(ranges, ex.map(_simulate_chunk, ranges)):
                if e <= split_app:
                    x_tr.extend(xr)
                    y_tr.extend(yr)
                else:
                    x_va.extend(xr)
                    y_va.extend(yr)
    else:
        for app_idx in range(n_apps):
            xr, yr, _ = _simulate_app(app_idx, random.Random(seed + app_idx * 17))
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

    # Also inject synthetic cold-start/borderline hard-negative corner cases
    rng_np = np.random.default_rng(seed + 1)
    n_hn = max(250, n_apps // 2)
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
    print(f"Dataset ready: train={len(y_train)} (pos={int(y_train.sum())}), val={len(y_val)} (pos={int(y_val.sum())})", flush=True)

    teacher_val_auc: float | None = None
    y_fit = y_train
    if use_gpu:
        p_t, teacher_val_auc = _distill_with_gpu_teachers(x_train, y_train, x_val, y_val, seed)
        y_fit = 0.70 * y_train + 0.30 * p_t

    booster = PureNumpyBooster(n_estimators=n_estimators, learning_rate=0.09, max_depth=max_depth, min_leaf=20, l2_reg=4.0)
    booster.fit(x_train, y_fit)

    p_val = booster.predict_proba(x_val)
    auc = _roc_auc_numpy(y_val, p_val)
    rec_05 = _recall_at_fpr_numpy(y_val, p_val, 0.005)
    rec_01 = _recall_at_fpr_numpy(y_val, p_val, 0.001)

    # Calibrate threshold centered in safe margin (target FPR <= 0.002)
    best_thr = 0.50
    best_score = -1.0
    pos_mask = y_val >= 0.5
    neg_mask = ~pos_mask
    for thr in np.linspace(0.30, 0.85, 56):
        preds = p_val >= thr
        fpr = float(preds[neg_mask].mean()) if neg_mask.any() else 0.0
        tpr = float(preds[pos_mask].mean()) if pos_mask.any() else 0.0
        if fpr <= 0.002:
            score = tpr - 25.0 * fpr - 0.01 * abs(float(thr) - 0.50)
            if score > best_score:
                best_score = score
                best_thr = float(thr)

    preds_final = p_val >= best_thr
    val_fpr = float(preds_final[neg_mask].mean()) if neg_mask.any() else 0.0
    val_tpr = float(preds_final[pos_mask].mean()) if pos_mask.any() else 0.0

    feat_counts = {name: 0 for name in BOLA_FEATURE_NAMES}
    for tree in booster.trees:
        for j, _t, _l, _r in tree:
            if j >= 0:
                feat_counts[BOLA_FEATURE_NAMES[j]] += 1

    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    booster.save(out_p)
    meta = json.loads(out_p.read_text(encoding="utf-8"))
    meta["schema_version"] = schema_version
    meta["feature_names"] = list(BOLA_FEATURE_NAMES)
    meta["n_apps"] = int(n_apps)
    meta["recommended_threshold"] = round(best_thr, 4)
    meta["val_auc"] = round(auc, 6)
    meta["teacher_val_auc"] = round(teacher_val_auc, 6) if teacher_val_auc is not None else None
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
        "n_apps": int(n_apps),
        "n_train": int(len(y_train)),
        "n_val": int(len(y_val)),
        "n_train_pos": int(y_train.sum()),
        "n_val_pos": int(y_val.sum()),
        "teacher_val_auc": teacher_val_auc,
        "val_auc": auc,
        "val_tpr": val_tpr,
        "val_fpr": val_fpr,
        "val_rec_at_0_5pct_fpr": rec_05,
        "val_rec_at_0_1pct_fpr": rec_01,
        "recommended_threshold": best_thr,
        "feature_splits": feat_counts,
    }


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--n-apps", type=int, default=5000)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--gpu", action="store_true")
    ap.add_argument("--n-estimators", type=int, default=140)
    ap.add_argument("--max-depth", type=int, default=4)
    ap.add_argument("--seed", type=int, default=20261230)
    ap.add_argument(
        "--out-path",
        default=str(Path(__file__).resolve().parent.parent / "engines" / "capability_gbdt_v2.json"),
    )
    args = ap.parse_args()
    rep = train_capability_gbdt(
        n_apps=args.n_apps,
        seed=args.seed,
        out_path=args.out_path,
        use_gpu=args.gpu,
        workers=args.workers,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
    )
    print(json.dumps(rep, indent=2))
