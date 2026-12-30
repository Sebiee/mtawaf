"""Generic Coraza / ModSecurity log parser and request correlator."""

from __future__ import annotations

import collections
import datetime
import re
import urllib.parse
from typing import Any, Iterable

from mtawaf.normalizer import split_path_query
from mtawaf.schema import CorazaSignal, RequestEvent

_FIELD_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
_SCORE_RE = re.compile(r"(?:CRS score|Inbound Anomaly Score Exceeded.*?Total Score:)\s*(\d+)", re.I)
_PL_TAG_RE = re.compile(r"paranoia-level/(\d+)")
_VAR_DATA_RE = re.compile(r"Matched Data:\s*(.*?)\s+found within\s+([^:]+?):", re.I)

CRS_MIN_ID = 900000
CRS_MAX_ID = 999999
CRS_SUMMARY_MIN = 949000


def parse_ts(ts_val: str | float | int | None) -> float:
    if ts_val is None:
        return 0.0
    if isinstance(ts_val, (int, float)):
        return float(ts_val)
    s = str(ts_val).strip()
    if not s:
        return 0.0
    # Fast-path ISO-8601 timestamps without raising ValueError on float()
    if len(s) >= 19 and s[4] == "-":
        try:
            return datetime.datetime.fromisoformat(s).timestamp()
        except ValueError:
            if s.endswith("Z"):
                try:
                    return datetime.datetime.fromisoformat(s[:-1] + "+00:00").timestamp()
                except ValueError:
                    pass
    try:
        return float(s)
    except ValueError:
        return 0.0


def parse_coraza_line(msg: str) -> dict | None:
    """Parse one Coraza/ModSecurity log line into structured fields."""
    if "Coraza:" not in msg:
        return None
    fields: dict = {}
    tags: list[str] = []
    for key, value in _FIELD_RE.findall(msg):
        clean_v = value.replace('\\"', '"')
        if key == "tag":
            tags.append(clean_v)
        else:
            fields[key] = clean_v
    if "id" not in fields or "unique_id" not in fields:
        return None
    try:
        fields["id"] = int(fields["id"])
    except ValueError:
        return None
    fields["tags"] = tags
    fields["raw_msg"] = msg
    return fields


def group_coraza_lines(lines: Iterable[tuple[str | float, str, str]]) -> list[dict]:
    """Group (ts, pod_or_source, msg) lines into per-request Coraza records."""
    by_id: dict[tuple[str, str], dict] = collections.defaultdict(
        lambda: {
            "rules": [],
            "tags": [],
            "paranoia_levels": [],
            "matched_vars": [],
            "matched_data": [],
            "body_errors": [],
            "listed": False,
            "blocked": False,
            "score": 0,
            "has_score": False,
        }
    )

    for ts_raw, source, msg in lines:
        f = parse_coraza_line(msg)
        if not f:
            continue
        r = by_id[(source, f["unique_id"])]
        r.setdefault("ts", parse_ts(ts_raw))
        r.setdefault("client", str(f.get("client", "")).split(",")[-1].strip())
        r.setdefault("uri", f.get("uri", "/"))
        r.setdefault("unique_id", f["unique_id"])

        rid = f["id"]
        rule_msg = f.get("msg", "")
        data_val = f.get("data", "")

        for tag in f.get("tags", []):
            if tag not in r["tags"]:
                r["tags"].append(tag)
            m_pl = _PL_TAG_RE.search(tag)
            if m_pl:
                pl = int(m_pl.group(1))
                if pl not in r["paranoia_levels"]:
                    r["paranoia_levels"].append(pl)

        # Custom score/block rules (e.g. 10100 score, 10110+ crs_block) or standard CRS 949110
        m_score = _SCORE_RE.search(rule_msg) or _SCORE_RE.search(f.get("raw_msg", ""))
        if rid == 10100 or (10110 <= rid < 10200) or rid == 949110:
            if m_score:
                r["score"] = max(r["score"], int(m_score.group(1)))
                r["has_score"] = True
            if data_val and ":" in data_val and not r.get("host"):
                r["host"] = data_val.split(":", 1)[0].lower()
            elif data_val and "." in data_val and not r.get("host"):
                r["host"] = data_val.lower()
            if 10110 <= rid < 10200:
                r["blocked"] = True
        elif 10001 <= rid < 10100:
            r["listed"] = True
            r["blocked"] = True
            r["rules"].append((rid, rule_msg))
        elif 10210 <= rid < 10220:
            r["body_errors"].append(rule_msg)
            if data_val and not r.get("host"):
                r["host"] = data_val.split(":", 1)[0].lower()
        elif CRS_MIN_ID <= rid <= CRS_MAX_ID and rid < CRS_SUMMARY_MIN:
            r["rules"].append((rid, rule_msg))
            if data_val:
                r["matched_data"].append(data_val)
            m_vd = _VAR_DATA_RE.search(f.get("raw_msg", ""))
            if m_vd:
                if not data_val:
                    r["matched_data"].append(m_vd.group(1))
                r["matched_vars"].append(m_vd.group(2))

        if not r.get("host"):
            hn = f.get("hostname", "")
            if hn and hn not in {"127.0.0.1", "localhost", "::1"}:
                r["host"] = hn.split(":", 1)[0].lower()

    out: list[dict] = []
    for rec in by_id.values():
        if not rec["has_score"] and rec["rules"]:
            # Estimate anomaly score from matched rules if summary rule didn't fire
            rec["score"] = len(rec["rules"]) * 5
        out.append(rec)
    return out


def to_coraza_signal(rec: dict) -> CorazaSignal:
    return CorazaSignal(
        total_score=int(rec.get("score", 0)),
        blocked=bool(rec.get("blocked", False)),
        listed_block=bool(rec.get("listed", False)),
        matched_rules=list(rec.get("rules", [])),
        tags=list(rec.get("tags", [])),
        paranoia_levels=list(rec.get("paranoia_levels", [])),
        matched_vars=list(rec.get("matched_vars", [])),
        matched_data=list(rec.get("matched_data", [])),
        body_errors=list(rec.get("body_errors", [])),
    )


def _norm_ip(ip: str) -> str:
    s = ip.strip()
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    return s


def _norm_match_path(path: str) -> str:
    raw = path.split("?", 1)[0] or "/"
    try:
        p = urllib.parse.unquote(raw)
    except Exception:
        p = raw
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    return p or "/"


class CorazaCorrelator:
    """Matches grouped Coraza records to Envoy RequestEvent objects."""

    def __init__(self, grouped_records: list[dict], time_window_sec: float = 15.0) -> None:
        self.time_window_sec = time_window_sec
        self.grouped_records = grouped_records
        self._by_uid: dict[str, dict] = {}
        self._by_key: dict[tuple[str, str], list[dict]] = collections.defaultdict(list)
        self._ips: set[str] = set()
        for rec in grouped_records:
            uid = rec.get("unique_id")
            if uid:
                self._by_uid[str(uid)] = rec
            client = _norm_ip(str(rec.get("client", "")))
            if client:
                self._ips.add(client)
            uri_path, _ = split_path_query(rec.get("uri", "/"))
            self._by_key[(client, _norm_match_path(uri_path))].append(rec)

    def attach(self, events: list[RequestEvent]) -> int:
        return int(self.attach_with_stats(events)["attached"])

    def attach_with_stats(self, events: list[RequestEvent]) -> dict[str, Any]:
        total_coraza = len(self.grouped_records)
        if total_coraza == 0:
            return {
                "total_coraza": 0,
                "attached": 0,
                "unmatched_no_ip": 0,
                "unmatched_no_path": 0,
                "unmatched_dt_or_host": 0,
                "sample_unmatched": [],
            }

        attached = 0
        used: set[int] = set()
        by_uid = self._by_uid
        by_key = self._by_key
        ips_set = self._ips
        time_win = self.time_window_sec

        for ev in events:
            if ev.request_id and ev.request_id in by_uid:
                rec = by_uid[ev.request_id]
                if id(rec) not in used:
                    ev.coraza = to_coraza_signal(rec)
                    used.add(id(rec))
                    attached += 1
                    continue
            cip = ev.client_ip
            if cip not in ips_set and "," not in cip and ":" not in cip:
                continue
            norm_p = _norm_match_path(ev.path)
            cand_ips = [_norm_ip(part) for part in cip.split(",") if part.strip()] if ("," in cip or ":" in cip) else [cip]
            best: dict | None = None
            best_dt = time_win + 1.0
            ev_host = ev.host.lower() if ev.host else ""
            for ip in cand_ips:
                for rec in by_key.get((ip, norm_p), []):
                    if id(rec) in used:
                        continue
                    r_host = str(rec.get("host", "")).lower()
                    if r_host and r_host not in {"127.0.0.1", "localhost", "::1"} and ev_host and r_host != ev_host:
                        continue
                    dt = abs(float(rec.get("ts", 0.0)) - ev.ts)
                    if dt <= time_win and dt < best_dt:
                        best = rec
                        best_dt = dt
            if best is not None:
                ev.coraza = to_coraza_signal(best)
                used.add(id(best))
                attached += 1

        unmatched_no_ip = 0
        unmatched_no_path = 0
        unmatched_dt_or_host = 0
        sample_unmatched: list[dict[str, Any]] = []
        if attached < total_coraza:
            unmatched_recs = [rec for rec in self.grouped_records if id(rec) not in used]
            unmatched_ips = {_norm_ip(str(rec.get("client", ""))) for rec in unmatched_recs}
            event_ips: set[str] = set()
            event_ip_paths: set[tuple[str, str]] = set()
            for ev in events:
                cip = ev.client_ip
                if cip not in unmatched_ips and "," not in cip and ":" not in cip:
                    continue
                ip = _norm_ip(cip)
                if ip in unmatched_ips:
                    event_ips.add(ip)
                    event_ip_paths.add((ip, _norm_match_path(ev.path)))

            for rec in unmatched_recs:
                ip = _norm_ip(str(rec.get("client", "")))
                uri_path, _ = split_path_query(rec.get("uri", "/"))
                np_path = _norm_match_path(uri_path)
                if ip not in event_ips:
                    unmatched_no_ip += 1
                elif (ip, np_path) not in event_ip_paths:
                    unmatched_no_path += 1
                else:
                    unmatched_dt_or_host += 1
                if len(sample_unmatched) < 5:
                    sample_unmatched.append(
                        {
                            "client": ip,
                            "host": rec.get("host", ""),
                            "uri": rec.get("uri", ""),
                            "rules": [r[0] for r in rec.get("rules", [])][:5],
                            "blocked": bool(rec.get("blocked", False)),
                        }
                    )

        return {
            "total_coraza": total_coraza,
            "attached": attached,
            "unmatched_no_ip": unmatched_no_ip,
            "unmatched_no_path": unmatched_no_path,
            "unmatched_dt_or_host": unmatched_dt_or_host,
            "sample_unmatched": sample_unmatched,
        }
