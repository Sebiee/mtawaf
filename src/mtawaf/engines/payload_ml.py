"""Engine 3: Selective Byte/Char-Level Payload Classifier (Pure-NumPy + ONNX Runtime)."""

from __future__ import annotations

import json
import math
import re
import threading
import zlib
from collections import OrderedDict
from pathlib import Path
from typing import Any

import numpy as np

from mtawaf.engines.payload_verifiers import verify_leaf
from mtawaf.normalizer import extract_payload_leaves, has_suspect_path_chars, is_static_asset, zone_token_id
from mtawaf.schema import Reason, RequestEvent

_SAFE_NO_SCHEME_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
_PURE_WORD_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_JWT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_HEX_SIG_RE = re.compile(r"^(?:sha(?:1|256|384|512)=|v\d+=)?[0-9a-fA-F]{16,256}$")
_URN_OR_OPAQUE_RE = re.compile(r"^(?:urn:[A-Za-z0-9_.:-]{4,256}|[A-Za-z0-9_.-]{1,512})$")
_TRUE_B64_STD_RE = re.compile(r"^[A-Za-z0-9+/]{18,}={0,2}$")
_TRUE_B64_URL_RE = re.compile(r"^[A-Za-z0-9_-]{20,}={0,2}$")


def _is_opaque_auth_or_b64_token(tok: str) -> bool:
    if not tok or len(tok) > 1024:
        return False
    if _JWT_TOKEN_RE.match(tok) or _HEX_SIG_RE.match(tok) or _URN_OR_OPAQUE_RE.match(tok):
        return True
    if 20 <= len(tok) <= 1024 and not tok.startswith("/") and "//" not in tok:
        if _TRUE_B64_STD_RE.match(tok) or _TRUE_B64_URL_RE.match(tok):
            has_up = any("A" <= c <= "Z" for c in tok)
            has_lo = any("a" <= c <= "z" for c in tok)
            has_dig = any("0" <= c <= "9" for c in tok)
            return has_up and has_lo and has_dig
    return False
_SUSPECT_URL_RE = re.compile(
    r"""(?ix)://(?:
          10\.\d{1,3}\.\d{1,3}\.\d{1,3}
        | 192\.168\.\d{1,3}\.\d{1,3}
        | 172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}
        | 127\.\d{1,3}\.\d{1,3}\.\d{1,3}
        | 169\.254\.\d{1,3}\.\d{1,3}
        | localhost | 0\.0\.0\.0 | \[::
        | [^/\s?#'"]+:\d{2,5}(?:[/?#]|$)
        | [^/\s?#'"]*(?:oastify|oast\.|burpcollaborator|interact\.?sh|dnslog|requestbin|webhook\.site|pipedream|canarytokens|ngrok)
        | [^/\s?#'"]*\.(?:internal|local|svc|cluster\.local)(?:[:/?#]|$)
    )"""
)
_MULTIWORD_SQL_KW_RE = re.compile(
    r"(?i)\b(?:select|union|sleep|pg_sleep|waitfor|benchmark|case\s+when|where|from|having|order\s+by|and|or|xor|rlike|regexp|div|drop|delete|insert|update|alter|create|truncate|grant|revoke|exec|execute|declare|into\s+(?:outfile|dumpfile))\b"
)
_MUST_INSPECT_RE = re.compile(
    r"""(?ix)
      (?:php|gopher|dict|ldaps?|rmi|file|phar|jar|netdoc|expect|iiop|corba)://
    | data:(?:text/html|image/svg)
    | 169\.254\.\d{1,3}\.\d{1,3} | 169\.254\.170\.2 | metadata\.google\.internal | 100\.100\.100\.200 | 192\.0\.0\.192
    | 2852039166 | 0xa9fea9fe | 0251\.0376 | \.nip\.io | a9fe:a9fe
    | ://(?:127\.|localhost|0\.0\.0\.0|\[::1?\]|0x7f|017700000001|2130706433|localtest\.me)
    | ^(?:rO0AB|AAEAAAD/{5}|aced0005)
    | \b(?:powershell|encodedcommand|objectdataprovider|scriptenginemanager)\b | java\.lang:
    | (?:^|[\s=])(?:--[a-z][a-z0-9_-]{0,24}=(?:/|[^\s]*[/\\]|[^\s]*(?:exec|eval))|-[a-z]\s+@?/(?:etc|tmp|var|proc|bin|usr|dev|root)/)
    | (?:^|[/\\])(?:etc|proc|var|root|boot|usr|opt|home|tmp|dev|sys|srv|mnt|windows|winnt|system32|syswow64|inetpub|web-inf|meta-inf)[/\\]
    | (?:^|[/\\])(?:passwd|shadow|gshadow|sudoers|fstab|crontab|win\.ini|system\.ini|boot\.ini|ntuser\.dat|id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|httpd\.conf|nginx\.conf|my\.cnf|php\.ini|tomcat-users\.xml|application\.properties|database\.ya?ml)(?:$|[.?#;/\\])
    | \.(?:ini|conf|cfg|cnf|pem|key|p12|pfx|jks|kdbx|sqlite3?|htpasswd|htaccess)(?:$|[?#;\s])
    | (?:^|[=\s"'])(?:[A-Za-z]:[/\\]|\\\\[A-Za-z0-9._-]+\\|//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/|https?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/)
    | (?:^|[/\\])\.(?:env|git|svn|hg|aws|ssh|kube|docker|htaccess|htpasswd|netrc|pgpass)\b
    | (?:wp-config\.php|docker-compose\.ya?ml|sftp-config\.json|appsettings\.json|web\.config)
    | \.(?:bak|old|orig|save|swp)\b
    | (?:file|php|jar|zip|phar|expect|netdoc|gopher|dict|ldap|ldaps|rmi):/
    """
)
_UA_EXPLOIT_RE = re.compile(
    r"""(?i)(?:\$\{|\{\{|<\s*(?:script|svg|img|iframe|body|details|marquee|math|object|embed)\b|\bon[a-z]{3,16}\s*=|(?:java|vb)script:|['"`]|\$\(|\(\s*\)\s*\{|`[^`\r\n]{2,80}`|%250[ad]|%e5%98%8[ad]|%ef%bc%8[da]|%c4%8[da]|\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|\.\./|\b(?:union\s+select|select\s+.+\s+from|cmd=|bash|sh\s+-c|powershell|encodedcommand|objectdataprovider|scriptenginemanager)\b|java\.lang:|169\.254\.170\.2|\.nip\.io|0251\.0376|--[a-z-]+=/\S*)"""
)
_WINDOW_EXPLOIT_TOKEN_RE = re.compile(
    r"""(?ix)
      (?:union\s+(?:all\s+)?select|select\b.{0,24}\bfrom\b|sleep\s*\(|waitfor\s+delay|pg_sleep|extractvalue|updatexml|xp_cmdshell)
    | (?:\b(?:or|and|xor)\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|/\*|\*/|\bhaving\b\s+\d+\s*=|\bunion\b)
    | (?:<\s*(?:script|iframe|svg|math|details|marquee|video|audio|img|body|style|link|base)\b|javascript:|vbscript:|on[a-z]{3,20}\s*=|srcdoc\s*=)
    | (?:\$\{|\{\{|<%|\#\{|__proto__|constructor\.prototype|java\.lang|runtime\.getruntime|child_process|resolved_model)
    | (?:etc/passwd|etc/shadow|win\.ini|cmd\.exe|powershell|encodedcommand|169\.254\.|metadata\.google|<!entity|<!doctype|<xsl:|xi:include)
    | (?:objectdataprovider|scriptenginemanager|jndi:|ldap://|rmi://|gopher://|php://|phar://|rO0AB|aced0005|O:\d+:["']|C:\d+:["'])
    | (?:--[a-z-]+=\S*|\.\./|\.\.\\|proxycommand=|set-cookie:|transfer-encoding:|cmd\|['"]|\bwebservice\(|\bimportxml\()
    | (?:\$ne|\$gt|\$where|\$function|\|\(uid=|__schema|\b(?:whoami|uname|nslookup|curl|wget)\b)
    | (?:utl_inaddr|utl_http|httpuritype|ctxsys|dbms_ldap|pg_ls_dir|dblink_connect|lo_import|openrowset|load_file)
    """
)
_META_CHAR_RE = re.compile(r"""['"<>;`${}|\\()\[\]]""")
_BENIGN_STD_HEADERS: frozenset[str] = frozenset({
    ":authority", ":method", ":path", ":scheme", "host",
    "accept", "accept-encoding", "accept-language",
    "cache-control", "connection", "content-length", "content-type",
    "dnt", "expect", "if-modified-since", "if-none-match", "pragma", "priority",
    "range", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "te", "traceparent", "upgrade-insecure-requests", "user-agent",
    "x-b3-sampled", "x-b3-spanid", "x-b3-traceid", "x-envoy-external-address",
    "x-forwarded-for", "x-forwarded-proto", "x-request-id", "x-tls-ja4",
})


def _has_only_benign_standard_headers(event: RequestEvent) -> bool:
    from mtawaf.normalizer import _SUSPECT_STD_HDR_RE

    if not event.headers:
        return True
    for k, v in event.headers.items():
        kl = k.lower()
        if kl not in _BENIGN_STD_HEADERS:
            return False
        if not kl.startswith(":") and _SUSPECT_STD_HDR_RE.search(v):
            return False
        if kl in {"content-type", "accept", "accept-encoding", "accept-language", "host", ":authority"}:
            if any(ch in v for ch in ("'", '"', "<", ">", "`", "$", "{", "}", "|", "\\", "\r", "\n")):
                return False
    return True

# Structural exploit & prose indicators (used by PureNumpyCharPayloadModel)
_LEXICAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all\s+)?\bselect\b"),
    re.compile(r"(?i)(?:['\"`]\s*(?:or|and|xor)\s+(?:\d+\s*=\s*\d+|['\"]\w+['\"]\s*=\s*['\"]\w+['\"]))"),
    re.compile(r"(?i)(?:;\s*(?:drop|delete|insert|update|exec|waitfor|select)\b|\b(?:pg_sleep|sleep|benchmark)\s*\()"),
    re.compile(r"(?i)(?:/\*!\d+|\bselect\b.{1,40}\bfrom\b.{1,40}\b(?:where|union|limit)\b)"),
    re.compile(r"(?i)(?:<\s*script\b|javascript\s*:|on(?:error|load|mouseover|focus)\s*=|<\s*(?:svg|iframe)\b)"),
    re.compile(r"(?i)(?:\$\{\s*(?:jndi|env|sys):|\{\{[^}]*(?:\d+\s*\*\s*\d+|__class__|__mro__|getRuntime))"),
    re.compile(r"(?i)(?:[;|&`]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|python)\b|\$\([^)]+\)|/etc/(?:passwd|shadow))"),
    re.compile(r"(?i)(?:\.\./\.\./|%2e%2e%2f|php://(?:filter|input)|<!entity\b[^>]*system)"),
    re.compile(r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|__proto__|constructor\.prototype)"),
    re.compile(r"(?i)(?:\"\$(?:ne|gt|gte|lt|regex|where)\"\s*:|\)\s*\(\s*(?:\||&|uid=|cn=))"),
    # Prose / documentation context features (negative weight when trained)
    re.compile(r"(?i)\b(?:example|tutorial|documentation|prepared\s+statements|parameterized|prevent|avoid|never)\b"),
    re.compile(r"```[a-zA-Z0-9_-]*"),
)


def should_inspect_leaf(zone: str, value: str, event: RequestEvent) -> bool:
    """Selective gating: skip mundane alphanumeric traffic so payload ML runs on <5% of requests."""
    if not value:
        return False
    if zone.startswith(("JSON_KEY:", "MULTIPART_FILENAME:", "MULTIPART_MISMATCH:", "B64_DECODED:", "DATA_URI_DECODED:")):
        return True
    if "User-Agent" in zone:
        return _UA_EXPLOIT_RE.search(value) is not None
    if "Referer" in zone:
        vl = value.lower()
        return (
            any(ch in value for ch in ("'", '"', "<", ">", ";", "(", ")", "`", "$", "{", "}", "|", "\\", "\r", "\n", "\u560d", "\uff0d", "\u010d", "\u020d"))
            or ".." in value
            or "--" in value
            or "/*" in value
            or any(m in vl for m in ("%0", "%250", "%e5%98", "%27", "%22", "%3c", "%3e"))
            or _MULTIWORD_SQL_KW_RE.search(value) is not None
        )
    if zone.lower() == "request_headers:authorization":
        parts = value.strip().split(None, 1)
        tok = parts[1] if len(parts) == 2 and parts[0].lower() in {"bearer", "basic"} else value.strip()
        if ".." in tok or "\x00" in tok:
            return True
        if _is_opaque_auth_or_b64_token(tok):
            return False
        return True
    if ".." in value or "\x00" in value:
        return True
    if len(value) < 3:
        return False
    if _MUST_INSPECT_RE.search(value):
        return True
    if "://" in value and _SUSPECT_URL_RE.search(value):
        return True
    if value.startswith("--") and len(value) >= 4:
        return True
    if _PURE_WORD_RE.match(value):
        return False
    if _SAFE_NO_SCHEME_PATH_RE.match(value) or _is_opaque_auth_or_b64_token(value):
        return False
    if (
        zone.startswith(("ARGS_", "body:", "MULTIPART:"))
        and " " in value
        and ("/" in value or "\\" in value)
        and len(value) <= 256
    ):
        return True
    # Check for exploit metacharacters, quoteless SQL clauses, or suspicious length
    if (
        any(ch in value for ch in ("'", '"', "<", ">", ";", "`", "$", "{", "}", "|", "\\", "(", ")", "\r", "\n", "&", "=", "[", "%"))
        or "--" in value
        or "/*" in value
    ):
        return True
    if value.count(" ") >= 2 and _MULTIWORD_SQL_KW_RE.search(value):
        return True
    return False


class PureNumpyCharPayloadModel:
    """Fast CPU-only hashed char 3/4-gram + lexical logistic classifier in pure NumPy."""

    def __init__(self, hash_dim: int = 512) -> None:
        self.hash_dim = hash_dim
        self.total_dim = hash_dim + len(_LEXICAL_PATTERNS) + 4
        self.weights = np.zeros(self.total_dim, dtype=np.float32)
        self.bias: float = 0.0

    def featurize(self, text: str) -> np.ndarray:
        vec = np.zeros(self.total_dim, dtype=np.float32)
        s = text[:1024]
        low = s.lower()
        # Hashed char 3-grams and 4-grams
        n = len(low)
        for k in (3, 4):
            for i in range(0, max(0, n - k + 1)):
                gram = low[i : i + k].encode("utf-8", errors="ignore")
                idx = zlib.crc32(gram) % self.hash_dim
                vec[idx] += 1.0
        norm = float(np.linalg.norm(vec[: self.hash_dim]))
        if norm > 0.0:
            vec[: self.hash_dim] /= norm

        off = self.hash_dim
        for i, rx in enumerate(_LEXICAL_PATTERNS):
            vec[off + i] = 1.0 if rx.search(s) else 0.0

        stat_off = off + len(_LEXICAL_PATTERNS)
        vec[stat_off] = min(len(s), 1024) / 256.0
        vec[stat_off + 1] = sum(1 for c in s if not c.isalnum() and c != " ") / max(1.0, float(len(s)))
        vec[stat_off + 2] = 1.0 if ("'" in s or '"' in s) else 0.0
        vec[stat_off + 3] = 1.0 if ("<" in s and ">" in s) else 0.0
        return vec

    def fit(self, texts: list[str], labels: list[int], epochs: int = 250, lr: float = 0.4, l2: float = 1e-3) -> "PureNumpyCharPayloadModel":
        x = np.stack([self.featurize(t) for t in texts], axis=0).astype(np.float64)
        y = np.asarray(labels, dtype=np.float64)
        w = np.zeros(self.total_dim, dtype=np.float64)
        b = 0.0
        n = float(len(y))

        for _ in range(epochs):
            logits = x @ w + b
            p = 1.0 / (1.0 + np.exp(-np.clip(logits, -20.0, 20.0)))
            err = p - y
            grad_w = (x.T @ err) / n + l2 * w
            grad_b = float(err.mean())
            w -= lr * grad_w
            b -= lr * grad_b

        self.weights = w.astype(np.float32)
        self.bias = float(b)
        return self

    def predict_proba(self, text: str) -> float:
        v = self.featurize(text)
        logit = float(np.dot(v, self.weights) + self.bias)
        return float(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit)))))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps({"hash_dim": self.hash_dim, "bias": self.bias, "weights": self.weights.tolist()}),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: str | Path) -> "PureNumpyCharPayloadModel":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        m = cls(hash_dim=int(d["hash_dim"]))
        m.bias = float(d["bias"])
        m.weights = np.asarray(d["weights"], dtype=np.float32)
        return m


_GRAPH_ZONE_ALLOWLIST = ("ARGS_GET:", "ARGS_POST:", "MULTIPART:", "body:", "BODY_JSON:", "JSON_KEY:")
_STRONG_SPLIT_TOKENS = (
    "'", '"', "<", ">", ";", "`", "$", "{{", "}}", "|", "\\",
    "/*", "*/", "..", "__proto__", "constructor",
)
_CLI_EXEC_FLAGS = frozenset({"-c", "/c", "/C", "-e", "-Command", "-command", "-enc", "-EncodedCommand", "--eval"})
_SQL_COMMENT_DASH_RE = re.compile(r"--(?:$|\s|\+)")
_STRONG_SPLIT_KW_RE = re.compile(
    r"(?i)\b(?:union|select|sleep|pg_sleep|waitfor|script|javascript|onerror|onload|onfocus|ontoggle|jndi|ldap|rmi|gopher|php|python3?|bash|sh|cmd\.exe|powershell|curl|wget|nc)\b"
)
_GRAPH_MAX_BYTES = 384
_GRAPH_MAX_LEAVES = 8
_GRAPH_MAX_LEAF_BYTES = 60


def _carrier_byte_for_zone(zone: str, zone_counts: dict[str, int] | None = None) -> int:
    if zone.startswith("ARGS_GET:"):
        return 81  # 'Q'
    if zone.startswith(("ARGS_POST:", "MULTIPART:")):
        return 70  # 'F'
    if zone.startswith("body:"):
        return 65 if (zone_counts is not None and zone_counts.get(zone, 0) >= 2) else 74  # 'A' / 'J'
    if zone.startswith("BODY_JSON:"):
        return 65 if "[" in zone else 74  # 'A' / 'J'
    if zone.startswith("JSON_KEY:"):
        return 75  # 'K'
    if zone.startswith("REQUEST_HEADERS:"):
        return 72  # 'H'
    return 85  # 'U'


def _frame_multi_leaves(
    leaves: list[tuple[str, str]],
    max_bytes: int = _GRAPH_MAX_BYTES,
    zone_counts: dict[str, int] | None = None,
) -> bytes:
    buf = bytearray()
    for zone, val in leaves[:_GRAPH_MAX_LEAVES]:
        vb = val.encode("utf-8", errors="ignore")[:_GRAPH_MAX_LEAF_BYTES]
        if len(buf) + 3 + len(vb) > max_bytes:
            rem = max_bytes - len(buf) - 3
            if rem <= 0:
                break
            vb = vb[:rem]
        buf.append(0x1E)
        buf.append(_carrier_byte_for_zone(zone, zone_counts))
        buf.append(0x1F)
        buf.extend(vb)
    return bytes(buf)


def _is_strong_split_leaf(zone: str, val: str) -> bool:
    if zone.startswith("JSON_KEY:"):
        return True
    if val.strip() in _CLI_EXEC_FLAGS:
        return True
    if any(tok in val for tok in _STRONG_SPLIT_TOKENS):
        return True
    if "--" in val and _SQL_COMMENT_DASH_RE.search(val) is not None:
        return True
    return _STRONG_SPLIT_KW_RE.search(val) is not None


class OnnxBytePayloadModel:
    """Loads a Colab/Kaggle-trained PyTorch byte-level CNN ONNX file or bundle dir."""

    def __init__(
        self,
        onnx_or_bundle: str | Path,
        max_bytes: int = 512,
        verify_sha256: bool = True,
        intra_threads: int = 2,
        cache_size: int = 16384,
        prefer_int8: bool = False,
    ) -> None:
        import hashlib
        import onnxruntime as ort  # type: ignore

        p = Path(onnx_or_bundle)
        self.model_sha256 = ""
        self.alert_threshold: float | None = None
        self.block_threshold: float | None = None
        self.zone_conditioned: bool = False
        self.verifier_zone_conditioned: bool = False
        self.stage1_gate_threshold: float | None = None
        self.verifier_max_bytes: int = 1024
        self.cascade_s1_weight: float = 0.35
        self.verifier_sess: Any | None = None
        self.verifier_in_name: str = "byte_ids"
        self._verifier_dynamic_seq: bool = True
        self._max_middle_windows: int = 6
        self.has_taxonomy_heads: bool = False
        self.attack_families: tuple[str, ...] = ()
        if p.is_dir():
            manifest_p = p / "manifest.json"
            if not manifest_p.exists():
                raise FileNotFoundError(f"manifest.json not found in {p}")
            manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
            self.has_taxonomy_heads = bool(manifest.get("has_taxonomy_heads", False))
            raw_fams = manifest.get("attack_families")
            if isinstance(raw_fams, list) and raw_fams:
                self.attack_families = tuple(str(x) for x in raw_fams)
            mb_raw = manifest.get("max_bytes")
            self.max_bytes = max_bytes if mb_raw is None else int(mb_raw)
            self.alert_threshold = manifest.get("alert_threshold")
            self.block_threshold = manifest.get("block_threshold")
            self.zone_conditioned = bool(manifest.get("zone_conditioned", False))
            vz_raw = manifest.get("verifier_zone_conditioned")
            self.verifier_zone_conditioned = self.zone_conditioned if vz_raw is None else bool(vz_raw)
            if manifest.get("stage1_gate_threshold") is not None:
                self.stage1_gate_threshold = float(manifest["stage1_gate_threshold"])
            vmb_raw = manifest.get("verifier_max_bytes")
            self.verifier_max_bytes = 1024 if vmb_raw is None else int(vmb_raw)
            w1_raw = manifest.get("cascade_s1_weight")
            self.cascade_s1_weight = 0.35 if w1_raw is None else float(w1_raw)
            # FP32 Conv1D is ~2.5x faster than dynamic INT8 on x86 CPU; use INT8 only if requested
            model_name = (
                (manifest.get("int8_model") or manifest.get("default_model", "payload_encoder.onnx"))
                if prefer_int8
                else manifest.get("default_model", "payload_encoder.onnx")
            )
            model_p = p / model_name
            self.model_sha256 = str(manifest.get("sha256", {}).get(model_name, ""))
            if verify_sha256 and model_name in manifest.get("sha256", {}):
                expected = manifest["sha256"][model_name]
                got = hashlib.sha256(model_p.read_bytes()).hexdigest()
                if got != expected:
                    raise ValueError(f"SHA-256 mismatch for {model_p}")
            verifier_name = manifest.get("verifier_model")
            if verifier_name:
                vp = p / str(verifier_name)
                if vp.exists():
                    if verify_sha256 and verifier_name in manifest.get("sha256", {}):
                        v_exp = manifest["sha256"][verifier_name]
                        v_got = hashlib.sha256(vp.read_bytes()).hexdigest()
                        if v_got != v_exp:
                            raise ValueError(f"SHA-256 mismatch for {vp}")
                    vso = ort.SessionOptions()
                    vso.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
                    vso.intra_op_num_threads = max(1, int(intra_threads))
                    vso.inter_op_num_threads = 1
                    vso.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
                    self.verifier_sess = ort.InferenceSession(str(vp), sess_options=vso, providers=["CPUExecutionProvider"])
                    v_meta = self.verifier_sess.get_inputs()[0]
                    self.verifier_in_name = v_meta.name
                    v_shape = getattr(v_meta, "shape", ())
                    self._verifier_dynamic_seq = len(v_shape) >= 2 and not isinstance(v_shape[1], int)
        else:
            model_p = p
            self.max_bytes = max_bytes

        so = ort.SessionOptions()
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = max(1, int(intra_threads))
        so.inter_op_num_threads = 1
        so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self.sess = ort.InferenceSession(str(model_p), sess_options=so, providers=["CPUExecutionProvider"])
        in_meta = self.sess.get_inputs()[0]
        self.in_name = in_meta.name
        in_shape = getattr(in_meta, "shape", ())
        self._dynamic_seq = len(in_shape) >= 2 and not isinstance(in_shape[1], int)
        self._cache_lock = threading.Lock()
        self._cache_size = max(0, int(cache_size))
        self._cache: OrderedDict[tuple[int, str], float] = OrderedDict()
        self._v_cache: OrderedDict[tuple[int, str], float] = OrderedDict()
        self.inferences: int = 0
        self.cache_hits: int = 0
        self.stage2_inferences: int = 0
        self.stage2_cache_hits: int = 0
        self.verifier_confirmations: int = 0
        self.verifier_suppressions: int = 0

    def _encode_ids(self, text: str, max_len: int, zone_id: int, *, use_zone: bool | None = None) -> np.ndarray:
        z_on = bool(getattr(self, "zone_conditioned", False)) if use_zone is None else bool(use_zone)
        byte_cap = max(1, max_len - 1) if z_on else max_len
        raw = text.encode("utf-8", errors="replace")[:byte_cap]
        if z_on:
            out = np.empty(len(raw) + 1, dtype=np.int64)
            out[0] = zone_id
            if raw:
                out[1:] = np.frombuffer(raw, dtype=np.uint8).astype(np.int64) + 1
            return out
        if not raw:
            return np.zeros(0, dtype=np.int64)
        return np.frombuffer(raw, dtype=np.uint8).astype(np.int64) + 1

    def _score_windows_batch(self, zone_id: int, texts: list[str]) -> list[float]:
        if not texts:
            return []
        encoded = [self._encode_ids(t, self.max_bytes, zone_id) for t in texts]
        if getattr(self, "_dynamic_seq", False):
            max_l = max(len(e) for e in encoded)
            seq_len = max(32, min(self.max_bytes, ((max_l + 15) // 16) * 16))
        else:
            seq_len = self.max_bytes
        buf = np.zeros((len(encoded), seq_len), dtype=np.int64)
        for i, e in enumerate(encoded):
            if len(e):
                buf[i, : min(len(e), seq_len)] = e[:seq_len]
        out = np.asarray(self.sess.run(None, {self.in_name: buf})[0]).reshape(-1)
        return [float(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, float(lg)))))) for lg in out]

    def _score_window_counted(self, key: str, zone_id: int = 257) -> tuple[float, bool]:
        use_zone = bool(getattr(self, "zone_conditioned", False))
        ckey = (zone_id if use_zone else 0, key)
        if self._cache_size > 0:
            with self._cache_lock:
                if ckey in self._cache:
                    self._cache.move_to_end(ckey)
                    self.cache_hits += 1
                    return self._cache[ckey], False
        prob = self._score_windows_batch(zone_id, [key])[0]
        with self._cache_lock:
            self.inferences += 1
            if self._cache_size > 0:
                if len(self._cache) >= self._cache_size:
                    self._cache.popitem(last=False)
                self._cache[ckey] = prob
        return prob, True

    def _score_window(self, key: str, zone_id: int = 257) -> float:
        return self._score_window_counted(key, zone_id=zone_id)[0]

    def verify_window(self, zone_id: int, full_text: str, peak_offset: int) -> float | None:
        """Score a wide context window centered around peak_offset using the Stage 2 verifier."""
        vsess = getattr(self, "verifier_sess", None)
        if vsess is None:
            return None
        v_max = int(getattr(self, "verifier_max_bytes", 1024))
        if len(full_text) <= v_max:
            win = full_text
        else:
            center = peak_offset + (self.max_bytes // 2)
            start = max(0, min(len(full_text) - v_max, center - (v_max // 2)))
            win = full_text[start : start + v_max]
        use_zone = bool(getattr(self, "verifier_zone_conditioned", getattr(self, "zone_conditioned", False)))
        ckey = (zone_id if use_zone else 0, win)
        if self._cache_size > 0:
            with self._cache_lock:
                cached = self._v_cache.get(ckey)
                if cached is not None:
                    self._v_cache.move_to_end(ckey)
                    self.stage2_cache_hits += 1
                    return cached
        enc = self._encode_ids(win, v_max, zone_id, use_zone=use_zone)
        if getattr(self, "_verifier_dynamic_seq", True):
            seq_len = max(64, min(v_max, ((len(enc) + 15) // 16) * 16))
        else:
            seq_len = v_max
        buf = np.zeros((1, seq_len), dtype=np.int64)
        if len(enc):
            buf[0, : min(len(enc), seq_len)] = enc[:seq_len]
        out = vsess.run(None, {self.verifier_in_name: buf})[0]
        logit = float(np.asarray(out).reshape(-1)[0])
        prob = float(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit)))))
        with self._cache_lock:
            self.stage2_inferences += 1
            if self._cache_size > 0:
                if len(self._v_cache) >= self._cache_size:
                    self._v_cache.popitem(last=False)
                self._v_cache[ckey] = prob
        return prob

    def model_view(self, window: str) -> str:
        """The part of a window the model reads: its first max_bytes UTF-8 bytes."""
        cap = max(1, self.max_bytes - 1) if getattr(self, "zone_conditioned", False) else self.max_bytes
        return window.encode("utf-8", errors="replace")[:cap].decode("utf-8", errors="ignore")

    def _candidate_windows(self, text: str, max_middle: int | None = None) -> list[tuple[int, str]]:
        """(offset, window) pairs: head, tail, and up to max_middle excess-anomaly middle windows."""
        if len(text) <= self.max_bytes:
            return [(0, text)]
        tail_off = len(text) - self.max_bytes
        windows: list[tuple[int, str]] = [(0, text[: self.max_bytes]), (tail_off, text[tail_off:])]
        if len(text) > self.max_bytes * 2:
            m_cap = int(getattr(self, "_max_middle_windows", 6) if max_middle is None else max_middle)
            step = 256
            start_scan = self.max_bytes // 2
            limit = min(len(text), 131_072)
            n_buckets = max(1, (limit - start_scan + step - 1) // step)
            if n_buckets > 0 and limit > start_scan:
                scan_slice = text[start_scan:limit]
                meta_buckets = [0] * n_buckets
                for m in _META_CHAR_RE.finditer(scan_slice):
                    bi = m.start() // step
                    if bi < n_buckets:
                        meta_buckets[bi] += 1
                tok_buckets = [0] * n_buckets
                for m in _WINDOW_EXPLOIT_TOKEN_RE.finditer(scan_slice):
                    bi = m.start() // step
                    if bi < n_buckets:
                        tok_buckets[bi] += 1
                med_meta = sorted(meta_buckets)[n_buckets // 2]
                scored_blocks: list[tuple[int, int]] = []
                for bi in range(n_buckets):
                    excess_meta = max(0, meta_buckets[bi] - med_meta)
                    score = excess_meta + 10 * tok_buckets[bi]
                    if score > 0:
                        scored_blocks.append((score, start_scan + bi * step))
                scored_blocks.sort(key=lambda pair: (-pair[0], pair[1]))
                added = 0
                for _score, best_off in scored_blocks:
                    start = max(0, min(len(text) - self.max_bytes, best_off - 128))
                    if any(abs(start - existing_off) < self.max_bytes // 2 for existing_off, _ in windows):
                        continue
                    windows.append((start, text[start : start + self.max_bytes]))
                    added += 1
                    if added >= m_cap:
                        break
        return windows

    def score_windows(self, text: str, budget: int | None = None, zone_id: int = 257) -> dict[str, Any]:
        """Score text's windows in one batched ONNX call with an optional inference budget."""
        use_zone = bool(getattr(self, "zone_conditioned", False))
        cands = self._candidate_windows(text)
        probs: list[float | None] = [None] * len(cands)
        to_run_idx: list[int] = []
        to_run_txt: list[str] = []
        exhausted = False
        for i, (_off, w) in enumerate(cands):
            ckey = (zone_id if use_zone else 0, w)
            if self._cache_size > 0:
                with self._cache_lock:
                    cached = self._cache.get(ckey)
                    if cached is not None:
                        self._cache.move_to_end(ckey)
                        self.cache_hits += 1
                        probs[i] = cached
                        continue
            if budget is not None and len(to_run_idx) >= budget:
                exhausted = True
                continue
            to_run_idx.append(i)
            to_run_txt.append(w)

        if to_run_txt:
            def _call_single(txt: str) -> float:
                try:
                    return float(self._score_window_counted(txt, zone_id=zone_id)[0])
                except TypeError:
                    return float(self._score_window_counted(txt)[0])

            if len(to_run_txt) > 1 and hasattr(self, "sess"):
                batch_probs = self._score_windows_batch(zone_id, to_run_txt)
                with self._cache_lock:
                    self.inferences += len(batch_probs)
                    for txt, pr in zip(to_run_txt, batch_probs):
                        if self._cache_size > 0:
                            ckey = (zone_id if use_zone else 0, txt)
                            if len(self._cache) >= self._cache_size:
                                self._cache.popitem(last=False)
                            self._cache[ckey] = pr
            else:
                batch_probs = [_call_single(txt) for txt in to_run_txt]
            for idx, pr in zip(to_run_idx, batch_probs):
                probs[idx] = pr

        best = 0.0
        best_off = 0
        best_win = ""
        scored: list[list[Any]] = []
        for (off, w), pr in zip(cands, probs):
            if pr is None:
                scored.append([off, len(w), None])
                continue
            scored.append([off, len(w), round(pr, 4)])
            if pr > best:
                best, best_off, best_win = pr, off, w
        return {
            "best": best,
            "used": len(to_run_idx),
            "exhausted": exhausted,
            "best_offset": best_off,
            "best_window": self.model_view(best_win),
            "windows": scored,
        }

    def predict_proba_budgeted(self, text: str, budget: int | None = None, zone_id: int = 257) -> tuple[float, int, bool]:
        """Score text with an optional cap on uncached ONNX inferences."""
        r = self.score_windows(text, budget, zone_id=zone_id)
        return r["best"], r["used"], r["exhausted"]

    def predict_proba(self, text: str, zone_id: int = 257) -> float:
        return self.predict_proba_budgeted(text, budget=None, zone_id=zone_id)[0]

    def predict_taxonomy(self, text: str, zone_id: int = 257) -> tuple[str, float, int] | None:
        """Run taxonomy & peak-offset heads on a single flagged window (0 us on benign traffic)."""
        if not self.has_taxonomy_heads or not self.attack_families or not hasattr(self, "sess"):
            return None
        out_names = [o.name for o in self.sess.get_outputs()]
        if "family_logits" not in out_names or "peak_offset" not in out_names:
            return None
        enc = self._encode_ids(text, self.max_bytes, zone_id)
        seq_len = max(32, min(self.max_bytes, ((len(enc) + 15) // 16) * 16)) if getattr(self, "_dynamic_seq", False) else self.max_bytes
        buf = np.zeros((1, seq_len), dtype=np.int64)
        if len(enc):
            buf[0, : min(len(enc), seq_len)] = enc[:seq_len]
        outs = self.sess.run(["logit", "family_logits", "peak_offset"], {self.in_name: buf})
        fam_logits = np.asarray(outs[1], dtype=np.float64).reshape(-1)
        peak_off = int(np.asarray(outs[2]).reshape(-1)[0])
        if fam_logits.size < 2:
            return None
        m = float(np.max(fam_logits))
        exps = np.exp(fam_logits - m)
        probs = exps / float(np.sum(exps))
        # Pick highest non-benign attack family (index 1..N-1)
        best_idx = 1 + int(np.argmax(fam_logits[1:]))
        fam_name = self.attack_families[best_idx] if best_idx < len(self.attack_families) else "unknown"
        return fam_name, float(probs[best_idx]), max(0, peak_off)


_PRIORITY_META_SET: frozenset[str] = frozenset("'\"<>;`${}|\\()&\r\n")


def focus_span(text: str, width: int = 160) -> tuple[int, str]:
    """The width-character span of text with the most code characters, for a short log sample.

    The model reads the whole window; this only picks the part a reader
    should look at first. Returns (offset in text, span).
    """
    if len(text) <= width:
        return 0, text
    meta = [1 if ch in _PRIORITY_META_SET else 0 for ch in text]
    cur = sum(meta[:width])
    best, best_i = cur, 0
    for i in range(1, len(text) - width + 1):
        cur += meta[i + width - 1] - meta[i - 1]
        if cur > best:
            best, best_i = cur, i
    return best_i, text[best_i:best_i + width]


def _leaf_priority(zone: str, value: str) -> tuple[int, int]:
    """Rank candidate leaves so exploit-prone zones and denser metacharacters run first."""
    if zone.startswith(("JSON_KEY:", "MULTIPART_FILENAME:")) or _MUST_INSPECT_RE.search(value):
        tier = 4
    elif zone.startswith(("REQUEST_URI", "QUERY_STRING", "ARGS_", "XML", "MULTIPART:", "body:", "REQUEST_BODY")):
        tier = 3
    else:
        tier = 2
    meta_cnt = sum(1 for ch in value[:512] if ch in _PRIORITY_META_SET)
    return (tier, meta_cnt)


def _logit(p: float) -> float:
    q = max(1e-6, min(1.0 - 1e-6, float(p)))
    return math.log(q / (1.0 - q))


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, float(x)))))


_UNSET: Any = object()


def _bundle_file_signature(onnx_path: str | None) -> str:
    """Fast stat-based signature for a model file or bundle directory (avoids re-reading weights on poll)."""
    if not onnx_path:
        return ""
    p = Path(onnx_path)
    if not p.exists():
        return f"missing:{onnx_path}"
    if p.is_file():
        st = p.stat()
        return f"file:{p}:{st.st_size}:{st.st_mtime_ns}"
    parts: list[str] = [f"dir:{p}"]
    for name in sorted(c.name for c in p.iterdir() if c.is_file() and (c.name.endswith(".onnx") or c.name == "manifest.json")):
        st = (p / name).stat()
        parts.append(f"{name}:{st.st_size}:{st.st_mtime_ns}")
    return "|".join(parts)


class PayloadMlEngine:
    """Selective payload scorer wrapping ONNX byte model or pure-NumPy char model."""

    def __init__(self, cfg: dict[str, Any] | None = None, model: PureNumpyCharPayloadModel | OnnxBytePayloadModel | None = None) -> None:
        cfg = cfg or {}
        self.enabled = bool(cfg.get("enabled", True))
        self.alert_thr = float(cfg.get("alert_threshold", 0.62))
        self.block_thr = float(cfg.get("block_threshold", 0.88))
        self.max_leaf_len = int(cfg.get("max_leaf_length", 131072))
        self.max_inferences_per_request = int(cfg.get("max_inferences_per_request", 16))
        self.budget_exceeded_requests: int = 0
        self.events_inspected: int = 0
        self.leaves_scored: int = 0
        self._stats_lock = threading.Lock()
        self.model = model
        onnx_path = str(cfg.get("onnx_model_path") or "").strip()
        self._onnx_path: str = onnx_path
        self._onnx_bundle_sig: str = _bundle_file_signature(onnx_path) if onnx_path else ""
        self.request_graph_path: str = str(cfg.get("request_graph_model_path") or "").strip()
        self._graph_sess: Any = None
        self._graph_in_name: str = "byte_ids"
        self.graph_alert_thr: float = 0.85
        self.graph_block_thr: float = 0.96
        if self.request_graph_path:
            self._load_graph_model(self.request_graph_path)
        self.model_id = Path(onnx_path).name if onnx_path else type(model).__name__ if model is not None else ""
        if self.model is None and onnx_path and Path(onnx_path).exists():
            try:
                self.model = OnnxBytePayloadModel(
                    onnx_path,
                    intra_threads=int(cfg.get("intra_threads", 2)),
                    cache_size=int(cfg.get("cache_size", 16384)),
                    prefer_int8=bool(cfg.get("prefer_int8", False)),
                )
                if self.model.model_sha256:
                    self.model_id += "@" + self.model.model_sha256[:12]
                if getattr(self.model, "alert_threshold", None) is not None and "alert_threshold" not in cfg:
                    self.alert_thr = float(self.model.alert_threshold)  # type: ignore[arg-type]
                if getattr(self.model, "block_threshold", None) is not None and "block_threshold" not in cfg:
                    self.block_thr = float(self.model.block_threshold)  # type: ignore[arg-type]
            except Exception:
                self.model = None

    def _load_graph_model(self, path_str: str) -> None:
        import onnxruntime as ort  # type: ignore

        p = Path(path_str)
        if not p.exists():
            self._graph_sess = None
            return
        if p.is_dir():
            man_p = p / "manifest.json"
            if not man_p.exists():
                self._graph_sess = None
                return
            man = json.loads(man_p.read_text(encoding="utf-8"))
            raw_alert = float(man.get("alert_threshold", 0.85))
            raw_block = float(man.get("block_threshold", 0.96))
            self.graph_alert_thr = max(0.70, min(0.999, raw_alert))
            self.graph_block_thr = min(0.9995, max(0.92, self.graph_alert_thr + 0.10, raw_block))
            onnx_p = p / str(man.get("default_model", "request_graph.onnx"))
        else:
            onnx_p = p
        if not onnx_p.exists():
            self._graph_sess = None
            return
        so = ort.SessionOptions()
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = 2
        so.inter_op_num_threads = 1
        so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self._graph_sess = ort.InferenceSession(str(onnx_p), sess_options=so, providers=["CPUExecutionProvider"])
        self._graph_in_name = self._graph_sess.get_inputs()[0].name

    def _score_request_graph(self, leaves: list[tuple[str, str]]) -> tuple[float, int] | None:
        if self._graph_sess is None:
            return None
        zone_counts: dict[str, int] = {}
        for z, v in leaves:
            if v and z.startswith("body:"):
                zone_counts[z] = zone_counts.get(z, 0) + 1
        g_leaves: list[tuple[str, str]] = []
        n_strong = 0
        for z, v in leaves:
            if not z.startswith(_GRAPH_ZONE_ALLOWLIST):
                continue
            if not v or len(v) > 160:
                continue
            is_strong = _is_strong_split_leaf(z, v)
            is_arr_leaf = (z.startswith("BODY_JSON:") and "[" in z) or (z.startswith("body:") and zone_counts.get(z, 0) >= 2)
            if not is_strong and not is_arr_leaf:
                continue
            if is_strong:
                n_strong += 1
            g_leaves.append((z, v))
            if len(g_leaves) >= _GRAPH_MAX_LEAVES:
                break
        if len(g_leaves) < 2 or n_strong < 2:
            return None
        framed = _frame_multi_leaves(g_leaves, _GRAPH_MAX_BYTES, zone_counts=zone_counts)
        if not framed:
            return None
        seq_len = max(32, min(_GRAPH_MAX_BYTES, ((len(framed) + 15) // 16) * 16))
        buf = np.zeros((1, seq_len), dtype=np.int64)
        n = min(len(framed), seq_len)
        buf[0, :n] = np.frombuffer(framed[:n], dtype=np.uint8).astype(np.int64) + 1
        out = self._graph_sess.run(None, {self._graph_in_name: buf})[0]
        logit = float(np.asarray(out).reshape(-1)[0])
        return _sigmoid(logit), len(g_leaves)

    def reconfigure(
        self,
        cfg: dict[str, Any] | None,
        *,
        new_model: Any = _UNSET,
        new_path: str = "",
        new_sig: str = "",
    ) -> None:
        """Update thresholds/budgets in place; swap model only when prepared externally (keeps warm LRU cache)."""
        c = cfg or {}
        self.enabled = bool(c.get("enabled", True))
        self.max_leaf_len = int(c.get("max_leaf_length", 131072))
        self.max_inferences_per_request = int(c.get("max_inferences_per_request", 16))
        if new_model is not _UNSET:
            self.model = new_model
            self._onnx_path = new_path
            self._onnx_bundle_sig = new_sig
            if new_model is None:
                self.model_id = ""
            else:
                mid = Path(new_path).name if new_path else type(new_model).__name__
                sha = getattr(new_model, "model_sha256", "")
                self.model_id = f"{mid}@{sha[:12]}" if sha else mid
        if "alert_threshold" in c:
            self.alert_thr = float(c["alert_threshold"])
        elif getattr(self.model, "alert_threshold", None) is not None:
            self.alert_thr = float(self.model.alert_threshold)  # type: ignore[arg-type]
        else:
            self.alert_thr = 0.62
        if "block_threshold" in c:
            self.block_thr = float(c["block_threshold"])
        elif getattr(self.model, "block_threshold", None) is not None:
            self.block_thr = float(self.model.block_threshold)  # type: ignore[arg-type]
        else:
            self.block_thr = 0.88
        if "request_graph_model_path" in c:
            new_gp = str(c.get("request_graph_model_path") or "").strip()
            if new_gp != self.request_graph_path:
                self.request_graph_path = new_gp
                if new_gp:
                    self._load_graph_model(new_gp)
                else:
                    self._graph_sess = None

    def _calibrate_score(self, raw_prob: float) -> float:
        """Map raw model probability onto the standardized policy risk scale using (alert_thr, block_thr)."""
        p = max(0.0, min(1.0, float(raw_prob)))
        a = max(1e-6, min(0.999999, self.alert_thr))
        b = max(a, min(0.999999, self.block_thr))
        if p < a:
            return 0.20 * (p / a)
        if p < b and (b - a) > 1e-6:
            return 0.42 + 0.42 * ((p - a) / (b - a))
        return 0.88 + 0.11 * ((p - b) / max(1e-6, 1.0 - b))

    def score_detailed(
        self,
        event: RequestEvent,
        body_override: str | None = None,
    ) -> tuple[float, list[Reason], bool]:
        """Score suspicious leaves and return (calibrated_score, reasons, inspected_any)."""
        if not self.enabled or self.model is None:
            return 0.0, [], False
        if is_static_asset(event.method, event.path, event.query):
            return 0.0, [], False
        effective_body = body_override if body_override is not None else event.body
        # Fast-skip clean requests with no query/body/non-standard-headers/path-markers and clean UA
        if (
            not event.query
            and not effective_body
            and _has_only_benign_standard_headers(event)
            and not has_suspect_path_chars(event.path)
            and (not event.user_agent or _UA_EXPLOIT_RE.search(event.user_agent) is None)
        ):
            return 0.0, [], True

        from mtawaf.normalizer import _EXPLOIT_META_RE, safe_log_snippet

        leaves = extract_payload_leaves(event, body_override=body_override)
        candidates = [(zone, val) for zone, val in leaves if should_inspect_leaf(zone, val, event)]
        if len(candidates) > 1:
            candidates.sort(key=lambda zv: _leaf_priority(zv[0], zv[1]), reverse=True)

        rem: int | None = self.max_inferences_per_request if self.max_inferences_per_request > 0 else None
        budget_hit = False
        best_score = 0.0
        best_s1 = 0.0
        best_s2: float | None = None
        best_verdict_action = "none"
        best_zone_id = 257
        best_zone = ""
        best_val = ""
        best_off = 0
        best_win = ""
        best_windows: list[list[Any]] = []
        inspected_any = False
        leaves_scored_local = 0
        leaf_scores: list[dict[str, Any]] = []

        for zone, val in candidates:
            leaf_val = val[: self.max_leaf_len]
            z_id = zone_token_id(zone)
            s2_prob: float | None = None
            if isinstance(self.model, OnnxBytePayloadModel):
                r = self.model.score_windows(leaf_val, budget=rem, zone_id=z_id)
                s1_sc, off, win, wins = r["best"], r["best_offset"], r["best_window"], r["windows"]
                if rem is not None:
                    rem = max(0, rem - r["used"])
                if r["exhausted"]:
                    budget_hit = True
            else:
                s1_sc = self.model.predict_proba(leaf_val)
                off, win, wins = 0, leaf_val, [[0, len(leaf_val), round(s1_sc, 4)]]
            sc = s1_sc
            verdict = verify_leaf(zone, leaf_val)
            if verdict.action == "confirm_attack":
                sc = max(sc, min(0.9999, self.block_thr + 0.002))
                if hasattr(self.model, "verifier_confirmations"):
                    self.model.verifier_confirmations += 1
            elif verdict.action == "suppress_benign":
                sc = min(sc, 0.05)
                if hasattr(self.model, "verifier_suppressions"):
                    self.model.verifier_suppressions += 1
            elif isinstance(self.model, OnnxBytePayloadModel):
                vsess = getattr(self.model, "verifier_sess", None)
                gate = getattr(self.model, "stage1_gate_threshold", None)
                gate_thr = float(gate) if gate is not None else min(0.45, self.alert_thr * 0.5)
                if vsess is not None and s1_sc >= gate_thr:
                    s2_prob = self.model.verify_window(z_id, leaf_val, off)
                    if s2_prob is not None:
                        w1 = float(getattr(self.model, "cascade_s1_weight", 0.35))
                        fused_l = w1 * _logit(s1_sc) + (1.0 - w1) * _logit(s2_prob)
                        if verdict.action == "soften_markup" and s2_prob < 0.995:
                            fused_l -= 1.5
                        sc = _sigmoid(fused_l)
                elif verdict.action == "soften_markup" and s1_sc < 0.995:
                    sc = _sigmoid(_logit(s1_sc) - 1.5)
            elif verdict.action == "soften_markup" and s1_sc < 0.995:
                sc = _sigmoid(_logit(s1_sc) - 1.5)

            inspected_any = True
            leaves_scored_local += 1
            entry: dict[str, Any] = {"zone": zone, "len": len(val), "prob": round(sc, 4), "offset": off}
            if s2_prob is not None:
                entry["s1"] = round(s1_sc, 4)
                entry["s2"] = round(s2_prob, 4)
            if verdict.action != "none":
                entry["verifier"] = verdict.action
            leaf_scores.append(entry)
            if sc > best_score:
                best_score = sc
                best_s1 = s1_sc
                best_s2 = s2_prob
                best_verdict_action = verdict.action
                best_zone_id = z_id
                best_zone = zone
                best_val = val
                best_off, best_win, best_windows = off, win, wins
            if best_score >= self.block_thr:
                break

        if inspected_any or budget_hit:
            with self._stats_lock:
                if inspected_any:
                    self.events_inspected += 1
                    self.leaves_scored += leaves_scored_local
                if budget_hit:
                    self.budget_exceeded_requests += 1

        cal_score = self._calibrate_score(best_score) if best_score > 0.0 else 0.0
        reasons: list[Reason] = []
        if best_score >= self.alert_thr:
            # The window the model scored highest, as it read it (not the
            # leaf's start): the evidence for this finding.
            mask_cookie_val = (
                best_zone.startswith("COOKIES:")
                and len(best_val) >= 24
                and not any(ch.isspace() for ch in best_val)
                and _EXPLOIT_META_RE.search(best_val) is None
            )
            if mask_cookie_val:
                f_off = 0
                sample = "REDACTED_COOKIE_TOKEN"
                window_log = "REDACTED_COOKIE_TOKEN"
            else:
                f_off, f_span = focus_span(best_win)
                sample = safe_log_snippet(f_span, 180)
                window_log = safe_log_snippet(best_win, 1200)
            leaf_scores.sort(key=lambda d: -d["prob"])
            tax = None
            if isinstance(self.model, OnnxBytePayloadModel) and getattr(self.model, "has_taxonomy_heads", False):
                try:
                    tax = self.model.predict_taxonomy(best_win, zone_id=best_zone_id)
                except Exception:
                    tax = None
            ev_dict: dict[str, Any] = {
                "zone": best_zone,
                "leaf_len": len(best_val),
                "leaf_inspected_len": min(len(best_val), self.max_leaf_len),
                "window_offset": best_off,
                "window_len": len(best_win),
                "window": window_log,
                "sample_offset": best_off + f_off,
                "windows": best_windows,
                "raw_prob": round(best_score, 4),
                "stage1_prob": round(best_s1, 4),
                "stage2_prob": round(best_s2, 4) if best_s2 is not None else None,
                "verifier_action": best_verdict_action,
                "zone_id": best_zone_id,
                "calibrated": round(cal_score, 4),
                "alert_threshold": self.alert_thr,
                "block_threshold": self.block_thr,
                "model": self.model_id,
                "leaves": leaf_scores[:8],
                "leaves_candidates": len(candidates),
                "budget_exhausted": budget_hit,
            }
            detail_str = (
                f"Byte/char payload model flagged {best_zone} at chars {best_off}-{best_off + len(best_win)} "
                f"of {len(best_val)} (raw={best_score:.3f}, cal={cal_score:.3f}) sample={sample!r}"
            )
            if tax is not None:
                fam_name, fam_conf, rel_peak = tax
                peak_byte_off = best_off + rel_peak
                ev_dict["attack_family"] = fam_name
                ev_dict["family_confidence"] = round(fam_conf, 4)
                ev_dict["peak_byte_offset"] = peak_byte_off
                detail_str += f" family={fam_name}({fam_conf:.2f}) peak@{peak_byte_off}"
            reasons.append(
                Reason(
                    engine="payload_ml",
                    code="PAYLOAD_EXPLOIT_ML",
                    score=cal_score,
                    detail=detail_str,
                    sample=sample,
                    evidence=ev_dict,
                )
            )
        if best_score < self.block_thr and self._graph_sess is not None:
            g_res = self._score_request_graph(leaves)
            if g_res is not None:
                g_prob, g_count = g_res
                if g_prob >= self.graph_alert_thr:
                    if g_prob >= self.graph_block_thr:
                        denom = max(1e-6, 1.0 - self.graph_block_thr)
                        cal_g = 0.88 + 0.11 * min(1.0, (g_prob - self.graph_block_thr) / denom)
                    else:
                        denom = max(1e-6, self.graph_block_thr - self.graph_alert_thr)
                        cal_g = 0.44 + 0.40 * min(1.0, (g_prob - self.graph_alert_thr) / denom)
                    cal_score = max(cal_score, cal_g)
                    reasons.append(
                        Reason(
                            engine="payload_ml",
                            code="PAYLOAD_SPLIT_GRAPH_ML",
                            score=cal_g,
                            detail=(
                                f"Cross-leaf request graph model flagged split payload across {g_count} leaves "
                                f"(raw={g_prob:.4f}, cal={cal_g:.3f})"
                            ),
                            evidence={
                                "raw_prob": round(g_prob, 5),
                                "calibrated": round(cal_g, 4),
                                "leaf_count": g_count,
                                "alert_threshold": self.graph_alert_thr,
                                "block_threshold": self.graph_block_thr,
                            },
                        )
                    )
        verified_by_engine3 = bool(inspected_any or (not candidates and not budget_hit))
        return float(cal_score), reasons, verified_by_engine3

    def score(self, event: RequestEvent, body_override: str | None = None) -> tuple[float, list[Reason]]:
        cal_score, reasons, _ = self.score_detailed(event, body_override=body_override)
        return cal_score, reasons


def prepare_payload_model_reload(
    current: PayloadMlEngine,
    new_cfg: dict[str, Any] | None,
) -> tuple[bool, Any, str, str]:
    """Load a new ONNX payload model off-lock only if its path or file signature changed."""
    c = new_cfg or {}
    new_path = str(c.get("onnx_model_path") or "").strip()
    new_sig = _bundle_file_signature(new_path) if new_path else ""
    if new_path == current._onnx_path and new_sig == current._onnx_bundle_sig:
        return False, _UNSET, current._onnx_path, current._onnx_bundle_sig
    if not new_path:
        return True, None, "", ""
    if not c.get("enabled", True):
        return True, None, new_path, new_sig
    if not Path(new_path).exists():
        raise FileNotFoundError(f"payload_ml.onnx_model_path does not exist: {new_path}")
    model = OnnxBytePayloadModel(
        new_path,
        intra_threads=int(c.get("intra_threads", 2)),
        cache_size=int(c.get("cache_size", 16384)),
        prefer_int8=bool(c.get("prefer_int8", False)),
    )
    return True, model, new_path, new_sig
