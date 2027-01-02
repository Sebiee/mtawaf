# syntax=docker/dockerfile:1
# Multi-stage hardened runtime image for mtawaf (slim, zero Go, zero torch)
FROM rust:1.93-bookworm AS rust-builder

WORKDIR /src/native/mtawaf-rs
COPY native/mtawaf-rs/Cargo.toml native/mtawaf-rs/Cargo.lock native/mtawaf-rs/build.rs ./
COPY native/mtawaf-rs/src/ ./src/
COPY src/mtawaf/engines/capability_gbdt_v1.json src/mtawaf/engines/capability_gbdt_v2.json /src/src/mtawaf/engines/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/native/mtawaf-rs/target \
    apt-get update && apt-get install -y --no-install-recommends libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/* \
    && cargo build --release --locked \
    && mkdir -p /out \
    && cp target/release/mtawaf-rs target/release/libmtawaf_rs.so /out/

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

WORKDIR /build
RUN uv venv /opt/venv

COPY pyproject.toml ./
RUN --mount=type=cache,target=/root/.cache/uv \
    python3 -c "import tomllib, subprocess; d=tomllib.load(open('pyproject.toml','rb'))['project']; deps=d['dependencies']+d['optional-dependencies']['runtime']; subprocess.check_call(['uv','pip','install','--python','/opt/venv/bin/python',*deps])"

COPY README.md ./
COPY src/ ./src/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /opt/venv/bin/python --no-deps .

FROM python:3.12-slim AS assets

ARG PAYLOAD_BUNDLE_URL=""
ARG PAYLOAD_BUNDLE_SHA256=""
ARG PAYLOAD_BUNDLE_NAME="payload_v14"
ARG FETCH_GEOIP="0"

RUN mkdir -p /models /geoip && python3 - <<'PY'
import datetime, gzip, hashlib, os, shutil, urllib.request, zipfile

url = os.environ.get("PAYLOAD_BUNDLE_URL", "")
if url:
    exp = os.environ.get("PAYLOAD_BUNDLE_SHA256", "")
    data = urllib.request.urlopen(url, timeout=60).read()
    assert not exp or hashlib.sha256(data).hexdigest() == exp, "sha256 mismatch"
    with open("/tmp/bundle.zip", "wb") as f:
        f.write(data)
    name = os.environ.get("PAYLOAD_BUNDLE_NAME", "payload_v14")
    os.makedirs(f"/models/{name}", exist_ok=True)
    zipfile.ZipFile("/tmp/bundle.zip").extractall(f"/models/{name}")
    os.remove("/tmp/bundle.zip")
    # "current" is the stable path; "payload_v5" is the path configs used
    # before 0.10.0 and stays until they move to "current".
    for alias in ("current", "payload_v5"):
        dst = f"/models/{alias}"
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(name, dst)

if os.environ.get("FETCH_GEOIP") == "1":
    now = datetime.datetime.now(datetime.timezone.utc)
    py, pm = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
    yms = [f"{now.year:04d}-{now.month:02d}", f"{py:04d}-{pm:02d}"]
    for kind in ("city", "asn"):
        for ym in yms:
            try:
                req = urllib.request.Request(
                    f"https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz",
                    headers={"User-Agent": "mtawaf/0.4"},
                )
                with urllib.request.urlopen(req, timeout=60) as r, gzip.GzipFile(fileobj=r) as gz, open(f"/geoip/{kind}.mmdb", "wb") as f:
                    shutil.copyfileobj(gz, f)
                break
            except Exception:
                pass
        assert os.path.isfile(f"/geoip/{kind}.mmdb"), f"missing {kind}"
PY

FROM debian:bookworm-slim AS slim-rust

ENV MALLOC_ARENA_MAX=2

RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-0 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 mtawaf \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/mtawaf --shell /sbin/nologin mtawaf \
    && mkdir -p /etc/mtawaf /var/lib/mtawaf /models /geoip \
    && chown -R 10001:10001 /var/lib/mtawaf /models /geoip

COPY --from=rust-builder /out/mtawaf-rs /usr/local/bin/mtawaf-rs
COPY --from=rust-builder /out/libmtawaf_rs.so /usr/local/lib/libmtawaf_rs.so
COPY --from=builder /opt/venv/lib/python*/site-packages/onnxruntime/capi/libonnxruntime.so* /usr/local/lib/
COPY --from=assets --chown=10001:10001 /models /models
COPY --chown=10001:10001 models/behavior_seq_v2 /models/behavior_seq_v2
COPY --chown=10001:10001 models/request_graph_v2 /models/request_graph_v2
COPY --from=assets --chown=10001:10001 /geoip /geoip
COPY configs/example-ext-proc.yaml /etc/mtawaf/config.yaml
RUN ver=$(ls /usr/local/lib/libonnxruntime.so.1.* 2>/dev/null | head -n 1 || true) \
    && if [ -n "$ver" ]; then ln -sf "$ver" /usr/local/lib/libonnxruntime.so; fi \
    && ldconfig

USER 10001:10001
WORKDIR /var/lib/mtawaf

EXPOSE 9090 8085

ENTRYPOINT ["mtawaf-rs"]
CMD ["ext-proc", "--config", "/etc/mtawaf/config.yaml"]

FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    OMP_NUM_THREADS=2 \
    MALLOC_ARENA_MAX=2

RUN groupadd --gid 10001 mtawaf \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/mtawaf --shell /sbin/nologin mtawaf \
    && mkdir -p /etc/mtawaf /var/lib/mtawaf /models /geoip \
    && chown -R 10001:10001 /var/lib/mtawaf /models /geoip

COPY --from=rust-builder /out/mtawaf-rs /usr/local/bin/mtawaf-rs
COPY --from=rust-builder /out/libmtawaf_rs.so /usr/local/lib/libmtawaf_rs.so
COPY --from=assets --chown=10001:10001 /models /models
COPY --chown=10001:10001 models/behavior_seq_v2 /models/behavior_seq_v2
COPY --chown=10001:10001 models/request_graph_v2 /models/request_graph_v2
COPY --from=assets --chown=10001:10001 /geoip /geoip
COPY --from=builder /opt/venv /opt/venv
RUN for f in /opt/venv/lib/python*/site-packages/onnxruntime/capi/libonnxruntime.so*; do \
        [ -e "$f" ] && ln -sf "$f" "/usr/local/lib/$(basename "$f")"; \
    done \
    && ver=$(ls /usr/local/lib/libonnxruntime.so.1.* 2>/dev/null | head -n 1 || true) \
    && if [ -n "$ver" ]; then ln -sf "$ver" /usr/local/lib/libonnxruntime.so; fi \
    && ldconfig
COPY configs/example-ext-proc.yaml /etc/mtawaf/config.yaml

USER 10001:10001
WORKDIR /var/lib/mtawaf

EXPOSE 9090 8085

ENTRYPOINT ["mtawaf"]
CMD ["ext-proc", "--config", "/etc/mtawaf/config.yaml"]
