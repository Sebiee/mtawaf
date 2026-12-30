#!/usr/bin/env python3
"""Patch corazawaf/coraza-proxy-wasm (v0.6.0) with the inline mtawaf header bridge."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: apply_patch.py <coraza-proxy-wasm-dir>", file=sys.stderr)
        return 2

    repo_dir = Path(sys.argv[1])
    wasm_dir = repo_dir / "wasmplugin"
    plugin_go = wasm_dir / "plugin.go"
    if not plugin_go.exists():
        raise FileNotFoundError(f"plugin.go not found at {plugin_go}")

    bridge_src = Path(__file__).resolve().parent / "mtawaf_bridge.go"
    shutil.copy2(bridge_src, wasm_dir / "mtawaf_bridge.go")
    bridge_test_src = Path(__file__).resolve().parent / "mtawaf_bridge_test.go"
    if bridge_test_src.exists():
        shutil.copy2(bridge_test_src, wasm_dir / "mtawaf_bridge_test.go")

    src = plugin_go.read_text(encoding="utf-8")
    header_anchor = (
        "\tinterruption := tx.ProcessRequestHeaders()\n"
        "\tif interruption != nil {\n"
        "\t\treturn ctx.handleInterruption(interruptionPhaseHttpRequestHeaders, interruption)\n"
        "\t}\n"
    )
    if src.count(header_anchor) != 1:
        raise RuntimeError(
            f"Expected exactly 1 ProcessRequestHeaders anchor in wasmplugin/plugin.go, found {src.count(header_anchor)}"
        )

    # Note: Do NOT patch OnHttpRequestBody to call exportCorazaHeaders or return
    # ActionPause from OnHttpRequestHeaders without Envoy config support:
    # - After ActionContinue, Envoy sets request_headers_ = nullptr so header
    #   mutation in OnHttpRequestBody is a no-op.
    # - With default allow_on_headers_stop_iteration_ == false, proxy-wasm-cpp-host
    #   rewrites StopIteration (ActionPause) to StopAllIterationAndWatermark,
    #   preventing body delivery (deadlock on requests with bodies).
    replacement = header_anchor + (
        "\tif endOfStream && !ctx.processedRequestBody {\n"
        "\t\tctx.processedRequestBody = true\n"
        "\t\tif bodyInt, bodyErr := tx.ProcessRequestBody(); bodyErr == nil && bodyInt != nil {\n"
        "\t\t\treturn ctx.handleInterruption(interruptionPhaseHttpRequestBody, bodyInt)\n"
        "\t\t}\n"
        "\t}\n"
        "\texportCorazaHeaders(tx)\n"
    )
    patched = src.replace(header_anchor, replacement, 1)

    plugin_go.write_text(patched, encoding="utf-8")
    print(f"Patched {plugin_go} and copied mtawaf_bridge.go")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
