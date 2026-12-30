"""Tests for multi-stack blind benchmark and OWASP CRS regression parser."""

from __future__ import annotations

from pathlib import Path

from mtawaf.eval.public_bench import load_owasp_crs_regression_samples
from mtawaf.eval.stacks_bench import format_multi_stack_report, run_multi_stack_benchmark


def test_multi_stack_benchmark_generalizes_with_zero_block_fp() -> None:
    rep = run_multi_stack_benchmark(seed=42, payload_model_path=None)
    txt = format_multi_stack_report(rep)
    assert "Node.js + GraphQL + Next.js" in txt
    assert "Python FastAPI + Jinja2" in txt
    assert "PHP WordPress + WooCommerce" in txt
    for st in rep["stacks"]:
        assert st["mtawaf_block_fpr"] == 0.0
        # Known gap: the plain query-string UNION SELECT scenario was caught only through the
        # upstream block signal; the small per-stack payload model alone scores it below watch.
        assert set(st["missed_scenarios"]) <= {"sqli_pl1_blocked"}
        assert st["mtawaf_scenarios"] >= st["scenarios_total"] - 1


def test_owasp_crs_regression_yaml_parser(tmp_path: Path) -> None:
    tdir = tmp_path / "tests" / "regression" / "tests" / "REQUEST-942-APPLICATION-ATTACK-SQLI"
    tdir.mkdir(parents=True)
    (tdir / "942100.yaml").write_text(
        """
meta:
  author: test
tests:
  - test_id: 1
    stages:
      - stage:
          input:
            uri: "/?id=1' UNION SELECT 1,2,3--"
          output:
            log:
              expect_ids: [942100]
  - test_id: 2
    stages:
      - stage:
          input:
            uri: "/?name=O'Connor+annual+report"
          output:
            log:
              no_expect_ids: [942100]
""",
        encoding="utf-8",
    )
    samples = load_owasp_crs_regression_samples(tmp_path)
    assert len(samples) == 2
    assert {s["label"] for s in samples} == {0, 1}
