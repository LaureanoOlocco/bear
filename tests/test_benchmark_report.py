"""The published MCP comparison must always be reproducible from its raw samples."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def render(samples: Path) -> str:
    return subprocess.check_output(
        [sys.executable, "-m", "benchmarks.compare", "--report", str(samples)], cwd=ROOT, text=True
    ).strip()


def test_comparison_uses_medians_and_keeps_first_calls_separate(tmp_path):
    def samples(*times):
        return dict.fromkeys(("functions", "decompile", "xrefs"), times)

    data = {
        "1.5.0": {"import": samples(11000), "headless": samples(900, 1000, 9000)},
        "2.0.0": {"import": samples(12000), "worker_start": samples(7000),
                  "headless": samples(1150, 1100, 1050), "pyghidra": samples(101, 100, 20),
                  "hit": samples(4, 2, 5), "fill": samples(800)},
    }
    source = tmp_path / "timings.json"
    source.write_text(json.dumps({"fixture": data}))
    table = render(source)
    assert table.count("| 1,000.0 | 1,100.0 | 100.0 | 10.0× | 4.00 | 250.0× |") == 3
    assert "| fixture | 11.00 | 12.00 | 7.00 |" in table


def test_published_comparison_matches_measurements():
    report = ROOT / "benchmarks" / "README.md"
    assert render(report.with_name("comparison.json")) in report.read_text(encoding="utf-8")
