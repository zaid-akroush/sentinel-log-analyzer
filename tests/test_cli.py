import csv
import subprocess
import sys
from pathlib import Path


def test_cli_demo_end_to_end(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "sentinel.cli", "demo", "--out-dir", str(tmp_path), "--minutes", "180"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "Saved CSV report to" in result.stdout

    csv_path = tmp_path / "demo_findings.csv"
    assert csv_path.exists()
    with open(csv_path) as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) > 0
