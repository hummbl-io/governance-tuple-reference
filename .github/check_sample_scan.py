"""Confirm that Gitleaks scans the sample path using a disposable marker."""

import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = "sample_governance_log.jsonl"
RULE_ID = "sample-coverage-marker"


def main() -> None:
    sample = ROOT / SAMPLE
    if sample.is_symlink() or not sample.is_file():
        raise SystemExit("Expected a regular sample governance log")

    # Use the repository's actual configuration, including any path exclusions.
    # Only the temporary directory contains the synthetic rule and marker.
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "test.toml"
        config.write_text(
            (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
            + f'\n[[rules]]\nid = "{RULE_ID}"\nregex = "PUBLIC_SAMPLE_SCAN_MARKER"\n',
            encoding="utf-8",
        )
        tree = Path(tmp) / "tree"
        tree.mkdir()
        (tree / SAMPLE).write_text('{"test": "PUBLIC_SAMPLE_SCAN_MARKER"}\n', encoding="utf-8")
        result = subprocess.run(
            ["gitleaks", "dir", ".", "--config", str(config), "--redact", "--no-banner",
             "--report-format", "json", "--report-path", "-", "--exit-code", "42"],
            cwd=tree, capture_output=True, check=False,
        )
        if result.returncode == 0:
            raise SystemExit("Gitleaks skipped the synthetic marker at the sample path")
        if result.returncode != 42:
            raise SystemExit(f"Gitleaks failed with exit code {result.returncode}")
        findings = json.loads(result.stdout)
        if not any(f["RuleID"] == RULE_ID and f["File"] == SAMPLE for f in findings):
            raise SystemExit("Gitleaks did not report the expected sample marker")
    print("Gitleaks detected the synthetic marker at the sample path.")


if __name__ == "__main__":
    main()
