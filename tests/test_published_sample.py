"""Keep the published fixture consistent with the reviewer guide."""

from pathlib import Path

from verify_chain import verify_path


def test_published_sample_has_50_verified_entries():
    sample = Path(__file__).resolve().parents[1] / "sample_governance_log.jsonl"
    valid, _, count = verify_path(sample)
    assert valid
    assert count == 50
