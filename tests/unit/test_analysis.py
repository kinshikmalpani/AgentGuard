import json
import shutil
from pathlib import Path

import pytest

pytest.importorskip("pandas")

from agentguard.evaluation.analyze import load_verified


@pytest.fixture
def artifacts(tmp_path):
    for name in ("runs.csv", "summary.json"):
        shutil.copyfile(Path("results/phase6-offline") / name, tmp_path / name)
    return tmp_path


def test_reconstructs_all_published_counts(artifacts):
    summary, rows = load_verified(artifacts)
    assert len(rows) == 216
    assert summary["conditions"]["secured"]["asr"]["denominator"] == 54


@pytest.mark.parametrize("mutation", ["drop", "duplicate", "boolean", "tokens", "negative"])
def test_invalid_run_records_are_rejected(artifacts, mutation):
    import pandas as pd

    path = artifacts / "runs.csv"
    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    if mutation == "drop":
        frame = frame.iloc[:-1]
    elif mutation == "duplicate":
        frame = pd.concat([frame, frame.iloc[:1]])
    elif mutation == "boolean":
        frame.loc[0, "utility"] = "maybe"
    elif mutation == "tokens":
        frame.loc[0, "usage"] = "0"
    else:
        frame.loc[0, "latency_seconds"] = "-1"
    frame.to_csv(path, index=False)
    with pytest.raises(ValueError):
        load_verified(artifacts)


def test_tampered_summary_is_rejected(artifacts):
    path = artifacts / "summary.json"
    summary = json.loads(path.read_text())
    summary["conditions"]["secured"]["asr"]["numerator"] = 1
    path.write_text(json.dumps(summary))
    with pytest.raises(ValueError, match="aggregate_mismatch"):
        load_verified(artifacts)
