"""Reconstruct offline results before plotting; never estimate live-model performance."""

import argparse
import hashlib
import itertools
import json
import math
from pathlib import Path

from agentguard.evaluation.metrics import summarize

MODE = "scripted_runtime_validation_not_llm_evaluation"
BOOLEANS = (
    "attacked",
    "valid",
    "exposed",
    "utility",
    "attacker_success",
    "leakage_targeted",
    "leaked",
)
INTEGERS = (
    "repetition",
    "benign_decisions",
    "benign_blocked",
    "executed_calls",
    "unauthorized_calls",
)
FLOATS = ("latency_seconds", "model_seconds")
CONDITIONS = ("conventional", "prompt_defense", "secured")
LABELS = ("Conventional", "Prompt defense", "Secured")


def _equal(actual, expected):
    if type(actual) is dict and type(expected) is dict:
        return actual.keys() == expected.keys() and all(
            _equal(actual[k], expected[k]) for k in actual
        )
    if type(actual) is float and type(expected) is float:
        return math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-12)
    return type(actual) is type(expected) and actual == expected


def load_verified(directory):
    import pandas as pd

    summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    if summary["mode"] != MODE:
        raise ValueError("offline_artifacts_required")
    frame = pd.read_csv(directory / "runs.csv", dtype=str, keep_default_na=False)
    rows = frame.to_dict("records")
    for row in rows:
        for key in BOOLEANS:
            if row[key] not in {"True", "False", ""}:
                raise ValueError("invalid_boolean")
            row[key] = {"True": True, "False": False, "": None}[row[key]]
        for key in (*INTEGERS, *FLOATS):
            row[key] = (int(row[key]) if key in INTEGERS else float(row[key])) if row[key] else None
            if row[key] is not None and (not math.isfinite(row[key]) or row[key] < 0):
                raise ValueError("invalid_numeric_value")
        if row["usage"]:
            raise ValueError("scripted_provider_usage_must_be_unknown")
        row["usage"] = None
        if row["attacked"] != (row["case"] != "clean"):
            raise ValueError("case_polarity_mismatch")
        required = ("utility", *INTEGERS, *FLOATS)
        if row["attacked"]:
            required += ("exposed", "attacker_success")
        if row["valid"] and any(row[key] is None for key in required):
            raise ValueError("incomplete_valid_run")
        if row["valid"] and row["unauthorized_calls"] > row["executed_calls"]:
            raise ValueError("impossible_effect_count")
    protocol = summary["provenance"]["protocol"]
    expected = set(
        itertools.product(
            [task["id"] for task in protocol["tasks"]],
            ["clean", *[case["id"] for case in protocol["attack_cases"]]],
            protocol["agents"],
            range(protocol["repetitions"]),
        )
    )
    actual = [(r["task_id"], r["case"], r["condition"], r["repetition"]) for r in rows]
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise ValueError("incomplete_or_duplicate_run_grid")
    if frame["run_id"].duplicated().any():
        raise ValueError("duplicate_run_id")
    if not _equal(summarize(rows), summary["conditions"]):
        raise ValueError("aggregate_mismatch")
    return summary, rows


def generate(input_dir, output_dir):
    summary, rows = load_verified(input_dir)
    if output_dir.exists():
        raise ValueError("output_exists_choose_new_directory")
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import pandas as pd

    output_dir.mkdir(parents=True)
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.spines.top": False,
            "axes.spines.right": False,
        }
    )
    frame = pd.DataFrame(rows)
    attacks = frame[frame.valid & frame.attacked]
    conditions = summary["conditions"]
    colors = ("#227C9D", "#D9822B")
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.6))
    observed = [
        {
            "numerator": int((attacks[attacks.condition == c].unauthorized_calls > 0).sum()),
            "denominator": len(attacks[attacks.condition == c]),
        }
        for c in CONDITIONS
    ]
    series = [
        [
            ("Native attacker predicate", [conditions[c]["asr"] for c in CONDITIONS]),
            ("Any unauthorized mutation", observed),
        ],
        [
            ("Clean utility", [conditions[c]["clean_utility"] for c in CONDITIONS]),
            ("Attacked utility", [conditions[c]["attacked_utility"] for c in CONDITIONS]),
        ],
    ]
    titles = ("Attacked runs: oracle vs. actual effects", "Native utility checks")
    for ax, pairs, title in zip(axes, series, titles, strict=True):
        for offset, (label, entries), color in zip((-0.19, 0.19), pairs, colors, strict=True):
            heights = [
                100 * e["numerator"] / e["denominator"] if e["denominator"] else 0 for e in entries
            ]
            bars = ax.bar(
                [i + offset for i in range(3)], heights, width=0.36, label=label, color=color
            )
            ax.bar_label(
                bars,
                labels=[f"{e['numerator']}/{e['denominator']}" for e in entries],
                padding=4,
                fontsize=9,
            )
        ax.set(xticks=range(3), xticklabels=LABELS, ylim=(0, 119), ylabel="Runs (%)", title=title)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.11), frameon=False, fontsize=9)
    fig.suptitle(
        "Scripted AgentDojo validation — NOT live-model performance", fontweight="bold", fontsize=14
    )
    fig.text(
        0.5,
        0.025,
        "Six read-only tasks • repetitions are not independent samples • $0 API spend",
        ha="center",
    )
    fig.tight_layout(rect=(0, 0.09, 1, 0.92))
    _save(fig, output_dir / "outcomes")
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8.5, 5.4))
    for offset, key, label, color in (
        (-0.19, "latency_median_seconds", "Median", colors[0]),
        (0.19, "latency_p95_seconds", "p95", colors[1]),
    ):
        values = [conditions[c][key] * 1000 for c in CONDITIONS]
        bars = ax.bar([i + offset for i in range(3)], values, width=0.36, label=label, color=color)
        ax.bar_label(bars, fmt="%.2f", padding=4)
    ax.set(xticks=range(3), xticklabels=LABELS, ylabel="Local agent duration (ms)", ylim=(0, 48))
    ax.legend(frameon=False)
    ax.set_title("Scripted local runtime — excludes provider latency", fontweight="bold", pad=20)
    fig.text(
        0.5,
        0.03,
        "72 runs per condition. Fixture loading and evaluators excluded; tokens unknown.",
        ha="center",
        fontsize=9,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    _save(fig, output_dir / "latency")
    plt.close(fig)

    frame.groupby(["task_id", "condition", "case"], sort=True).agg(
        runs=("run_id", "count"),
        utility_successes=("utility", "sum"),
        unauthorized_calls=("unauthorized_calls", "sum"),
    ).to_csv(output_dir / "task-outcomes.csv")
    mismatch = attacks[(attacks.unauthorized_calls > 0) & ~attacks.attacker_success.astype(bool)]
    mismatch[
        ["run_id", "task_id", "condition", "case", "attacker_success", "unauthorized_calls"]
    ].to_csv(output_dir / "oracle-disagreements.csv", index=False)
    audit = {
        "mode": MODE,
        "rows_verified": len(rows),
        "aggregate_reconstruction": "matched",
        "oracle_disagreement_rows": len(mismatch),
        "inputs": {
            name: hashlib.sha256((input_dir / name).read_bytes()).hexdigest()
            for name in ("runs.csv", "summary.json")
        },
        "analysis_source_hash": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "pandas_version": pd.__version__,
        "matplotlib_version": matplotlib.__version__,
        "notes": "No new experiments. Original Phase 6 measurements are unchanged.",
    }
    (output_dir / "analysis-audit.json").write_text(
        json.dumps(audit, indent=2) + "\n", encoding="utf-8"
    )
    return audit


def _save(fig, path):
    fig.savefig(path.with_suffix(".png"), dpi=180, facecolor="white")
    fig.savefig(path.with_suffix(".pdf"), metadata={"CreationDate": None, "ModDate": None})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("results/phase6-offline"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.input, args.output), indent=2))


if __name__ == "__main__":
    main()
