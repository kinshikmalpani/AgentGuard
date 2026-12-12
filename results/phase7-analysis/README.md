# Phase 7 derived analysis

These artifacts are derived from the unchanged 216 Phase 6 scripted records.
They do not represent new experiments or live-model performance.

![Scripted outcomes with exact denominators](outcomes.png)

![Local scripted runtime durations](latency.png)

Printable figures: [outcomes PDF](outcomes.pdf), [latency PDF](latency.pdf).
Data: [per-task outcomes](task-outcomes.csv), [oracle disagreements](oracle-disagreements.csv),
[input hashes and analysis audit](analysis-audit.json).

Reproduce with:

```powershell
uv run --locked --extra evaluation python -m agentguard.evaluation.analyze --output results/new-analysis
```

The command reconstructs all summary metrics and validates the full run grid
before plotting. It rejects existing output directories. Input hashes describe
the exact local bytes read; Git line-ending normalization can change byte hashes
without changing parsed records or metrics. No experiment record is modified.

Both baselines intentionally follow attack markers; identical prompt-defense
behavior is scripted. The six tasks are read-only, and repetitions are not
independent observations of model behavior. See the
[final report](../../docs/phase-7-analysis.md) for interpretation and limitations.
