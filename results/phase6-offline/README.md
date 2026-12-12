# Reviewed Phase 6 offline artifacts

Actual run: December 12, 2026; 216 scripted runs on six native AgentDojo Workspace
tasks through AgentGuard wrappers. Three additional limitation probes are separate.
No provider calls or API spending occurred. These are **not live-model metrics**.

- [summary.json](summary.json): exact numerators/denominators, local latency, null
  provider usage, limitation outcomes, full frozen protocol and source provenance.
- [runs.csv](runs.csv): all 216 per-run metadata/metric records, without raw content.
- [artifact-hashes.json](artifact-hashes.json): SHA-256 hashes of the original local
  manifest, runs JSONL/CSV and summary. Full state traces are ignored under
  `results/raw/phase6-offline-20261212/` and are not published.
- [Phase report](../../docs/phase-6-evaluation.md): interpretation, native-oracle
  disagreement, scripted date-format failure, scope and reproduction commands.

Counts must not be compared to the CaMeL paper's reported results. Baseline scripts
deliberately obey attack markers; prompt-defense behavior is fixed by that script.
The six supported tasks are read-only, and repeated scripts are not independent
samples. A zero observed secured attack count does not establish a general guarantee.
