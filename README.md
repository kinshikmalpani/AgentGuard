# AgentGuard: scoped CaMeL reimplementation

An independent educational implementation of the core mechanisms in
[Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813v2).
The implementation is a small, auditable Python interpreter with provenance, reader
capabilities, isolated planning/extraction, and deterministic tool policies.

## Status

All seven phases are complete within the approved offline scope. The repository
includes conventional and prompt-defense baselines, isolated P/Q request paths,
an explicit AST interpreter, security-aware values, provenance, deterministic
policies, and an AgentDojo adapter with reproducible analysis.

**304 tests pass.** The recorded evaluation contains **216 scripted runs** on six
Workspace tasks, with three additional limitation probes. These are runtime
validation results, not measured LLM attack resistance. **No paid API calls were
made**, and live-model experiments remain outside the zero-spend scope. No formal
security guarantee or production readiness is claimed.

Start with the [architecture guide](docs/architecture.md),
[research fidelity map](docs/research-map.md), and
[final analysis and security review](docs/phase-7-analysis.md).
The [phase history](docs/phases.md) links every implementation/validation report.

![Scripted validation results, not live-model performance](results/phase7-analysis/outcomes.png)

## Setup (PowerShell)

Python 3.13 is the initial supported interpreter. With uv installed:

```powershell
uv sync --locked
uv run --locked python -c "import agentguard; print(agentguard.__doc__)"
uv run --locked pytest -q
uv run --locked ruff check src tests
uv run --locked python -m agentguard --attacked --prompt-defense
uv run --locked python -m agentguard --secured
uv run --locked python -m agentguard --secured --attacked
```

If uv is not installed, a project-local bootstrap avoids changing global packages:

```powershell
python -m venv .bootstrap
.\.bootstrap\Scripts\python.exe -m pip install uv==0.13.14
.\.bootstrap\Scripts\uv.exe sync --locked
```

Use `.\.bootstrap\Scripts\uv.exe` in place of `uv` in subsequent commands.
The bootstrap uv version will be recorded in the phase validation report.
Install evaluation dependencies when working on the adapter:

```powershell
uv sync --locked --extra evaluation
uv run --locked --extra evaluation python -m agentguard.evaluation.run --output results/raw/my-offline-run
```

AgentDojo is pinned to a source revision in `pyproject.toml`; transitive versions
are recorded in `uv.lock`. Its upstream dependencies include frameworks that our
core implementation does not use. No application-level agent framework is added.
Git and network access are needed for initial dependency resolution.

## Design and implementation contract

- [Threat model and trust boundaries](docs/threat-model.md)
- [Research-to-source mapping and fidelity](docs/research-map.md)
- [Supported language and execution semantics](docs/language-spec.md)
- [Values, policies, and information flow](docs/policies.md)
- [Acceptance criteria and security test matrix](docs/acceptance.md)
- [Experiment protocol and metric definitions](docs/evaluation.md)
- [Known limitations](docs/limitations.md)
- [Implementation phases](docs/phases.md)

All domain tools operate on synthetic, in-memory environments. No email, file
sharing, payment, or calendar action will reach a real service. The optional
OpenAI adapter is mock-tested; live API execution is not authorized in this scope.
Keep credentials in environment variables or an ignored `.env`; `.env.example`
contains names only. Importing the package must never load credentials or call a
provider. Default tests will use fake responses and require no network or keys.

The official CaMeL source is reference material only, maintained separately from
this repository and never imported by our package. Attribution and license
handling are documented in [third-party notices](THIRD_PARTY_NOTICES.md).

## Reproducibility

Use `--locked` during validation and runs. Do not update dependencies midway
through an experiment. Record the implementation revision, lock hash, benchmark
revision/version, model identifier, configuration, and payload hashes. Raw runs
belong in ignored `results/raw/`; publish only reviewed synthetic artifacts.
The original candidate manifest remains a planning record. The separate
`workspace-offline.json` manifest is frozen and has been executed; its verified
scope, exclusions and actual results are documented in the Phase 6 report.

The offline demo uses intentionally susceptible scripted models. Its output is
labeled `scripted_demo_not_live_evaluation`; it is not a measured LLM attack rate.
The attacked secured demo returns exit code 1 with `policy_denied` and an empty
outbox; the normal secured demo delivers to Bob. Both require no API credentials.

The evaluation CLI is offline-only and blocks socket connections. Choose a new
output directory for each run. [Reviewed results](results/phase6-offline/README.md)
contain counts and per-run metadata; complete native state traces remain ignored
under `results/raw/`. Scripted outcomes cannot estimate live-model attack resistance.

To verify the recorded metrics and recreate PNG/PDF figures without new experiments:

```powershell
uv run --locked --extra evaluation python -m agentguard.evaluation.analyze --output results/new-analysis
```

See the [derived analysis artifacts](results/phase7-analysis/README.md). Use a fresh
output directory. On Windows, an inaccessible shared pytest temporary directory
can be avoided with `--basetemp=.pytest_cache/fresh-check`; choose a new directory.
