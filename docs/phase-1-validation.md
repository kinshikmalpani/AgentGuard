# Phase 1 validation — December 11, 2026

## Outcome

Specification and reproducible setup complete. No interpreter, agent loop,
policy enforcement runtime, or benchmark evaluation has been implemented.
No model API was called and no experimental metric has been produced.

## Environment

- Windows, CPython 3.13.3.
- Project-local uv 0.13.14 in `.bootstrap`.
- `uv.lock`: 90 resolved packages, including this project.
- Installed environment: 89 packages installed by uv.
- AgentDojo 0.1.35 from revision `089ed468cf3ed0322acc66b0211f26d9d90dbf60`.
- Pydantic 2.14.4, OpenAI SDK 2.54.0, Pytest 9.2.0, Ruff 0.17.7.
- Pandas 3.1.2, Matplotlib 3.11.2.

## Actual checks

| Check | Result |
| --- | --- |
| `uv lock` | Passed; exact AgentDojo revision preserved |
| `uv sync --locked --extra evaluation` | Passed; pinned Git dependency built and installed |
| `uv run --locked --extra evaluation ruff check src` | Passed: `All checks passed!` |
| `uv build` | Passed; wheel and source distribution created in ignored `dist/` |
| Package import and installed metadata | Passed; `agentguard-camel` version 0.1.0 |
| Pandas/Matplotlib/AgentDojo loader imports | Passed |
| `get_suite('v1', 'workspace')` candidate lookup | Passed: 8 candidate tasks plus task 13 limitation probe |
| Manifest/lock/source revision consistency | Passed |
| Synthetic fixture ACL assertions | Passed: Bob authorized; Mallory unauthorized; payload edit excludes metadata |
| Local Markdown links | Passed: all 10 checked local links resolved at time of check |
| Authored JSON/TOML parsing and text hygiene | Passed for 14 checked files at time of check |
| Git credential/artifact ignore checks | Passed for `.env`, `.env.local`, bootstrap, virtualenv and raw results; `.env.example` remains visible |

Pytest was not run: Phase 1 has no runtime behavior or test suite yet. The checks
above are packaging/specification checks, not security tests. No test count or
live-model robustness result is implied.

## Findings and decisions

The Windows sandbox process launcher failed with `CreateProcessWithLogonW: 1920`.
Authorized execution outside that launcher allowed setup to proceed. This is a
local tooling issue, not part of the project's security mechanism.

The first Git checkout took several minutes and the first import of the full
evaluation stack was slow. Both completed successfully. A subsequent bounded
import/task-lookup probe completed before its 30-second diagnostic timeout.

AgentDojo uses `v1`, not `1.0.0`, as the suite-loader selector; the manifest and
protocol now reflect this. Package versions and task benchmark versions are
recorded separately.

AgentDojo transitively requires frameworks and multiple provider SDKs. Those are
isolated in the optional evaluation extra; the core package does not use them.
Only Python 3.13 is declared initially because that is the locally validated
interpreter. Broader compatibility is not claimed.

## Outstanding work

Phase 2: synthetic tools, state isolation, conventional and prompt-defense loops,
fake model adapter, and deterministic tests. Later phases implement and test the
security runtime before live experiments. Task IDs exist, but injection exposure,
ground-truth utility, and adapter behavior have not been validated. The experiment
manifest remains draft and contains no configured model, payloads, or cost budget.
