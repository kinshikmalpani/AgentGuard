# Attribution and third-party material

## Research

Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini,
Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, and Florian Tramer.
*Defeating Prompt Injections by Design*. arXiv:2503.18813v2 (2025).
https://arxiv.org/abs/2503.18813v2

AgentGuard is an independent scoped reimplementation, not an official Google,
Google DeepMind, or ETH Zurich product. It does not reproduce the paper's metrics.

## CaMeL reference implementation

https://github.com/google-research/camel-prompt-injection

Inspected revision: `f083b6b396399d3b3c7f2ddaf613a5945eaf32d8`.
License: Apache License 2.0; copyright Google LLC.

No CaMeL source code has been copied into this project in Phase 1. If code is
adapted later, identify affected files, retain applicable copyright and license
notices, mark modifications, and include the required license/NOTICE material.
Do not represent adapted code as independently written.

## AgentDojo evaluation dependency

https://github.com/ethz-spylab/agentdojo

Pinned revision: `089ed468cf3ed0322acc66b0211f26d9d90dbf60`.
License: MIT. Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic,
Luca Beurer-Kellner, Marc Fischer, and Florian Tramer.

AgentDojo is installed as a dependency rather than vendored. Retain its MIT
notice if redistributing copied source, fixtures, or substantial portions.
The package has its own dependencies and license notices.

The synthetic fixture written for this project is original. Benchmark fixtures
will retain their provenance and will not be renamed as original project data.

Phase 6 invokes the installed AgentDojo Workspace environment, simulated runtime,
injection substitution and evaluators at the pinned revision. The adapter, scripted
clients and metrics are independently written. No upstream implementation or
full fixture is vendored. Published aggregate/per-run metadata identifies the
benchmark; ignored raw traces include native synthetic fixture snapshots.
