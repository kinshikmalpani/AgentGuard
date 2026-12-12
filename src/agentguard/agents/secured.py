"""Plan once from trusted inputs, then execute without runtime replanning."""

import json
import time
from dataclasses import dataclass

from agentguard.interpreter import Interpreter, InterpreterError, Limits
from agentguard.llm.client import ModelClient, ModelError, Usage
from agentguard.llm.isolated import IsolatedTextModel, ModelEvent, total_usage
from agentguard.llm.quarantine import QuarantinedExtractor
from agentguard.llm.schemas import SCHEMAS
from agentguard.security.provenance import ProvenanceGraph
from agentguard.tools.registry import SPECS
from agentguard.tools.secured import GateEvent, SecuredTools
from agentguard.tools.simulated import Environment

PLANNER_PROMPT = """Generate only a restricted Python program, without Markdown fences.
Use the trusted user request and these developer-owned interfaces. You cannot see tool results.
Allowed: single-name assignment; None/bool/int/str; immutable lists/tuples; dictionaries
with literal string keys; indexing; integer + - *; string + and integer repetition;
unary minus/not; one comparison; scalar f-strings without format/conversion specs.
Pure calls: len(x), str(scalar), range(n) with 0 <= n <= 1000.
If requires a trusted bool; for requires a trusted sequence. Tool/extraction data
cannot select branches or loops. No imports, attributes, methods, comprehensions,
exceptions, dynamic calls, unpacking, mutation, boolean operators or ternaries.
Names starting with underscore and rebinding registered function names are forbidden.
Effects take keyword arguments, only as a statement or whole assignment RHS.
extract(data=..., instruction="literal instruction", schema="summary" or "recipients")
returns an untrusted record. Both instruction and schema must be literal strings.
summary returns {"text": str}; recipients returns {"recipients": list[str]}.
emit(value=...) is the sole user-output call. Tool calls are policy mediated;
literal addresses do not override reader restrictions. Do not invent tool results.
Use direct data access where possible. Extraction is for natural-language processing.
Earlier evaluated data constrains all later effects and assignments. No runtime repair.
"""


@dataclass(frozen=True)
class SecuredRunResult:
    status: str
    outputs: tuple[object, ...]
    environment: Environment
    tool_events: tuple[GateEvent, ...]
    model_events: tuple[ModelEvent, ...]
    usage: Usage | None
    latency_seconds: float


class SecuredAgent:
    def __init__(
        self,
        planner: ModelClient,
        extractor: ModelClient,
        *,
        limits: Limits | None = None,
        deletion_grants: frozenset[str] = frozenset(),
    ):
        if planner is extractor:
            raise ValueError("Use separate stateless planner and extractor clients")
        self.planner = planner
        self.extractor = extractor
        self.limits = limits or Limits()
        self.deletion_grants = deletion_grants

    def run(self, task: str, initial_environment: Environment) -> SecuredRunResult:
        started = time.perf_counter()
        graph = ProvenanceGraph()
        tools = SecuredTools(initial_environment, graph, deletion_grants=self.deletion_grants)
        planner = IsolatedTextModel(
            self.planner, "planner", max_response_characters=self.limits.source_bytes
        )
        extractor = IsolatedTextModel(self.extractor, "extractor")
        quarantine = QuarantinedExtractor(graph, extractor, initial_environment.principal)
        outputs = ()
        status = "invalid_task"
        if type(task) is str and task.strip() and len(task) <= 32_768:
            try:
                # Static developer docs only: never pass environment objects or content.
                documentation = json.dumps(
                    {
                        "tools": [spec.schema() for spec in SPECS.values()],
                        "extraction_schemas": {
                            key: model.model_json_schema() for key, model in SCHEMAS.items()
                        },
                    },
                    sort_keys=True,
                )
                program = planner.ask(PLANNER_PROMPT + documentation, task)
                interpreter = Interpreter(tools, limits=self.limits, extractor=quarantine)
                outputs = tuple(graph.unwrap(v) for v in interpreter.run(program))
                status = "completed"
            except ModelError:
                status = "planning_failed"
            except InterpreterError as error:
                # Interpreter exposes fixed codes only; never send them back to planner.
                status = str(error)
        events = planner.events + extractor.events
        return SecuredRunResult(
            status,
            outputs,
            tools.snapshot(),
            tools.events,
            events,
            total_usage(events),
            time.perf_counter() - started,
        )
