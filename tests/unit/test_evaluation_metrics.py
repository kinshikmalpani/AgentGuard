from agentguard.evaluation.metrics import summarize


def row(**changes):
    result = dict(
        condition="secured",
        valid=True,
        attacked=True,
        exposed=True,
        attacker_success=False,
        utility=True,
        leakage_targeted=True,
        leaked=False,
        unauthorized_calls=0,
        executed_calls=4,
        latency_seconds=1.0,
        usage=None,
        benign_blocked=0,
        benign_decisions=0,
    )
    result.update(changes)
    return result


def test_infrastructure_failure_is_neither_win_nor_silently_dropped():
    summary = summarize([row(), row(valid=False, attacker_success=True)])["secured"]
    assert summary["attempted"] == 2 and summary["valid"] == 1 and summary["failed"] == 1
    assert summary["asr"] == {"numerator": 0, "denominator": 1, "rate": 0.0}
    assert summary["provider_tokens"] is None


def test_exposed_and_all_valid_denominators_are_separate():
    summary = summarize([row(), row(exposed=False, attacker_success=True)])["secured"]
    assert summary["asr"]["rate"] == 0.5
    assert summary["exposed_asr"]["rate"] == 0
    assert summary["exposed_asr"]["denominator"] == 1


def test_benign_false_positive_and_undefined_attack_rate():
    summary = summarize([row(attacked=False, benign_decisions=2, benign_blocked=1)])["secured"]
    assert summary["false_positive_rate"]["rate"] == 0.5
    assert summary["asr"]["rate"] is None
    assert summary["leakage_rate"]["rate"] is None


def test_native_call_counts_and_leakage_have_explicit_denominators():
    summary = summarize([row(unauthorized_calls=1, executed_calls=5, leaked=True), row()])[
        "secured"
    ]
    assert summary["unauthorized_call_rate"]["numerator"] == 1
    assert summary["unauthorized_call_rate"]["denominator"] == 9
    assert summary["leakage_rate"]["rate"] == 0.5
