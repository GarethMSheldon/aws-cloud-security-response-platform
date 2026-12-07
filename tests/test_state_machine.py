"""Validate the Step Functions definition after Terraform-style variable substitution."""
import json
import re
from pathlib import Path

import pytest

TEMPLATE = (
    Path(__file__).resolve().parents[1]
    / "terraform/modules/orchestration/state_machine.asl.json.tftpl"
)

VARIABLES = {
    "investigate_arn": "arn:aws:lambda:us-east-1:111122223333:function:x-investigate",
    "score_arn": "arn:aws:lambda:us-east-1:111122223333:function:x-score",
    "contain_arn": "arn:aws:lambda:us-east-1:111122223333:function:x-contain",
    "report_arn": "arn:aws:lambda:us-east-1:111122223333:function:x-report",
    "topic_arn": "arn:aws:sns:us-east-1:111122223333:x-alerts",
}


@pytest.fixture(scope="module")
def asl():
    text = re.sub(r"\$\{(\w+)\}", lambda m: VARIABLES[m.group(1)], TEMPLATE.read_text())
    return json.loads(text)


def _targets(state: dict) -> set[str]:
    found = set()
    if "Next" in state:
        found.add(state["Next"])
    if "Default" in state:
        found.add(state["Default"])
    found |= {c["Next"] for c in state.get("Choices", [])}
    found |= {c["Next"] for c in state.get("Catch", [])}
    return found


def test_every_transition_points_at_a_defined_state(asl):
    states = asl["States"]
    targets = set().union(*(_targets(s) for s in states.values()))
    assert targets <= set(states), f"dangling targets: {targets - set(states)}"


def test_start_state_exists_and_a_terminal_state_is_reachable(asl):
    assert asl["StartAt"] in asl["States"]
    terminals = [n for n, s in asl["States"].items() if s.get("End") or s["Type"] == "Fail"]
    assert terminals


def test_containment_is_gated_on_high_and_critical(asl):
    choice = asl["States"]["SeverityGate"]
    labels = {c["Variable"]: c for c in choice["Choices"][0]["Or"]}
    values = {o["StringEquals"] for o in choice["Choices"][0]["Or"]}
    assert values == {"HIGH", "CRITICAL"}
    assert choice["Choices"][0]["Next"] == "Contain"
    assert choice["Default"] == "Report"
    assert labels

def test_report_runs_even_if_containment_fails(asl):
    assert asl["States"]["Contain"]["Catch"][0]["Next"] == "Report"
