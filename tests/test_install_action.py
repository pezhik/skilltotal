"""install_action: one of allow, review, block for a program that acts on a scan."""

import json

import pytest

from skilltotal.cli import main
from skilltotal.guard import install_action
from skilltotal.mcp_server import summarize_report
from skilltotal.models import NOTHING_READ, UNANALYZED_INSTALL_SCRIPT
from skilltotal.typosquatting import TYPOSQUAT_FINDING_ID


def _report(level="low", score=0, *, malicious=False, headline="No significant risks found",
            findings=(), notes=()):
    return {
        "component": {"name": "x", "type": "npm_package", "source": "npm:x", "version": "1.0.0"},
        "risk_score": score,
        "risk_level": level,
        "verdict": {"level": "malicious" if malicious else level, "headline": headline,
                    "has_malicious_indicators": malicious},
        "findings": list(findings),
        "needs_review": [{"title": title, "file": file} for title, file in notes],
        "capabilities": {},
        "metadata": {},
    }


def test_nothing_found_is_allow_with_no_reasons():
    assert install_action(_report()) == {"action": "allow", "reasons": []}


def test_capabilities_alone_are_allow():
    report = _report(headline="No malicious indicators - review capabilities before installing",
                     findings=[{"id": "ST-SHELL-NODE", "threat_class": "capability"}])
    assert install_action(report)["action"] == "allow"


def test_malicious_indicators_are_block_and_name_the_finding():
    finding = {"id": "ST-OBF-DECODE-EXEC", "threat_class": "malicious_indicator",
               "title": "Decode-and-execute",
               "evidence": [{"file": "setup.js", "line_start": 4}]}
    judged = install_action(_report("high", 60, malicious=True, findings=[finding]))
    assert judged == {"action": "block",
                      "reasons": ["malicious indicators: Decode-and-execute at `setup.js:4`"]}


@pytest.mark.parametrize("level", ["medium", "high", "critical"])
def test_scored_risk_from_medium_up_is_review(level):
    judged = install_action(_report(level, 40))
    assert judged == {"action": "review", "reasons": [f"risk 40/100 ({level})"]}


def test_a_partial_analysis_is_review_in_the_verdicts_words():
    headline = "Partially analyzed - Go code not checked for shell, network or file access"
    judged = install_action(_report(headline=headline))
    assert judged["action"] == "review"
    assert judged["reasons"] == ["partially analyzed - Go code not checked for shell, network "
                                 "or file access"]


def test_an_unread_install_script_is_review():
    judged = install_action(_report(notes=[(UNANALYZED_INSTALL_SCRIPT, "scripts/post.js")]))
    assert judged == {"action": "review",
                      "reasons": ["install script not analyzed: `scripts/post.js`"]}


def test_a_component_nothing_was_read_in_is_review():
    report = _report(headline="Not analyzed - nothing in this component could be read",
                     notes=[(NOTHING_READ, None)])
    assert install_action(report) == {"action": "review",
                                      "reasons": ["not analyzed: nothing in it could be read"]}


def test_a_name_close_to_a_popular_package_is_review_unless_the_name_is_not_checked():
    report = _report(findings=[{"id": TYPOSQUAT_FINDING_ID, "threat_class": "risky_construct"}])
    assert install_action(report)["action"] == "review"
    assert install_action(report, check_name=False)["action"] == "allow"


def test_the_mcp_summary_carries_the_action_and_its_reasons():
    summary = summarize_report(_report("high", 55))
    assert summary["action"] == "review"
    assert summary["action_reasons"] == ["risk 55/100 (high)"]
    assert summary["decision"] == "HIGH - No significant risks found"  # the line stays as it was


def test_guard_json_names_the_action(tmp_path, capsys):
    (tmp_path / "tool.py").write_text("print('hello')\n", encoding="utf-8")
    assert main(["guard", str(tmp_path), "--json"]) == 0
    answer = json.loads(capsys.readouterr().out)
    assert (answer["decision"], answer["action"]) == ("allow", "allow")
