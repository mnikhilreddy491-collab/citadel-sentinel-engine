import pytest
from fortress_sentinel_engine.plugins.github_actions_runners import GithubActionsRunnersPlugin

def test_github_runners_compliance():
    plugin = GithubActionsRunnersPlugin()
    ctx = {
        "runners": [
            {"name": "runner-1", "self_hosted": True, "privileged": True, "labels": ["production"]},
            {"name": "runner-2", "self_hosted": True, "privileged": False, "labels": ["production"], "ephemeral": True}
        ]
    }
    res = plugin.check_plugin_compliance(ctx)
    assert res["compliant"] is False
    assert len(res["findings"]) == 2

def test_github_runners_validation():
    plugin = GithubActionsRunnersPlugin()
    assert plugin.validate_policy_schema({}) is True

def test_github_runners_no_runners():
    plugin = GithubActionsRunnersPlugin()
    res = plugin.check_plugin_compliance({"runners": []})
    assert res["compliant"] is True
    assert res["checks_run"] == 0
