import pytest
from fortress_sentinel_engine.plugins.terraform_security import TerraformSecurityPlugin

def test_terraform_security_compliance():
    plugin = TerraformSecurityPlugin()
    ctx = {
        "security_groups": [
            {
                "name": "db_sg",
                "rules": [{"port": 5432, "cidr_blocks": ["0.0.0.0/0"]}]
            },
            {
                "name": "admin_sg",
                "rules": [{"port": "*", "cidr_blocks": ["0.0.0.0/0"]}]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx)
    assert res["compliant"] is False
    assert len(res["findings"]) == 2

def test_terraform_security_validation():
    plugin = TerraformSecurityPlugin()
    assert plugin.validate_policy_schema({}) is True

def test_terraform_security_no_groups():
    plugin = TerraformSecurityPlugin()
    res = plugin.check_plugin_compliance({"security_groups": []})
    assert res["compliant"] is True
    assert res["checks_run"] == 0
