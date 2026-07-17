import pytest
from fortress_sentinel_engine.plugins.snowflake_policies import SnowflakePoliciesPlugin

def test_snowflake_policies_compliance():
    plugin = SnowflakePoliciesPlugin()
    ctx_compliant = {
        "tables": [
            {
                "name": "CUSTOMER_DATA",
                "owner_role": "DATA_ENGINEER",
                "columns": [
                    {"name": "EMAIL", "tag": "PII", "masking_policy": "MASK_EMAIL_VAL"},
                    {"name": "ID", "tag": "NONE"}
                ]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx_compliant)
    assert res["compliant"] is True
    assert len(res["findings"]) == 0
    
    ctx_non_compliant = {
        "tables": [
            {
                "name": "TRANSACTIONS",
                "owner_role": "ACCOUNTADMIN",
                "columns": [
                    {"name": "CARD_NUMBER", "tag": "CREDIT_CARD"}
                ]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx_non_compliant)
    assert res["compliant"] is False
    assert len(res["findings"]) == 2

def test_snowflake_policies_validation():
    plugin = SnowflakePoliciesPlugin()
    assert plugin.validate_policy_schema({"rules": []}) is True
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"rules": "not_a_list"}) is False

def test_snowflake_policies_no_tables():
    plugin = SnowflakePoliciesPlugin()
    res = plugin.check_plugin_compliance({"tables": []})
    assert res["compliant"] is True
    assert res["checks_run"] == 0
