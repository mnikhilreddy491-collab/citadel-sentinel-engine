import pytest
from fortress_sentinel_engine.plugins.aws_kms_rotation import AwsKmsRotationPlugin

def test_aws_kms_rotation_compliance():
    plugin = AwsKmsRotationPlugin()
    ctx = {
        "keys": [
            {"key_id": "k1", "enabled": True, "key_rotation_enabled": True, "key_manager": "CUSTOMER"},
            {"key_id": "k2", "enabled": True, "key_rotation_enabled": False, "key_manager": "CUSTOMER"}
        ]
    }
    res = plugin.check_plugin_compliance(ctx)
    assert res["compliant"] is False
    assert len(res["findings"]) == 1
    assert "k2" in res["findings"][0]

def test_aws_kms_rotation_validation():
    plugin = AwsKmsRotationPlugin()
    assert plugin.validate_policy_schema({}) is True

def test_aws_kms_rotation_no_keys():
    plugin = AwsKmsRotationPlugin()
    res = plugin.check_plugin_compliance({"keys": []})
    assert res["compliant"] is True
    assert res["checks_run"] == 0
