# GitHub Actions Runners Compliance Plugin
import re
from typing import Dict, Any, List
from fortress_sentinel_engine.plugins.base import BasePolicyPlugin

class GithubActionsRunnersPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "github_actions_runners"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        return isinstance(policy_data, dict)

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        findings = []
        remediations = []
        risk_score = 0.0
        
        runners = context.get("runners", [])
        for runner in runners:
            name = runner.get("name", "unknown")
            is_self_hosted = runner.get("self_hosted", False)
            privileged = runner.get("privileged", False)
            labels = runner.get("labels", [])
            
            if is_self_hosted:
                if privileged:
                    findings.append(f"Self-hosted runner '{name}' is configured as privileged (container escape vulnerability).")
                    risk_score += 45.0
                    remediations.append(f"Configure self-hosted runner '{name}' with non-root permissions and block privileged access.")
                if "production" in labels and not runner.get("ephemeral", False):
                    findings.append(f"Non-ephemeral self-hosted runner '{name}' has access to production label (persistence threat).")
                    risk_score += 25.0
                    remediations.append(f"Configure '{name}' as ephemeral runner so it is destroyed after each run.")

        risk_score = max(0.0, min(100.0, risk_score))
        severity = "high" if risk_score >= 40.0 else "medium" if risk_score >= 15.0 else "info"
        
        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "checks_run": len(runners) * 2
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {"runner_idle_timeout_sec": 600}

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [{"resource": "github.runner.*", "effect": "allow"}]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {"frameworks": ["OWASP Top 10 CI/CD"], "control_ids": ["CICD-SEC-4"]}

    def get_troubleshooting_tips(self) -> List[str]:
        return ["Prefer GitHub-hosted runners.", "For self-hosted, use isolated ephemeral VM instances."]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {"max_runner_concurrency": 20.0}
