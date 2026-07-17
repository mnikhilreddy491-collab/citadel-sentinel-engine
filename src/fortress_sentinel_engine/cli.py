import os
import json
import click


from fortress_sentinel_engine.plugins.snowflake_policies import SnowflakePoliciesPlugin
from fortress_sentinel_engine.plugins.aws_kms_rotation import AwsKmsRotationPlugin
from fortress_sentinel_engine.plugins.terraform_security import TerraformSecurityPlugin
from fortress_sentinel_engine.plugins.github_actions_runners import GithubActionsRunnersPlugin
from fortress_sentinel_engine.core.reconciler import PolicyReconciler
from fortress_sentinel_engine.core.visualizer import GraphVisualizer
from fortress_sentinel_engine.core.exceptions import PolicyError, ResolutionError

# Import all 20 compliance plugins
from fortress_sentinel_engine.plugins.auth0_rules import Auth0RulesPolicyPlugin
from fortress_sentinel_engine.plugins.aws_iam import AwsIamPolicyPlugin
from fortress_sentinel_engine.plugins.azure_rbac import AzureRbacPolicyPlugin
from fortress_sentinel_engine.plugins.cloudflare_waf import CloudflareWafPolicyPlugin
from fortress_sentinel_engine.plugins.datadog_alerts import DatadogAlertsPolicyPlugin
from fortress_sentinel_engine.plugins.docker_security import DockerSecurityPolicyPlugin
from fortress_sentinel_engine.plugins.gcp_iam import GcpIamPolicyPlugin
from fortress_sentinel_engine.plugins.github_actions import GithubActionsPolicyPlugin
from fortress_sentinel_engine.plugins.hashicorp_nomad import NomadJobPolicyPlugin
from fortress_sentinel_engine.plugins.istio_authorization import IstioAuthorizationPolicyPlugin
from fortress_sentinel_engine.plugins.jenkins_pipelines import JenkinsPipelinesPolicyPlugin
from fortress_sentinel_engine.plugins.k8s_rbac import K8sRbacPolicyPlugin
from fortress_sentinel_engine.plugins.keycloak_client import KeycloakClientPolicyPlugin
from fortress_sentinel_engine.plugins.mysql_grants import MySqlGrantsPolicyPlugin
from fortress_sentinel_engine.plugins.nginx_ingress import NginxIngressPolicyPlugin
from fortress_sentinel_engine.plugins.okta_auth import OktaAuthPolicyPlugin
from fortress_sentinel_engine.plugins.postgres_db import PostgresDbPolicyPlugin
from fortress_sentinel_engine.plugins.redis_acls import RedisAclsPolicyPlugin
from fortress_sentinel_engine.plugins.slack_notify import SlackNotifyPolicyPlugin
from fortress_sentinel_engine.plugins.vault_secrets import VaultSecretsPolicyPlugin

# Define PLUGINS_MAP containing instances of all 20 plugins
PLUGINS_MAP = {
    "auth0_rules": Auth0RulesPolicyPlugin(),
    "aws_iam": AwsIamPolicyPlugin(),
    "azure_rbac": AzureRbacPolicyPlugin(),
    "cloudflare_waf": CloudflareWafPolicyPlugin(),
    "datadog_alerts": DatadogAlertsPolicyPlugin(),
    "docker_security": DockerSecurityPolicyPlugin(),
    "gcp_iam": GcpIamPolicyPlugin(),
    "github_actions": GithubActionsPolicyPlugin(),
    "hashicorp_nomad": NomadJobPolicyPlugin(),
    "istio_authorization": IstioAuthorizationPolicyPlugin(),
    "jenkins_pipelines": JenkinsPipelinesPolicyPlugin(),
    "k8s_rbac": K8sRbacPolicyPlugin(),
    "keycloak_client": KeycloakClientPolicyPlugin(),
    "mysql_grants": MySqlGrantsPolicyPlugin(),
    "nginx_ingress": NginxIngressPolicyPlugin(),
    "okta_auth": OktaAuthPolicyPlugin(),
    "postgres_db": PostgresDbPolicyPlugin(),
    "redis_acls": RedisAclsPolicyPlugin(),
    "slack_notify": SlackNotifyPolicyPlugin(),
    "vault_secrets": VaultSecretsPolicyPlugin(),

    "snowflake_policies": SnowflakePoliciesPlugin(),
    "aws_kms_rotation": AwsKmsRotationPlugin(),
    "terraform_security": TerraformSecurityPlugin(),
    "github_actions_runners": GithubActionsRunnersPlugin(),
}

def decrypt_value(val):
    if isinstance(val, str):
        return val.replace("vault:sealed:", "")
    return val

def decrypt_dict_in_place(d):
    for k, v in d.items():
        if isinstance(v, dict):
            decrypt_dict_in_place(v)
        elif isinstance(v, list):
            d[k] = [decrypt_value(x) for x in v]
        else:
            d[k] = decrypt_value(v)
    return d

@click.group()
@click.option('-d', '--directory', '--policies-dir', 'policies_dir', 
              type=click.Path(exists=True, file_okay=False, dir_okay=True), 
              required=False, help="Directory containing policy files.")
@click.pass_context
def main(ctx, policies_dir):
    ctx.ensure_object(dict)
    ctx.obj['policies_dir'] = policies_dir

@main.command()
@click.argument('service_policy_id')
@click.option('-e', '--env', 'envs', multiple=True, type=str, help="Environment variables in KEY=VAL format.")
@click.option('--decrypt', is_flag=True, help="Decrypt sealed vault secrets.")
@click.pass_context
def reconcile(ctx, service_policy_id, envs, decrypt):
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified via -d/--policies-dir option.")
    
    env_vars = {}
    for item in envs:
        if "=" not in item:
            raise click.UsageError(f"Environment variable '{item}' must be in KEY=VAL format.")
        k, v = item.split("=", 1)
        env_vars[k.strip()] = v.strip()

    try:
        reconciler = PolicyReconciler(policies_dir)
        reconciled = reconciler.reconcile(service_policy_id, env_vars)
        
        # Format the reconciled results
        secrets = reconciled.get("secrets", {})
        if decrypt:
            secrets = decrypt_dict_in_place(dict(secrets))
            
        result = {
            "secrets": secrets,
            "rules": reconciled.get("rules", [])
        }
    except Exception as e:
        click.echo(f"Reconciliation Error: {str(e)}", err=True)
        ctx.exit(1)
        
    click.echo("Successfully reconciled policy:")
    click.echo(json.dumps(result, indent=2))

@main.command()
@click.argument('service_policy_id')
@click.argument('resource')
@click.pass_context
def check(ctx, service_policy_id, resource):
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
    
    try:
        reconciler = PolicyReconciler(policies_dir)
        allowed = reconciler.is_allowed(service_policy_id, resource)
    except Exception as e:
        click.echo(f"Check Error: {str(e)}", err=True)
        ctx.exit(1)
        
    if allowed:
        click.echo("ACCESS ALLOWED")
        ctx.exit(0)
    else:
        click.echo("ACCESS DENIED")
        ctx.exit(2)

@main.command()
@click.argument('service_policy_id')
@click.option('-p', '--plugin', 'plugin_filter', type=str, help="Audit against a specific plugin.")
@click.pass_context
def audit(ctx, service_policy_id, plugin_filter):
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
    
    try:
        reconciler = PolicyReconciler(policies_dir)
        mro = reconciler.get_mro(service_policy_id)
        
        # Merge all plugins configuration from target policy and parent policies in MRO
        merged_plugins_config = {}
        for pid in reversed(mro):
            p_data = reconciler._load_policy(pid)
            # Check for config in root properties or plugins_config
            for k in PLUGINS_MAP:
                if k in p_data:
                    merged_plugins_config[k] = p_data[k]
            p_cfg = p_data.get("plugins_config", {})
            for k, v in p_cfg.items():
                if k in PLUGINS_MAP:
                    merged_plugins_config[k] = v
                    
        # Filter plugin if specified
        plugins_to_check = {}
        if plugin_filter:
            if plugin_filter not in PLUGINS_MAP:
                raise click.UsageError(f"Plugin '{plugin_filter}' is not a recognized compliance plugin.")
            if plugin_filter in merged_plugins_config:
                plugins_to_check[plugin_filter] = merged_plugins_config[plugin_filter]
            else:
                # If filtered but not configured, we can still audit with an empty dictionary config
                plugins_to_check[plugin_filter] = {}
        else:
            plugins_to_check = merged_plugins_config
            
        if not plugins_to_check:
            click.echo("Audit completed successfully (no plugins configured for audit)")
            ctx.exit(0)

        any_non_compliant = False
        audit_results = []
        for plugin_name, plug_config in plugins_to_check.items():
            plug_instance = PLUGINS_MAP[plugin_name]
            
            # Run compliance check
            res = plug_instance.check_plugin_compliance(plug_config)
            
            if res.get("compliant", True):
                audit_results.append((plugin_name, True, []))
            else:
                audit_results.append((plugin_name, False, res.get("findings", [])))
                any_non_compliant = True
    except Exception as e:
        click.echo(f"Audit Error: {str(e)}", err=True)
        ctx.exit(1)

    for plugin_name, compliant, findings in audit_results:
        if compliant:
            click.echo(f"Plugin '{plugin_name}': COMPLIANT")
        else:
            click.echo(f"Plugin '{plugin_name}': NON-COMPLIANT")
            for finding in findings:
                click.echo(f"  - {finding}")
                
    if any_non_compliant:
        ctx.exit(3)
    else:
        click.echo("Audit completed successfully")
        ctx.exit(0)

@main.command()
@click.argument('service_policy_id')
@click.option('--dot', is_flag=True, help="Export as Graphviz DOT format.")
@click.pass_context
def visualize(ctx, service_policy_id, dot):
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
        
    try:
        reconciler = PolicyReconciler(policies_dir)
        visualizer = GraphVisualizer(reconciler.get_mro)
        
        if dot:
            dot_str = visualizer.export_dot_format(service_policy_id, reconciler._load_policy)
        else:
            ascii_str = visualizer.format_mro_ascii(service_policy_id)
    except Exception as e:
        click.echo(f"Visualize Error: {str(e)}", err=True)
        ctx.exit(1)
        
    if dot:
        click.echo(dot_str)
    else:
        click.echo(f"MRO Inheritance Tree for '{service_policy_id}'")
        click.echo(ascii_str)

if __name__ == '__main__':
    main()
