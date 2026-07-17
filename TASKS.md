# 20 Performable SWE-bench/Silver Tasks in Fortress Sentinel Engine

This repository supports 20 distinct SWE-bench style programming, debugging, and policy auditing tasks across core engines, CLI parameters, and compliance plugins.

---

### Core Engine Tasks

#### Task 1: Weighted Tie-Breaker policy prioritization
- **Module**: `src/fortress_sentinel_engine/core/linearizer.py`
- **Description**: Extend custom C3 MRO merge sorting logic to prioritize candidate nodes based on a dynamic `weight` property in policy JSON definitions.
- **Verification**: `tests/test_linearizer.py`

#### Task 2: LRU cache sizing control
- **Module**: `src/fortress_sentinel_engine/core/template.py`
- **Description**: Expose parameters to configure the maximum size of template AST parsing LRU cache via environmental variables (`FORTRESS_AST_CACHE_SIZE`).
- **Verification**: `tests/test_template.py`

#### Task 3: Regex replace template filter validation
- **Module**: `src/fortress_sentinel_engine/core/template.py`
- **Description**: Enforce restriction on maximum length of regex match/replacement strings to prevent catastrophic backtracking.
- **Verification**: `tests/test_template.py`

#### Task 4: Cytoscape node visual styling exports
- **Module**: `src/fortress_sentinel_engine/core/visualizer.py`
- **Description**: Add visual coloring nodes features in Cytoscape JSON output based on policy inherit depth level.
- **Verification**: `tests/test_visualizer.py`

#### Task 5: Parent loop tracker execution
- **Module**: `src/fortress_sentinel_engine/core/template.py`
- **Description**: Extend `loop.parent` to track indexing scopes in deep multi-nested loops (3+ levels).
- **Verification**: `tests/test_template.py`

#### Task 6: Secret seal decryption hooks
- **Module**: `src/fortress_sentinel_engine/core/reconciler.py`
- **Description**: Integrate dynamic decryption hooks during secret loading to handle custom kms/vault values.
- **Verification**: `tests/test_reconciler.py`

---

### CLI & Integrations

#### Task 7: Schema auto-fix parameters
- **Module**: `src/fortress_sentinel_engine/cli.py`
- **Description**: Support `--fix` flag on the CLI audit command to auto-generate remediated files.
- **Verification**: `tests/test_cli.py`

#### Task 8: Export policy validation JSON schemas
- **Module**: `src/fortress_sentinel_engine/cli.py`
- **Description**: Add the `export-schema` CLI command to print formal JSON schema models.
- **Verification**: `tests/test_cli.py`

---

### Security Auditing Plugins

#### Task 9: AWS IAM MFA enforcement audit
- **Module**: `src/fortress_sentinel_engine/plugins/aws_iam.py`
- **Description**: Flag admin actions when no MFA check condition is present.
- **Verification**: `tests/test_plugin_aws_iam.py`

#### Task 10: GCP Service Account key rotation check
- **Module**: `src/fortress_sentinel_engine/plugins/gcp_iam.py`
- **Description**: Enforce GCP key rotation limits check (maximum 90 days).
- **Verification**: `tests/test_plugin_gcp_iam.py`

#### Task 11: Azure RBAC broad wildcard allocations
- **Module**: `src/fortress_sentinel_engine/plugins/azure_rbac.py`
- **Description**: Flag subscription-level broad wildcard assignments.
- **Verification**: `tests/test_plugin_azure_rbac.py`

#### Task 12: Kubernetes RBAC HostPath escapes
- **Module**: `src/fortress_sentinel_engine/plugins/k8s_rbac.py`
- **Description**: Flag cluster roles granting pod creation access with HostPath mounts.
- **Verification**: `tests/test_plugin_k8s_rbac.py`

#### Task 13: GitHub actions checkout commit validation
- **Module**: `src/fortress_sentinel_engine/plugins/github_actions.py`
- **Description**: Audit workflow files checking out untrusted code on `pull_request_target`.
- **Verification**: `tests/test_plugin_github_actions.py`

#### Task 14: Nginx Ingress TLS v1.2 enforcement
- **Module**: `src/fortress_sentinel_engine/plugins/nginx_ingress.py`
- **Description**: Reject server definitions using SSL protocols below TLSv1.2.
- **Verification**: `tests/test_plugin_nginx_ingress.py`

#### Task 15: Okta network security zones
- **Module**: `src/fortress_sentinel_engine/plugins/okta_auth.py`
- **Description**: Audit Okta policies enforcing network zone bounds verification.
- **Verification**: `tests/test_plugin_okta_auth.py`

#### Task 16: PostgreSQL default permissions audit
- **Module**: `src/fortress_sentinel_engine/plugins/postgres_db.py`
- **Description**: Verify and flag public schema CREATE permissions.
- **Verification**: `tests/test_plugin_postgres_db.py`

#### Task 17: Slack secrets leak detection channels
- **Module**: `src/fortress_sentinel_engine/plugins/slack_notify.py`
- **Description**: Audit channels to block sensitive security notifications routing to public scopes.
- **Verification**: `tests/test_plugin_slack_notify.py`

#### Task 18: HashiCorp Vault TTL limits
- **Module**: `src/fortress_sentinel_engine/plugins/vault_secrets.py`
- **Description**: Validate client token TTL lifetimes (max 24 hours).
- **Verification**: `tests/test_plugin_vault_secrets.py`

#### Task 19: Snowflake data columns query masking
- **Module**: `src/fortress_sentinel_engine/plugins/snowflake_policies.py`
- **Description**: Scan tables to check if columns containing dynamic data tags lack masking policies.
- **Verification**: `tests/test_plugin_snowflake_policies.py`

#### Task 20: GitHub actions self-hosted runners isolation
- **Module**: `src/fortress_sentinel_engine/plugins/github_actions_runners.py`
- **Description**: Detect and flag self-hosted runner definitions configured with privileged access mode.
- **Verification**: `tests/test_plugin_github_actions_runners.py`
