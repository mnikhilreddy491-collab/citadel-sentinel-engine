# Fortress Sentinel Engine & Compliance Engine

Fortress Sentinel Engine is an enterprise-grade hierarchical policy reconciliation and configuration auditing graph engine. It allows platform engineers and security teams to construct inheritance-based access controls, unseal configuration secrets, compile and validate policy declarations, and perform comprehensive compliance scans.

## Features
- **Hierarchical Policy Reconciliation**: Linearizes multi-inheritance chains using an extended C3 MRO (Method Resolution Order) compiler with customizable tie-breakers (policy weights and lexicographical fallbacks).
- **Lexical Secret Interpolation**: Parses templates with thread-safe LRU caching, loops with outer parent tracking (`loop.parent`), base64 filters, regex filters (`regex_replace`), and JSON queries (`json_query`).
- **Specificity-based Segment Matcher**: Evaluates dotted RBAC scopes matching globs, exact paths, variable extraction, and negation patterns.
- **26 Compliance Plugins**: Real non-stub auditing logic for AWS IAM, GCP IAM, Azure RBAC, Kubernetes, Docker, Cloudflare, Slack, Okta, Jenkins, MySQL, Postgres, Auth0, Datadog, Snowflake, Terraform security groups, and self-hosted GitHub runners.
- **Multi-threaded Auditing Engine**: Concurrent worker pools to perform massive scale validations.
- **Visualizer Layouts**: Visualizes inheritance topology in DOT, Cytoscape JSON, and ASCII structures.

## Installation
```bash
pip install -r requirements.txt
pip install -e .
```

## Running Tests
To verify all 305+ unit, integration, and fuzz test cases:
```bash
pytest --cov=src
```

## CLI Reference
```bash
# Evaluate access rules
fsentinel check-access --dir examples/ --policy production_app --resource database.write

# Run security posture audits on config JSONs
fsentinel audit --plugin aws_iam --file aws_iam_policy.json
```
