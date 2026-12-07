# IAM model

This document describes every identity the platform creates, what each one can do, and why. Reviewers should be able to check any permission against the reason given here.

## Principals

The platform creates five Lambda execution roles and one Step Functions role. Each role is named `<project>-<environment>-<function>`, or `-sfn` for the workflow. No role is shared between functions.

| Role | Assumed by | Purpose |
|------|-----------|---------|
| `*-ingest` | Lambda | Store evidence, record findings, start workflows, dead-letter failed events |
| `*-investigate` | Lambda | Read CloudTrail events and baselines |
| `*-score` | Lambda | Pure computation. Logging and tracing only |
| `*-contain` | Lambda | Modify IAM credentials and sessions. The most privileged role |
| `*-report` | Lambda | Write reports, update finding status, publish alerts |
| `*-sfn` | Step Functions | Invoke the five functions, publish failure alerts, write execution logs |

## Permission matrix

| Role | Action | Resource | Reason |
|------|--------|----------|--------|
| all Lambda roles | `logs:CreateLogStream`, `logs:PutLogEvents` | This platform's log groups only | Write function logs |
| all Lambda roles | `xray:*` via `AWSXRayDaemonWriteAccess` | Account | Active tracing |
| ingest | `s3:PutObject` | `evidence/raw/*` | Store raw events |
| ingest | `dynamodb:PutItem` | Findings table | Record new findings, conditional on the key being absent |
| ingest | `states:StartExecution` | This platform's state machine | Start the response workflow |
| ingest | `kms:GenerateDataKey`, `kms:Encrypt` | Evidence key | Encrypt objects on write |
| ingest | `sqs:SendMessage` | Platform dead-letter queue | Hold events that could not be processed |
| investigate | `cloudtrail:LookupEvents` | `*` | AWS does not support resource-level permissions for this action |
| investigate | `s3:GetObject` | `evidence/baselines/*` | Read baselines |
| investigate | `kms:Decrypt` | Evidence key | Decrypt baselines |
| contain | `iam:ListAccessKeys`, `iam:UpdateAccessKey`, `iam:PutUserPolicy` | `user/*` in this account | Deactivate keys and quarantine users |
| contain | `iam:PutRolePolicy` | `role/*` in this account | Revoke role sessions |
| contain | Explicit **deny** of the same actions | Any principal whose `csr-protected` tag is `true` | Protects break-glass and critical principals even if allow rules change |
| report | `s3:PutObject` | `evidence/reports/*` | Write reports |
| report | `dynamodb:UpdateItem` | Findings table | Update status |
| report | `sns:Publish` | Alerts topic | Notify subscribers |
| report | `kms:GenerateDataKey`, `kms:Encrypt` | Evidence key | Encrypt reports |
| sfn | `lambda:InvokeFunction` | The five platform functions | Run stages |
| sfn | `sns:Publish` | Alerts topic | Failure notification |
| sfn | CloudWatch Logs delivery and X-Ray | Account | Execution logging and tracing |

## Why the contain role is the critical control

The contain role can deactivate credentials and attach deny-all policies. A compromise of this role, or a logic error in the containment code, could lock out an entire team. Four controls reduce that risk.

The first is that the role can only write IAM policies on users and roles, never on groups, policies or the account itself. It cannot create users, attach managed policies, or change trust relationships. The second is the explicit deny keyed on the `csr-protected` tag, which holds even if someone later widens the allow statements. The third is that the planning code refuses to touch names listed in `protected_principals`, and emits a SKIP action so the omission is visible in the report. The fourth is that dry run is the default, so the role does nothing until an operator enables it.

## Protecting principals

Tag every principal that must never be contained, for example break-glass administrators, the Terraform deployment role and the platform's own roles:

```bash
aws iam tag-user --user-name break-glass-admin --tags Key=csr-protected,Value=true
aws iam tag-role --role-name terraform-deployer --tags Key=csr-protected,Value=true
```

Names in `protected_principals` are a second, independent check. Keeping both is intentional: the tag protects the principal even if someone forgets to update the Terraform variable, and the variable protects it even if the tag is missing.

## Permissions boundary

Set `permissions_boundary_arn` to a managed policy that caps what the platform roles can ever do, even if an inline policy is edited by mistake. The boundary should allow the actions listed above and nothing else. It is optional but recommended for organisations that already use boundaries.

## Deployment identity

Terraform and Ansible run from a CI runner or an operator workstation with a role that can create the resources above. That role is not part of this stack. The recommended pattern is GitHub Actions OIDC federation, with a trust policy limited to this repository and to the protected branch, as described in [DEPLOYMENT.md](DEPLOYMENT.md).

## Threat model

| Threat | Mitigation |
|--------|-----------|
| Attacker abuses the ingest role to flood the workflow | The ingest role can only start executions of one state machine. Executions are deduplicated by finding ID. |
| Attacker injects a fake finding to trigger containment of a victim | EventBridge only accepts events from the AWS services on the account's default bus, and the account is the trust boundary. Findings in other accounts require cross-account events, which are not configured here. |
| Attacker reads evidence from S3 | Bucket policy denies non-TLS access, public access is blocked, and objects are encrypted with a KMS key that only platform roles can use. |
| Attacker tampers with the containment code | The code is deployed from version control through CI. Lambda's source code hash is recorded in Terraform state, so unexpected changes appear in the next plan. |
| Insider sets `dry_run` to `false` without review | Terraform plan output shows the change. Protect the `dev.tfvars` and production variable files with branch protection and required review. |
| Containment of a legitimate principal | Protected tags and names, dry run, and the SKIP record in every report. The runbook explains how to reverse each action. |
