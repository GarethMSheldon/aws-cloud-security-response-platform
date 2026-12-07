# AWS Cloud Security Response Platform

[![ci](https://github.com/GarethMSheldon/aws-cloud-security-response-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/GarethMSheldon/aws-cloud-security-response-platform/actions/workflows/ci.yml)

An event-driven incident response pipeline for AWS. It ingests CloudTrail, GuardDuty and Security Hub findings, investigates suspicious IAM activity, scores severity and customer impact, contains high-severity identity threats automatically, and produces an incident report with remediation guidance.

The platform is built with Python 3.12 and boto3 on Lambda, orchestrated by Step Functions, triggered by EventBridge, and stored in S3 and DynamoDB. The infrastructure is defined in Terraform and the post-deployment steps are automated with Ansible. The design and its trade-offs are described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What it does

When a risky IAM event occurs, such as a new access key on a build account, a policy being attached to a user, a trust policy being widened, or a GuardDuty credential-exfiltration finding, the platform runs the following pipeline:

1. **Ingest.** An EventBridge rule routes the event to the ingest function. The function normalises it into a common finding model, stores the raw evidence in S3 with KMS encryption, and records the finding in DynamoDB. Duplicate events are rejected by a conditional write.
2. **Investigate.** The investigate function pulls the principal's CloudTrail activity for the lookback window and compares source IPs against a per-principal baseline. It counts privilege-escalation calls, access-denied bursts, console logins without MFA, and the AWS accounts, regions and resources involved.
3. **Score.** The score function calculates a 0 to 10 severity from the source severity, weighted investigation signals and account criticality. It also estimates customer impact.
4. **Gate and contain.** Findings rated HIGH or CRITICAL pass to the contain function. For an IAM user it deactivates access keys and attaches a quarantine deny-all policy. For a role it revokes sessions issued before the event. Protected principals are never touched. In dev, containment runs in dry-run mode and only records what it would have done.
5. **Report.** The report function writes a Markdown incident report and a JSON record to S3, sets the finding's status to CONTAINED or TRIAGED, and publishes a notification to SNS. Remediation recommendations are generated from the rules in `src/common/remediation.py`.

If any stage fails after retries, the workflow publishes a failure notification and stops.

## Repository layout

| Path | Purpose |
|------|---------|
| `src/handlers/` | Lambda entry points: `ingest`, `investigate`, `score`, `contain`, `report` |
| `src/common/` | Pure logic: normalisation, severity, containment planning, investigation summary, remediation, report rendering |
| `terraform/` | Root configuration with `storage`, `iam`, `functions` and `orchestration` modules |
| `terraform/modules/orchestration/state_machine.asl.json.tftpl` | Step Functions definition (Amazon States Language) |
| `ansible/` | Post-deployment playbook: GuardDuty and Security Hub enablement, smoke test |
| `tests/` | Unit tests for the pure logic (run without AWS credentials) |
| `samples/` | Realistic CloudTrail, GuardDuty and Security Hub events for testing and replay |
| `scripts/` | Local tooling, including `replay_sample.py` |
| `docs/` | Architecture, IAM model, severity model, deployment guide and runbook |
| `.github/workflows/ci.yml` | Lint, unit tests, Terraform validation, IaC security scan and Ansible syntax check |

## Quick start

You need Python 3.12 or later, Terraform 1.6 or later, the AWS CLI v2, Ansible, and credentials for a sandbox AWS account. The full procedure is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

```bash
git clone https://github.com/GarethMSheldon/aws-cloud-security-response-platform.git
cd aws-cloud-security-response-platform

# 1. Run the unit tests (no AWS account needed)
make install
make test

# 2. Configure the target environment
cp terraform/environments/dev.tfvars.example terraform/environments/dev.tfvars
# Edit account_criticality and protected_principals for your account

# 3. Deploy
make tf-init
make tf-plan ENV=dev
make tf-apply

# 4. Configure account services and run the smoke test
make ansible-deploy ENV=dev

# 5. Replay a sample finding through the live pipeline
make replay
```

After step 5, look for the finding in the DynamoDB table, the report in the evidence bucket under `reports/`, and the notification on the alerts topic.

## Configuration

Every setting is a Terraform variable. The most important are:

| Variable | Default | Meaning |
|----------|---------|---------|
| `dry_run` | `true` | When true, containment is planned and recorded but not executed |
| `auto_contain_min_severity` | `HIGH` | Lowest severity label that triggers containment |
| `protected_principals` | `[]` | Principal names the containment step must never touch |
| `protected_tag_key` | `csr-protected` | Tag that, when set to `true` on a principal, blocks containment through IAM |
| `account_criticality` | `{}` | Account ID to `low`, `medium`, `high` or `critical`. Drives customer impact |
| `lookback_hours` | `24` | CloudTrail window used by the investigation step |
| `alert_email` | `""` | Optional email subscriber for the alerts topic |
| `protect_data` | `true` | Deletion protection on DynamoDB, and S3 retention on destroy |

## Safety model

Automated containment can disrupt production work, so the platform is designed to fail safe.

Containment is off by default. `dry_run` starts as `true`, and the contain function only records the planned actions until an operator sets it to `false`. Protected principals are excluded twice: once in the planning code, which emits a SKIP action, and again in IAM through an explicit deny on principals carrying the `csr-protected` tag. The containment role can never act on the root user, because root is not an IAM user or role. Every containment action is written to the report, so there is a complete record of what changed and why. The runbook in [docs/RUNBOOK.md](docs/RUNBOOK.md) explains how to reverse each action.

Permissions for each Lambda function are scoped to the resources it needs. The IAM model and the reasoning behind each statement are in [docs/IAM.md](docs/IAM.md).

## Testing

The pure logic in `src/common` is covered by 23 unit tests. They check normalisation of all three event sources, severity banding and capping, containment planning and protected-principal handling, investigation signals with and without a baseline, and report generation. The Step Functions definition is also checked in the tests: every transition must point at a defined state, and containment must be gated on HIGH and CRITICAL severity. Run the suite with `make test`.

Infrastructure is checked by `terraform fmt`, `terraform validate` and Checkov, all run in CI. The Ansible playbook is checked with `ansible-playbook --syntax-check`.

An end-to-end test against a real account is described in the deployment guide. It is not automated in CI because it creates real AWS resources.

## Roadmap

These items are deliberately out of scope for this version. The rationale for deferring each one is in the architecture document.

- Human approval gate for CRITICAL containment, using the Step Functions `waitForTaskToken` pattern.
- Organisation-wide deployment through CloudFormation StackSets or Control Tower customisations.
- Automated baseline learning. Baselines are currently supplied as JSON files in S3.
- Enrichment from threat-intelligence feeds for source IP reputation.
- A small web console for reviewing incidents.

## Contributing

Open an issue before starting large changes. Pull requests must pass `make lint` and `make test`, and changes to infrastructure must include a plan output in the description.

## Licence

MIT. See [LICENSE](LICENSE).
