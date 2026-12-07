# Deployment guide

This guide covers a first deployment to a sandbox account and the steps needed before promoting the platform to a shared or production account.

## Prerequisites

| Tool | Version | Used for |
|------|---------|----------|
| Python | 3.12 | Tests and local tooling |
| Terraform | 1.6 or later | Infrastructure |
| AWS CLI | v2 | Ansible tasks and manual checks |
| Ansible | 2.16 or later (`ansible-core`) | Post-deployment configuration |
| Make | any | Convenience targets |

The deploying principal needs permission to create the resources listed in the permission matrix in [IAM.md](IAM.md), plus permission to create the resources of the modules themselves: KMS keys, S3 buckets, DynamoDB tables, SQS queues, SNS topics, EventBridge rules, Step Functions state machines, CloudWatch log groups and Lambda functions. For a sandbox, an administrator role is acceptable. For shared accounts, scope the role to this stack.

## Step 1: Bootstrap remote state

Terraform state should not live on a laptop. Create the state bucket and lock table once per account:

```bash
aws s3api create-bucket --bucket your-org-terraform-state --region us-east-1
aws s3api put-bucket-versioning --bucket your-org-terraform-state \
  --versioning-configuration Status=Enabled
aws s3api put-bucket-encryption --bucket your-org-terraform-state \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws dynamodb create-table --table-name terraform-locks \
  --attribute-definitions AttributeName=LockID,AttributeType=S \
  --key-schema AttributeName=LockID,KeyType=HASH --billing-mode PAY_PER_REQUEST
```

Then uncomment the `backend "s3"` block in `terraform/versions.tf` and fill in the names.

## Step 2: Configure the environment

```bash
cp terraform/environments/dev.tfvars.example terraform/environments/dev.tfvars
```

Edit the file. Set `account_criticality` to your account IDs, set `protected_principals` to the break-glass and deployment principals, and set `alert_email` to a monitored mailbox. Leave `dry_run = true` for the first deployment.

## Step 3: Enable the upstream services

The platform consumes events from CloudTrail, GuardDuty and Security Hub, so each must be active. The Ansible playbook in step 5 turns on GuardDuty and Security Hub if they are not already enabled. CloudTrail must already record management events in each account. Most organisations have an organisation trail, and if yours does not, create one before continuing.

## Step 4: Plan and apply

```bash
make tf-init
make tf-plan ENV=dev
```

Read the plan. You should see the storage, IAM, function, state machine, topic and EventBridge resources, and no deletions on a first run. Then apply:

```bash
make tf-apply
```

Terraform packages the code in `src/` into a zip under `terraform/.build/` and uses its hash as the Lambda source code hash, so a code change always appears in the plan.

## Step 5: Run the post-deploy playbook

```bash
make ansible-deploy ENV=dev
```

The playbook confirms the target account, enables GuardDuty and Security Hub when they are off, and replays the sample CloudTrail event through the ingest function. A passing run ends with a success message. A failing smoke test means the ingest function raised an error, and the logs for `csr-platform-dev-ingest` in CloudWatch show the cause.

For production, the playbook refuses to run unless you pass `-e allow_prod=true`, and you should disable the smoke test with `-e run_smoke_test=false` so that no test records are written to the production table.

## Step 6: Validate end to end

Replay the sample and confirm the full path. The steps are as follows.

```bash
make replay
```

Then check that the finding appears in the findings table with status TRIAGED or CONTAINED. In dev, containment is always PLANNED_DRY_RUN because `dry_run` is true. The report is at `reports/<finding-id>/incident-report.md` in the evidence bucket. Confirm that the notification arrived at the alerts email address after you confirm the subscription. The sample uses the principal `build-bot`, which does not need to exist, so the investigation will return no events. That is expected.

To exercise containment, create a test IAM user in the sandbox, tag it `csr-protected=false` or leave the tag off, and replay an event that names it. Confirm that the plan shows the containment actions, then set `dry_run = false` in a feature branch, apply, and verify the access key was deactivated. Restore dry run afterwards.

## Step 7: Enable live containment

Live containment is a deliberate change. Before setting `dry_run = false`:

1. Review at least two weeks of reports from dry run and confirm the planned containment actions were correct.
2. Confirm every principal that must never be touched is tagged `csr-protected=true` and listed in `protected_principals`.
3. Confirm the alerts topic reaches someone who will respond within the hour.
4. Record the change in the change log, with the reviewer's name.

## Continuous delivery

The CI workflow in `.github/workflows/ci.yml` runs on every pull request. Deployment itself should run from a protected branch with a manual approval step. The recommended identity is a GitHub OIDC federated role whose trust policy names this repository and the protected branch:

```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:GarethMSheldon/aws-cloud-security-response-platform:ref:refs/heads/main"
    }
  }
}
```

This avoids storing long-lived AWS keys in GitHub.

## Tear down

Set `protect_data = false` in the sandbox tfvars, apply, and then run `make tf-destroy ENV=dev`. Leave `protect_data` at `true` for any environment that holds real evidence, because destroying it removes the audit trail.
