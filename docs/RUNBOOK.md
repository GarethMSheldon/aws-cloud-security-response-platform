# Operations runbook

This runbook is for the on-call responder. It covers what each alert means, how to triage it, how to undo each containment action, and what to do when the platform itself fails.

## Reading an alert

Every notification from the platform has a subject line in the form `[SEVERITY] finding type`, and a body with the status, the finding ID and the S3 path of the report. The status tells you what the platform already did.

| Status | Meaning | First action |
|--------|---------|--------------|
| CONTAINED | The platform executed at least one containment action | Verify the containment, then follow the triage steps below |
| TRIAGED | The finding was investigated and scored, but no action was taken | Review the report and decide whether to escalate |
| Failure notice | A workflow stage failed after retries | Follow the platform failure steps below |

In dry run, a finding that would have been contained is still TRIAGED, and the report lists the planned actions with status PLANNED_DRY_RUN. Treat the planned actions as a recommendation.

## Triage a contained identity

Start by reading the report. The sections on severity, investigation and containment answer most questions. Then confirm the facts directly in the console or CLI.

```bash
# What did the principal do recently?
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=<user-name> \
  --start-time <ISO8601> --max-results 50

# Which access keys exist and what is their state?
aws iam list-access-keys --user-name <user-name>

# Is the quarantine policy in place?
aws iam get-user-policy --user-name <user-name> --policy-name csr-quarantine-deny-all
```

Decide whether the activity was legitimate. Contact the owner of the principal through the channel listed in the team's directory, not through any contact details in the event itself. If the activity was legitimate, reverse the containment and record why. If it was not, continue with the incident response process and keep the containment in place.

## Reversing containment

Each action has a documented reversal. Reverse only after the owner has confirmed the activity is legitimate, or the incident has been closed.

To reverse key deactivation, reactivate the keys that the report lists, or issue new ones if the originals may be compromised. A reactivated key is not a fix for a compromised key, so rotate it:

```bash
aws iam update-access-key --user-name <user-name> --access-key-id <key-id> --status Active
```

To remove the quarantine on a user, delete its inline policy. This restores whatever permissions the user's other policies grant:

```bash
aws iam delete-user-policy --user-name <user-name> --policy-name csr-quarantine-deny-all
```

To lift session revocation on a role, delete the revocation policy. Sessions issued after the revocation are not affected, so the owner can resume work immediately:

```bash
aws iam delete-role-policy --role-name <role-name> --policy-name csr-revoke-sessions
```

Each reversal should be recorded in the incident ticket with the operator's name and the time.

## Platform failure: a stage failed

If the failure notice arrives, open the Step Functions console, find the execution named after the finding ID's hash, and read the failed state. The error and cause fields show which stage failed. Then check that stage's CloudWatch log group, named `/aws/lambda/csr-platform-<env>-<stage>`.

If the cause is transient, such as a throttle, re-run the workflow from the console by starting a new execution with the same input. The finding is still stored in S3 and DynamoDB, so you do not need to re-ingest it. If the cause is a permission error, fix the IAM role through Terraform, apply, and then re-run the workflow.

## Platform failure: events are not arriving

Check the dead-letter queue first. Messages there are events the ingest function could not process. Inspect a message, then replay it with the replay script or by invoking the ingest function directly. Replays are safe because ingest is idempotent.

If the dead-letter queue is empty but no findings appear, check the EventBridge rules. Confirm each rule is enabled and that its target is the ingest function. Confirm the upstream service is still producing findings, for example by checking the GuardDuty console for recent findings.

## Platform failure: containment is misbehaving

If containment acted on a principal it should not have, the first step is to reverse the action using the section above, and the second is to set `dry_run` to `true` through an emergency change. Apply the change with Terraform so the state is accurate. Then investigate whether the principal was missing from `protected_principals` and whether it carried the `csr-protected` tag. Add whichever was missing, and record the incident.

## Changing a principal's protection

To protect a principal, tag it and add it to the list:

```bash
aws iam tag-user --user-name <user-name> --tags Key=csr-protected,Value=true
```

Then update `protected_principals` in the environment's tfvars and apply. The tag takes effect immediately. The list takes effect when the Lambda configuration is updated.

## Contacts and escalation

Fill in the names, channels and escalation timings for your organisation here before the platform goes live. A response team that does not know it owns the alerts topic will not respond to it.
