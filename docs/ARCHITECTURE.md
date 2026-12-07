# Architecture

## Goals

The platform exists to shorten the time between a suspicious identity event and a contained, documented response. Its design goals are to act on evidence rather than on a single signal, to make every automated action reversible and visible, and to keep the blast radius of a mistake small.

## System overview

```mermaid
flowchart LR
    subgraph Sources
        CT[CloudTrail management events]
        GD[GuardDuty]
        SH[Security Hub]
    end

    subgraph Routing
        EB[(EventBridge rules)]
    end

    CT --> EB
    GD --> EB
    SH --> EB

    EB --> ING[Lambda: ingest]
    ING --> S3[(S3 evidence bucket)]
    ING --> DDB[(DynamoDB findings)]
    ING -->|StartExecution| SFN

    subgraph SFN[Step Functions: response workflow]
        INV[investigate] --> SCO[score]
        SCO --> GATE{severity HIGH or CRITICAL?}
        GATE -->|yes| CON[contain]
        GATE -->|no| REP
        CON --> REP[report]
    end

    INV -.reads CloudTrail.-> CTAPI[(CloudTrail LookupEvents)]
    INV -.reads baseline.-> S3
    CON -.IAM API.-> IAM[(IAM)]
    REP --> S3
    REP --> DDB
    REP --> SNS[SNS alerts topic]
    SFN -.failure.-> SNS
```

## Components

**EventBridge** matches three kinds of event. GuardDuty findings at severity 4 or above are matched on the `aws.guardduty` source. Security Hub imported findings rated HIGH or CRITICAL are matched on `aws.securityhub`. A fixed list of risky IAM API calls is matched from CloudTrail on `aws.iam`, and the list is maintained in both the Terraform module and `src/common/normalize.py`.

**Ingest** is the only function triggered by events. It is asynchronous, so it has a dead-letter queue. It writes the raw event to S3 before anything else, which means the evidence survives even if later stages fail. It is idempotent: the finding ID is the DynamoDB primary key, the write is conditional on that key being absent, and the Step Functions execution name is a hash of the finding ID. A replayed event therefore creates no second workflow.

**Step Functions** coordinates the stages and holds the retry and failure policy. Lambda calls are retried on transient service errors with exponential backoff. Each stage's output is stored in the execution state under a named path, so the full decision trail is visible in the console for each execution.

**Investigate** queries CloudTrail's LookupEvents API for the principal over the lookback window and reads the principal's baseline from S3. The function returns counts and sets, not raw events, which keeps the state payload small. Raw events remain in CloudTrail.

**Score** is a pure function of the finding and the investigation result. Its weights and bands are documented in [SEVERITY_MODEL.md](SEVERITY_MODEL.md).

**Contain** plans its actions with a pure function and then executes them. In dry-run mode it returns the plan with a status of PLANNED_DRY_RUN. Each action is independent, and a failure in one is recorded without stopping the rest.

**Report** renders the Markdown and JSON reports, writes them to S3, updates the finding's status, and publishes to SNS. It runs in every path, including after a containment failure, so an incident always produces a record.

## Data flow contract

Step Functions passes only the fields each stage needs. The table below lists the inputs and the output key each stage writes to the execution state.

| Stage | Input fields | Output path | Output shape |
|-------|--------------|-------------|--------------|
| InitContainment | none | `$.containment` | `{Payload: {dry_run, actions: []}}` default |
| Investigate | `finding` | `$.investigation` | `{Payload: <summary>}` |
| Score | `finding`, `investigation` | `$.severity` | `{Payload: {score, label, adjustments, customer_impact, ...}}` |
| Contain | `finding`, `severity` | `$.containment` | `{Payload: {dry_run, actions}}` |
| Report | all of the above | `$.report` | `{Payload: {status, report_key}}` |

The `Payload` wrapper comes from the Lambda integration. The `InitContainment` state exists so that the Report stage always finds a containment object, even when containment was skipped.

## Why Step Functions instead of a chain of Lambdas

A chain of Lambdas invoking each other would need retry logic, failure handling and state tracking inside every function. Step Functions provides these in one place, records every execution, and makes the decision logic readable as a diagram. The trade-off is cost per state transition, which is negligible at the expected finding volume. The decision is recorded in more detail in the architecture decision log below.

## Decision log

**ADR-1: Step Functions orchestration.** Adopted, for the reasons above.

**ADR-2: Constructed ARNs for the workflow and topic.** Terraform could reference the state machine and topic resources directly, but the ingest role needs to start the workflow, the workflow role needs to invoke the Lambdas, and the Lambdas need the workflow ARN in their environment. Referencing resources directly creates a cycle. The ARNs are built from the account, region and naming convention, and this is checked by Terraform at apply time when the resources are created.

**ADR-3: Dry run by default.** Containment that disables credentials can break production systems. The safe default is to plan and record, with an explicit operator decision to enable execution.

**ADR-4: Pure logic separated from AWS calls.** Each handler is a thin wrapper around a function in `src/common` that has no AWS dependency. This makes the logic testable without credentials and keeps handlers short enough to review.

**ADR-5: Counts rather than raw events in state.** Step Functions has a 256 KB payload limit per state. Passing summaries keeps the workflow well inside it and keeps the execution history readable.

## Failure modes

| Failure | Behaviour |
|---------|-----------|
| CloudTrail throttling during investigation | Retried three times with backoff, then the workflow notifies and stops. The raw event is still in S3. |
| Containment API error on one principal | That action is marked FAILED in the report. Other actions still run, and the report is still written. |
| Report write fails | The workflow notifies through the failure path. The finding stays in NEW and can be replayed. |
| Ingest cannot write to DynamoDB | The event goes to the dead-letter queue. Replaying it from the queue reprocesses it safely. |
| Duplicate GuardDuty and Security Hub findings for one incident | Each source produces its own finding ID, so both are recorded. Correlation across sources is on the roadmap. |

## Scaling and cost

Every component scales with event volume. Lambda and Step Functions are billed per invocation and per state transition, DynamoDB uses on-demand capacity, and S3 lifecycle rules expire raw evidence after the retention period. At the expected volume of a single account or a small organisation, the cost is driven by CloudTrail and GuardDuty, which are not part of this stack.

## Security of the platform itself

The platform holds powerful IAM permissions, so it is treated as a high-value target. Its roles are scoped per function, its evidence is encrypted with a customer-managed KMS key, its S3 bucket refuses non-TLS access and blocks public access, its DynamoDB table has deletion protection, and its own actions are logged to CloudWatch and X-Ray. The threat model and the IAM matrix are in [IAM.md](IAM.md).
