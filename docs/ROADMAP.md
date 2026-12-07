# Roadmap

This document expands on the roadmap section of the README. Each item notes the problem it solves and what would need to change.

**Human approval for CRITICAL containment.** Today, a CRITICAL finding is contained as soon as the workflow reaches the contain stage. A better design pauses the workflow with `waitForTaskToken`, sends the responder an approval request with the evidence, and proceeds only on approval or after a timeout that defaults to triage. This needs an approval API or a chat integration and a new state in the workflow.

**Organisation-wide deployment.** The stack is per account. Running it across an AWS Organization would use CloudFormation StackSets, or Control Tower customisations, with the delegated administrator for GuardDuty and Security Hub as the aggregation point. The ingest rules would then read from the aggregated events.

**Learned baselines.** Baselines are JSON files that someone writes by hand. A scheduled job could build them from thirty days of CloudTrail history, keeping the set of normal source IPs, regions and API calls per principal. The new-IP signal would then work without manual setup.

**Threat intelligence enrichment.** Source IP addresses could be checked against a reputation feed before scoring. This adds a signal, and it adds a dependency on an external service that must be treated as untrusted input.

**Cross-source correlation.** GuardDuty and Security Hub often describe the same event. Correlating them by principal and time window would produce one incident rather than two. This needs a correlation key and a merge step.

**Incident console.** A small read-only web interface over the findings table would let responders filter incidents and open reports without the AWS console. Authentication should use the organisation's identity provider.

**Policy-as-code tests.** The IAM policies could be tested with an IAM policy simulator in CI, so that a widened allow statement fails the build rather than reaching review.
