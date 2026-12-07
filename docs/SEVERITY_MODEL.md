# Severity and customer impact model

## Purpose

Source tools rate findings on their own scales, and none of them knows how important the affected account is or what the principal has actually done. The severity model combines the source rating with the investigation evidence and the account's criticality, so the same finding can rank differently in a sandbox and in a production billing account.

## Formula

The calculation has four steps.

1. Start from the source severity, normalised to 0 to 10. GuardDuty's severity is already in this range. Security Hub's normalised score (0 to 100) is divided by 10.
2. Add a bonus for each investigation signal that fires. The bonuses are listed in the table below and their sum is the bonus.
3. Multiply the sum by the criticality multiplier for the account.
4. Cap the result at 10, then map it to a band.

In symbols, the score is `min(10, (base + bonus) × multiplier)`.

## Signal weights

| Signal | Condition | Bonus | Why it matters |
|--------|-----------|-------|----------------|
| `privilege_escalation` | Any escalation call in the window (new keys, policy attachment, trust change) | +2.0 | An attacker who gains more access is the most damaging pattern |
| `new_source_ip` | An IP not seen in the baseline | +1.5 | Credentials used from an unfamiliar location suggest theft |
| `console_login_without_mfa` | A console sign-in without MFA | +1.0 | Password-only access bypasses a key defence |
| `access_denied_spike` | Five or more denied calls | +1.0 | Denied calls often precede a search for usable permissions |
| `multiple_source_ips` | Three or more distinct source IPs | +0.5 | Credentials used from several places at once |
| `resource_blast_radius` | Five or more affected resources | +1.0 | Wider exposure means larger customer impact |

The new-IP signal depends on a baseline. Without a baseline the platform makes no claim about novelty, so this signal never fires, which avoids false positives on the first run for a principal.

## Criticality multipliers

| Criticality | Multiplier | Typical use |
|-------------|-----------|-------------|
| low | 0.8 | Sandboxes, training accounts |
| medium | 1.0 | Default for accounts not listed |
| high | 1.2 | Internal production, customer-adjacent tooling |
| critical | 1.4 | Customer data, payments, identity provider |

Set criticality in `account_criticality`, keyed by account ID. Accounts that are not listed use `default_criticality`.

## Bands

| Score | Label | Automatic containment |
|-------|-------|----------------------|
| 8.0 to 10.0 | CRITICAL | Yes, when the gate is set to HIGH or lower |
| 6.0 to 7.99 | HIGH | Yes |
| 4.0 to 5.99 | MEDIUM | No |
| 1.0 to 3.99 | LOW | No |
| below 1.0 | INFORMATIONAL | No |

The containment gate is in the Step Functions choice state, and the threshold used by the contain function is `auto_contain_min_severity`. Keep the two consistent when changing either.

## Customer impact

Customer impact is reported separately from the score so that a technically serious finding in a low-criticality account does not look like a customer incident. The level is HIGH when the account is marked high or critical, or when ten or more resources are affected. It is MEDIUM when three or more resources are affected, or when more than one account is involved. Otherwise it is LOW.

## Worked example

A CreateAccessKey event on a build account in a critical-criticality account, with a new source IP and six affected resources, has a base of 6.0. The signals are privilege escalation at +2.0, new source IP at +1.5 and blast radius at +1.0, for a bonus of 4.5. The sum is 10.5, which is multiplied by 1.4 to give 14.7 and then capped at 10.0. The result is CRITICAL with HIGH customer impact, and containment is triggered.

The same event in a low-criticality sandbox with no other signals gives 6.0 plus 2.0 for privilege escalation, which is 8.0 times 0.8, or 6.4. The result is HIGH, and containment is still triggered in dry run, because the threshold is applied to the label. Tune `auto_contain_min_severity` if sandboxes should not be contained automatically.

## Changing the model

Weights, bands and multipliers are constants in `src/common/severity.py`. Changes must update the unit tests in `tests/test_severity.py`, and this document. Changes that alter which findings trigger containment should be described in the pull request with a before and after count from a sample of recent findings, so the operational impact is visible.
