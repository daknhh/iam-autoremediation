# IAM Auto-Remediation

> ⚠️ **Important:**  
> This repository is a **reference implementation / example**.  
> It is intentionally opinionated and simplified so you can **build on it, extend it, and adapt it to your own security, governance, and organizational requirements**.

This project demonstrates how to implement **event-driven IAM guardrails** on AWS using CDK, CloudTrail, EventBridge, and Lambda.

The goal is to show **how automatic IAM remediation can work in practice** – not to provide a one-size-fits-all security solution.

---

## What this example does

The stack implements a minimal but realistic **IAM auto-remediation flow**:

- Detects **high-risk IAM changes**, such as:
  - Attaching `AdministratorAccess` to roles
  - Creating inline policies with wildcard admin permissions
- Automatically remediates these changes:
  - Detaches risky managed policies
  - Removes overly permissive inline policies
  - Applies a **permissions boundary** as a guardrail
- Supports **safety mechanisms**:
  - *Safe mode* (only allowlisted or explicitly tagged roles are remediated)
  - *Breakglass* roles for intentional, traceable exceptions
- Produces **audit-ready evidence**:
  - Structured CloudWatch logs
  - Tags on affected roles for traceability

This is meant to be a **starting point**, not a finished product.

---

## How the automation works (high level)

1. **CloudTrail** records IAM API calls such as `AttachRolePolicy` or `PutRolePolicy`.
2. **EventBridge** filters for risky IAM changes and triggers the remediation workflow.
3. A **Lambda function** evaluates the change:
   - Detects admin-level permissions
   - Optionally validates policies using IAM Access Analyzer
4. If allowed (safe mode / allowlist / tags):
   - Risky permissions are removed
   - A permissions boundary is applied
5. **Evidence is generated** via tags and structured logs for audits and reviews.

This pattern enables **preventive governance** instead of reactive reviews.

---

## Deploy

```bash
npm install
npx cdk synth
npx cdk deploy
```

## Customization (expected)

This repository is intentionally minimal and meant to be adapted. Typical next steps include:

- Tightening or relaxing the **permissions boundary**
- Integrating with existing **tagging standards**
- Adding **notifications** (e.g. Slack, Teams, Jira, Security Hub)
- Extending **evidence collection** for compliance or audits
- Replacing the **safe-mode logic** with organization-specific rules

> ⚠️ **Do not deploy this unchanged in production without reviewing it.**


## Blog post (concept & rationale)

For a detailed explanation of the architecture, design decisions, and trade-offs, see the accompanying blog post:

👉 **IAM Auto-Remediation: Enforcing Least Privilege Automatically**  
https://foundra.de/en/blog/iam-autoremediation-access-analyzer/

The blog explains **why this pattern exists** and **how to evolve it beyond this example**.

⸻

## Notes

- This repository focuses on **demonstrating the pattern**, not completeness.
- Treat it as a **foundation** you can grow into a full IAM governance solution.
- Always validate changes in a **non-production account** first.