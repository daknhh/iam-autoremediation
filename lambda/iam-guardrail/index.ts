/**
 * Foundra IAM Guardrails — Inline Admin Remediation
 *
 * - Detects:
 *   - Managed admin policy attachment: arn:aws:iam::aws:policy/AdministratorAccess
 *   - Inline admin-like policies with Action:"*" and Resource:"*"
 * - Safe mode (default):
 *   - Only remediate allowlisted roles OR roles tagged foundra:autofix=true
 * - Breakglass exception:
 *   - Never touch roles tagged foundra:breakglass=true
 * - Remediation:
 *   - Detach AdministratorAccess
 *   - Delete inline admin-like policies
 *   - Apply permissions boundary (seatbelt)
 * - Evidence:
 *   - Short evidence tags on the role
 *   - Rich structured logs (CloudWatch)
 */

import {
  IAMClient,
  GetRoleCommand,
  ListAttachedRolePoliciesCommand,
  DetachRolePolicyCommand,
  ListRolePoliciesCommand,
  GetRolePolicyCommand,
  DeleteRolePolicyCommand,
  PutRolePermissionsBoundaryCommand,
  TagRoleCommand,
  ListRoleTagsCommand,
} from "@aws-sdk/client-iam";

import {
  AccessAnalyzerClient,
  ValidatePolicyCommand,
} from "@aws-sdk/client-accessanalyzer";

const iam = new IAMClient({});
const aa = new AccessAnalyzerClient({});

const BOUNDARY_ARN = process.env.BOUNDARY_ARN!;
const SAFE_MODE = (process.env.SAFE_MODE ?? "true") === "true";

const ROLE_NAME_ALLOWLIST = (process.env.ROLE_NAME_ALLOWLIST ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const AUTOFIX_TAG_KEY = process.env.AUTOFIX_TAG_KEY ?? "foundra:autofix";
const AUTOFIX_TAG_VALUE = process.env.AUTOFIX_TAG_VALUE ?? "true";

const BREAKGLASS_TAG_KEY = process.env.BREAKGLASS_TAG_KEY ?? "foundra:breakglass";
const BREAKGLASS_TAG_VALUE = process.env.BREAKGLASS_TAG_VALUE ?? "true";

const ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";

function asArray<T>(x: T | T[] | undefined): T[] {
  if (!x) return [];
  return Array.isArray(x) ? x : [x];
}

function isWildcardAdminLike(policyDoc: any): boolean {
  const stmts = asArray(policyDoc?.Statement);
  for (const s of stmts) {
    if (!s) continue;
    if ((s.Effect ?? "") !== "Allow") continue;

    const action = s.Action;
    const resource = s.Resource;

    const actionIsStar = action === "*" || (Array.isArray(action) && action.includes("*"));
    const resIsStar = resource === "*" || (Array.isArray(resource) && resource.includes("*"));

    if (actionIsStar && resIsStar) return true;
  }
  return false;
}

async function listRoleTags(roleName: string) {
  const res = await iam.send(new ListRoleTagsCommand({ RoleName: roleName }));
  return res.Tags ?? [];
}

async function hasTag(roleName: string, key: string, value: string): Promise<boolean> {
  const tags = await listRoleTags(roleName);
  return tags.some((t) => t.Key === key && t.Value === value);
}

async function isBreakglass(roleName: string): Promise<boolean> {
  return hasTag(roleName, BREAKGLASS_TAG_KEY, BREAKGLASS_TAG_VALUE);
}

async function isAutoFixAllowed(roleName: string): Promise<boolean> {
  if (!SAFE_MODE) return true;
  if (ROLE_NAME_ALLOWLIST.includes(roleName)) return true;
  return hasTag(roleName, AUTOFIX_TAG_KEY, AUTOFIX_TAG_VALUE);
}

async function validateWithAccessAnalyzer(policyDoc: any): Promise<string[]> {
  try {
    const res = await aa.send(
      new ValidatePolicyCommand({
        policyDocument: JSON.stringify(policyDoc),
        policyType: "IDENTITY_POLICY",
      })
    );
    return (res.findings ?? []).map((f) => `${f.findingType}: ${f.issueCode}`);
  } catch {
    return [];
  }
}

function extractRoleNameFromEvent(event: any): string | null {
  const req = event?.detail?.requestParameters ?? {};
  return req?.roleName ?? null;
}

async function detachAdminManagedPolicy(roleName: string): Promise<number> {
  const attached = await iam.send(new ListAttachedRolePoliciesCommand({ RoleName: roleName }));
  const toDetach = (attached.AttachedPolicies ?? []).filter((p) => p.PolicyArn === ADMIN_POLICY_ARN);

  for (const p of toDetach) {
    if (!p.PolicyArn) continue;
    await iam.send(new DetachRolePolicyCommand({ RoleName: roleName, PolicyArn: p.PolicyArn }));
  }

  return toDetach.length;
}

async function scanInlinePolicies(roleName: string) {
  const res = await iam.send(new ListRolePoliciesCommand({ RoleName: roleName }));
  const names = res.PolicyNames ?? [];

  const out: Array<{ name: string; adminLike: boolean; findings: string[] }> = [];
  for (const name of names) {
    const pol = await iam.send(new GetRolePolicyCommand({ RoleName: roleName, PolicyName: name }));
    const doc = pol.PolicyDocument ? JSON.parse(decodeURIComponent(pol.PolicyDocument)) : null;
    if (!doc) continue;

    const adminLike = isWildcardAdminLike(doc);
    const findings = await validateWithAccessAnalyzer(doc);

    out.push({ name, adminLike, findings });
  }

  return out;
}

async function deleteInlinePolicy(roleName: string, policyName: string) {
  await iam.send(new DeleteRolePolicyCommand({ RoleName: roleName, PolicyName: policyName }));
}

async function applyPermissionsBoundary(roleName: string) {
  await iam.send(
    new PutRolePermissionsBoundaryCommand({
      RoleName: roleName,
      PermissionsBoundary: BOUNDARY_ARN,
    })
  );
}

async function tagEvidence(roleName: string, meta: Record<string, string>) {
  const tags = [
    { Key: "foundra:control", Value: "iam-autoremediation" },
    { Key: "foundra:remediated", Value: "true" },
    { Key: "foundra:reason", Value: meta["foundra:reason"] ?? "least-privilege" },
    { Key: "foundra:trigger", Value: meta["foundra:trigger"] ?? "unknown" },
    { Key: "foundra:remediation", Value: meta["foundra:remediation"] ?? "unknown" },
  ];

  await iam.send(new TagRoleCommand({ RoleName: roleName, Tags: tags }));
}

export const handler = async (event: any) => {
  console.log("event:", JSON.stringify(event, null, 2));

  const eventName = (event?.detail?.eventName as string | undefined) ?? "unknown";

  const roleName = extractRoleNameFromEvent(event);

  if (!roleName) return { ok: true, skipped: true, reason: "no-roleName" };
  console.log(`${eventName} to ${roleName}`)
  // Guardrail: never touch breakglass roles
  if (await isBreakglass(roleName)) {
    return { ok: true, skipped: true, roleName, reason: "breakglass" };
  }

  // Guardrail: safe mode gating
  if (!(await isAutoFixAllowed(roleName))) {
    return { ok: true, skipped: true, roleName, reason: "safe-mode" };
  }

  // Ensure role exists (fail fast)
  await iam.send(new GetRoleCommand({ RoleName: roleName }));

  const detachedAdminPolicies = await detachAdminManagedPolicy(roleName);

  const inlineScan = await scanInlinePolicies(roleName);
  const inlineAdmin = inlineScan.filter((p) => p.adminLike);

  const deletedInlinePolicies: string[] = [];
  for (const p of inlineAdmin) {
    await deleteInlinePolicy(roleName, p.name);
    deletedInlinePolicies.push(p.name);
  }

  const remediated = detachedAdminPolicies > 0 || deletedInlinePolicies.length > 0;

  if (remediated) {
    await applyPermissionsBoundary(roleName);
    await tagEvidence(roleName, {
      "foundra:trigger": eventName,
      "foundra:reason": "least-privilege",
      "foundra:remediation": deletedInlinePolicies.length > 0 ? "delete-inline+boundary" : "detach-admin+boundary",
    });
  }

  const evidence = {
    control: "iam-autoremediation",
    roleName,
    trigger: eventName,
    safeMode: SAFE_MODE,
    detachedAdminPolicies,
    deletedInlinePolicies,
    inlineScan: inlineScan.map((p) => ({
      name: p.name,
      adminLike: p.adminLike,
      findings: p.findings.slice(0, 10),
    })),
  };

  console.log("evidence:", JSON.stringify(evidence, null, 2));

  return { ok: true, remediated, evidence };
};
