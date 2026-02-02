import * as cdk from "aws-cdk-lib";
import { IamAutoremediationStack } from "../lib/iam-autoremediation-stack";

const app = new cdk.App();

new IamAutoremediationStack(app, "IamAutoremediationStack", {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: "us-east-1" },
  values: {
    createAccessAnalyzer: true,
    analyzerName: "foundra-account-analyzer",

    boundaryName: "foundra-permissions-boundary",

    guardrail: {
      safeMode: true,
      roleNameAllowlist: ["health-app-role", "etl-role"],
      autofixTagKey: "foundra:autofix",
      autofixTagValue: "true",
    },

    events: {
      eventNames: ["AttachRolePolicy", "PutRolePolicy", "PutRolePermissionsBoundary"],
      description: "Foundra IAM guardrail: auto-remediation for risky role policy changes.",
    },

    lambda: {
      memorySize: 512,
      timeoutSeconds: 90,
    },
  },
});