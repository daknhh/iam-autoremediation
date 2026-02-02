import * as cdk from "aws-cdk-lib";
import { Construct } from "constructs";
import * as iam from "aws-cdk-lib/aws-iam";
import * as logs from "aws-cdk-lib/aws-logs";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as accessanalyzer from "aws-cdk-lib/aws-accessanalyzer";
import * as nodejs from "aws-cdk-lib/aws-lambda-nodejs";
import * as path from "path";

import {
  IamAutoremediationStackProps,
  normalizeIamAutoremediationProps,
  guardrailEnv,
} from "./types";

export class IamAutoremediationStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: IamAutoremediationStackProps = {}) {
    super(scope, id, props);

    const cfg = normalizeIamAutoremediationProps(props.values);
    const accountId = cdk.Stack.of(this).account;

    // Account-level Access Analyzer (optional)
    if (cfg.createAccessAnalyzer) {
      new accessanalyzer.CfnAnalyzer(this, "AccountAnalyzer", {
        analyzerName: cfg.analyzerName,
        type: "ACCOUNT",
      });
    }

    // Permissions Boundary
    const boundary = new iam.ManagedPolicy(this, "PermissionsBoundary", {
      managedPolicyName: cfg.boundaryName,
      document: iam.PolicyDocument.fromJson({
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyPrivilegeEscalationAndControlPlaneTampering",
            Effect: "Deny",
            Action: [
              "iam:*",
              "organizations:*",
              "account:*",
              "kms:PutKeyPolicy",
              "kms:CreateGrant",
              "kms:DisableKey",
              "kms:ScheduleKeyDeletion",
              "cloudtrail:StopLogging",
              "cloudtrail:DeleteTrail",
              "cloudtrail:UpdateTrail",
              "logs:DeleteLogGroup",
              "logs:PutResourcePolicy",
            ],
            Resource: "*",
          },
          {
            Sid: "AllowEverythingElseWithinBoundary",
            Effect: "Allow",
            Action: "*",
            Resource: "*",
          },
        ],
      }),
    });

    const fn = new nodejs.NodejsFunction(this, "IamGuardrailFn", {
      runtime: lambda.Runtime.NODEJS_24_X,
      entry: path.join(__dirname, "..", "lambda", "iam-guardrail", "index.ts"),
      handler: "handler",
      timeout: cdk.Duration.seconds(cfg.lambda.timeoutSeconds),
      memorySize: cfg.lambda.memorySize,
      logRetention: cfg.lambda.logRetention,
      bundling: {
        minify: cfg.lambda.bundling.minify,
        sourceMap: cfg.lambda.bundling.sourceMap,
        target: cfg.lambda.bundling.target,
        externalModules: [],
      },
      environment: guardrailEnv(accountId, boundary.managedPolicyArn, cfg),
    });

    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "iam:GetRole",
          "iam:ListRoleTags",
          "iam:TagRole",
          "iam:ListAttachedRolePolicies",
          "iam:DetachRolePolicy",
          "iam:ListRolePolicies",
          "iam:GetRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "access-analyzer:ValidatePolicy",
        ],
        resources: ["*"],
      })
    );

    // EventBridge rule
    const rule = new events.Rule(this, "IamRiskyChangeRule", {
      ruleName: cfg.events.ruleName,
      description: cfg.events.description,
      eventPattern: {
        source: ["aws.iam"],
        detailType: ["AWS API Call via CloudTrail"],
        detail: {
          eventSource: ["iam.amazonaws.com"],
          eventName: cfg.events.eventNames,
          readOnly: [false],
        },
      },
    });

    rule.addTarget(new targets.LambdaFunction(fn));
  }
}