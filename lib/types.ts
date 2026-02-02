import * as cdk from "aws-cdk-lib";
import { RetentionDays } from "aws-cdk-lib/aws-logs";

/**
 * Values/Settings for the IAM Auto-Remediation Stack.
 * Keep everything optional here, and apply defaults in normalizeIamAutoremediationProps().
 */
export interface IamAutoremediationValues {
  /**
   * Access Analyzer
   */
  createAccessAnalyzer?: boolean;
  analyzerName?: string;

  /**
   * Permissions Boundary
   */
  boundaryName?: string;

  /**
   * Lambda settings
   */
  lambda?: {
    memorySize?: number;
    timeoutSeconds?: number;
    logRetention?: RetentionDays;
    runtime?: "NODEJS_20_X" | "NODEJS_22_X" | "NODEJS_24_X";
    bundling?: {
      minify?: boolean;
      sourceMap?: boolean;
      target?: string;
    };
  };

  /**
   * Guardrail behavior (passed as Lambda env)
   */
  guardrail?: {
    safeMode?: boolean;

    /**
     * Comma-separated allowlist of role names (exact match).
     * You can pass either string[] or string (we normalize).
     */
    roleNameAllowlist?: string[] | string;

    autofixTagKey?: string;
    autofixTagValue?: string;

    breakglassTagKey?: string;
    breakglassTagValue?: string;
  };

  /**
   * EventBridge rule config
   */
  events?: {
    ruleName?: string;
    description?: string;

    /**
     * Which IAM API calls should trigger remediation
     */
    eventNames?: string[];
  };
}

export interface IamAutoremediationStackProps extends cdk.StackProps {
  values?: IamAutoremediationValues;
}

/**
 * Final resolved config (all defaults applied, all shapes normalized).
 */
export type IamAutoremediationResolved = Required<
  Omit<IamAutoremediationValues, "lambda" | "guardrail" | "events">
> & {
  lambda: {
    memorySize: number;
    timeoutSeconds: number;
    logRetention: RetentionDays;
    bundling: {
      minify: boolean;
      sourceMap: boolean;
      target: string;
    };
  };
  guardrail: {
    safeMode: boolean;
    roleNameAllowlist: string[]; // normalized to array
    autofixTagKey: string;
    autofixTagValue: string;
    breakglassTagKey: string;
    breakglassTagValue: string;
  };
  events: {
    ruleName?: string;
    description: string;
    eventNames: string[];
  };
};

function toArray(v?: string[] | string): string[] {
  if (!v) return [];
  if (Array.isArray(v)) return v;
  return v
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function normalizeIamAutoremediationProps(
  values?: IamAutoremediationValues
): IamAutoremediationResolved {
  const v = values ?? {};

  const resolved: IamAutoremediationResolved = {
    createAccessAnalyzer: v.createAccessAnalyzer ?? true,
    analyzerName: v.analyzerName ?? "foundra-account-analyzer",

    boundaryName: v.boundaryName ?? "foundra-permissions-boundary",

    lambda: {
      memorySize: v.lambda?.memorySize ?? 256,
      timeoutSeconds: v.lambda?.timeoutSeconds ?? 60,
      logRetention: v.lambda?.logRetention ?? RetentionDays.ONE_MONTH,
      bundling: {
        minify: v.lambda?.bundling?.minify ?? true,
        sourceMap: v.lambda?.bundling?.sourceMap ?? false,
        target: v.lambda?.bundling?.target ?? "es2022",
      },
    },

    guardrail: {
      safeMode: v.guardrail?.safeMode ?? true,
      roleNameAllowlist: toArray(v.guardrail?.roleNameAllowlist ?? [
        "health-app-role",
        "etl-role",
        "analytics-role",
      ]),
      autofixTagKey: v.guardrail?.autofixTagKey ?? "foundra:autofix",
      autofixTagValue: v.guardrail?.autofixTagValue ?? "true",
      breakglassTagKey: v.guardrail?.breakglassTagKey ?? "foundra:breakglass",
      breakglassTagValue: v.guardrail?.breakglassTagValue ?? "true",
    },

    events: {
      ruleName: v.events?.ruleName,
      description:
        v.events?.description ??
        "Auto-remediate overly permissive IAM role changes (Guardrails).",
      eventNames:
        v.events?.eventNames ?? ["AttachRolePolicy", "PutRolePolicy"],
    },
  };

  return resolved;
}

/**
 * Helper: makes it easy to pass to Lambda env.
 * Keep env values as strings (AWS Lambda env requirement).
 */
export function guardrailEnv(
  accountId: string,
  boundaryArn: string,
  cfg: IamAutoremediationResolved
): Record<string, string> {
  return {
    ACCOUNT_ID: accountId,
    BOUNDARY_ARN: boundaryArn,

    SAFE_MODE: cfg.guardrail.safeMode ? "true" : "false",
    ROLE_NAME_ALLOWLIST: cfg.guardrail.roleNameAllowlist.join(","),

    AUTOFIX_TAG_KEY: cfg.guardrail.autofixTagKey,
    AUTOFIX_TAG_VALUE: cfg.guardrail.autofixTagValue,

    BREAKGLASS_TAG_KEY: cfg.guardrail.breakglassTagKey,
    BREAKGLASS_TAG_VALUE: cfg.guardrail.breakglassTagValue,
  };
}