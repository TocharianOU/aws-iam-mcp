// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 TocharianOU Contributors

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { IAMConfig } from './types.js';
import {
  handleListAttachedPolicies,
  handleGetPolicyDocument,
  handleSimulatePolicy,
  handleGetRole,
  handleListRoles,
} from './handlers/policies.js';
import { checkTokenLimit } from './utils/token-limiter.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyTool = (name: string, desc: string, shape: unknown, cb: (args: unknown) => unknown) => void;

const ListAttachedPoliciesSchema = z.object({
  principalArn: z
    .string()
    .describe(
      'ARN of the IAM user or role to inspect. ' +
      'Examples: "arn:aws:iam::123456789012:user/john.doe" or ' +
      '"arn:aws:iam::123456789012:role/MyLambdaRole"'
    ),
  entityType: z
    .enum(['User', 'Role'])
    .describe('Whether the principal is a User or Role.'),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const GetPolicyDocumentSchema = z.object({
  policyArn: z
    .string()
    .describe(
      'ARN of the IAM managed policy. ' +
      'Example: "arn:aws:iam::aws:policy/ReadOnlyAccess" (AWS managed) or ' +
      '"arn:aws:iam::123456789012:policy/MyCustomPolicy" (customer managed).'
    ),
  versionId: z
    .string()
    .optional()
    .describe(
      'Specific version ID to retrieve (e.g. "v3"). Defaults to the current default version.'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const SimulatePolicySchema = z.object({
  principalArn: z
    .string()
    .describe(
      'ARN of the IAM user or role to simulate for. ' +
      'Example: "arn:aws:iam::123456789012:user/attacker" or ' +
      '"arn:aws:iam::123456789012:role/CompromisedRole"'
    ),
  actionNames: z
    .array(z.string())
    .min(1)
    .max(50)
    .describe(
      'List of IAM actions to simulate (up to 50). ' +
      'Examples: ["s3:GetObject", "ec2:DescribeInstances", "iam:CreateUser", "sts:AssumeRole"]. ' +
      'Use "*" to check all actions (not recommended – use specific actions instead).'
    ),
  resourceArns: z
    .array(z.string())
    .optional()
    .describe(
      'List of resource ARNs to simulate against. Defaults to ["*"]. ' +
      'Example: ["arn:aws:s3:::my-sensitive-bucket/*"]'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const GetRoleSchema = z.object({
  roleName: z
    .string()
    .describe(
      'IAM role name (not ARN) to inspect. ' +
      'Example: "MyLambdaExecutionRole" or "AWSServiceRoleForEC2"'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const ListRolesSchema = z.object({
  pathPrefix: z
    .string()
    .optional()
    .describe(
      'Filter roles by IAM path prefix. Example: "/aws-service-role/" or "/custom/". ' +
      'Omit to list all roles.'
    ),
  maxItems: z
    .number()
    .int()
    .min(1)
    .max(100)
    .optional()
    .describe('Maximum number of roles to return (1–100, default: 50).'),
  marker: z
    .string()
    .optional()
    .describe('Pagination marker from a previous list_roles response.'),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

export function registerPoliciesTools(
  server: McpServer,
  config: IAMConfig,
  maxTokenCall = 20000
): void {
  const registerTool = (server as any).tool.bind(server) as AnyTool;

  registerTool(
    'list_attached_policies',
    'List managed policies attached to an IAM user or role. ' +
    'Returns policy names and ARNs. Use get_policy_document to expand the full permission content. ' +
    'Ideal for: quickly mapping an entity\'s permission scope, identifying overly permissive policies ' +
    'like AdministratorAccess attached to a compromised account.',
    ListAttachedPoliciesSchema.shape,
    async (args: unknown) => {
      const parsed = ListAttachedPoliciesSchema.parse(args);
      const text = await handleListAttachedPolicies(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'get_policy_document',
    'Retrieve the full JSON policy document for an IAM managed policy (AWS or customer managed). ' +
    'Shows Statement array with Effect, Action, Resource, and Condition fields. ' +
    'Ideal for: auditing exact permission boundaries, understanding what an attacker can do, ' +
    'detecting wildcard (*) permissions or missing resource constraints.',
    GetPolicyDocumentSchema.shape,
    async (args: unknown) => {
      const parsed = GetPolicyDocumentSchema.parse(args);
      const text = await handleGetPolicyDocument(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'simulate_policy',
    'Simulate whether an IAM user or role is allowed to perform specific actions on resources. ' +
    'Returns allowed / explicitDeny / implicitDeny for each action, plus which policy matched. ' +
    'Ideal for: confirming attack feasibility (can this account read S3?), ' +
    'verifying privilege escalation paths (can this role call iam:CreateUser?), ' +
    'and validating security controls without performing actual API calls.',
    SimulatePolicySchema.shape,
    async (args: unknown) => {
      const parsed = SimulatePolicySchema.parse(args);
      const text = await handleSimulatePolicy(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'get_role',
    'Get detailed information about an IAM role: ARN, attached policies, and trust policy. ' +
    'The trust policy shows who (which services, accounts, or users) can assume this role. ' +
    'Ideal for: analyzing lateral movement paths via role assumption, ' +
    'understanding cross-account trust relationships, ' +
    'investigating service roles used by Lambda / EC2 / ECS.',
    GetRoleSchema.shape,
    async (args: unknown) => {
      const parsed = GetRoleSchema.parse(args);
      const text = await handleGetRole(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'list_roles',
    'List IAM roles in the account. Supports path prefix filtering and pagination. ' +
    'Shows role name, ARN, creation date, and description. ' +
    'Ideal for: discovering service roles, finding overly broad roles, ' +
    'mapping potential privilege escalation targets via role assumption.',
    ListRolesSchema.shape,
    async (args: unknown) => {
      const parsed = ListRolesSchema.parse(args);
      const text = await handleListRoles(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );
}
