// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 TocharianOU Contributors

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { IAMConfig } from './types.js';
import {
  handleGetUser,
  handleListUsers,
  handleListAccessKeys,
  handleGetUserInlinePolicy,
} from './handlers/users.js';
import { checkTokenLimit } from './utils/token-limiter.js';

// Note: server.tool is called via (server as any) cast to avoid TypeScript
// exceeding instantiation-depth limits when inferring Zod schema generics.

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyTool = (name: string, desc: string, shape: unknown, cb: (args: unknown) => unknown) => void;

const GetUserSchema = z.object({
  userName: z
    .string()
    .optional()
    .describe(
      'IAM username to look up. If omitted, returns info about the caller identity. ' +
      'Example: "john.doe" or "service-account-ci"'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const ListUsersSchema = z.object({
  pathPrefix: z
    .string()
    .optional()
    .describe(
      'Filter users by IAM path prefix. Example: "/engineering/" or "/service-accounts/". ' +
      'Omit to list all users.'
    ),
  maxItems: z
    .number()
    .int()
    .min(1)
    .max(100)
    .optional()
    .describe('Maximum number of users to return (1–100, default: 50).'),
  marker: z
    .string()
    .optional()
    .describe('Pagination marker from a previous list_users response.'),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const ListAccessKeysSchema = z.object({
  userName: z
    .string()
    .optional()
    .describe(
      'IAM username whose access keys to list. If omitted, lists keys for the current caller. ' +
      'Example: "john.doe"'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

const GetUserInlinePolicySchema = z.object({
  userName: z
    .string()
    .describe('IAM username who owns the inline policy.'),
  policyName: z
    .string()
    .describe(
      'Inline policy name to retrieve. Use get_user to see the list of inline policy names.'
    ),
  break_token_rule: z
    .boolean()
    .optional()
    .default(false)
    .describe('Set to true to bypass token limits in critical situations (default: false).'),
});

export function registerUsersTools(
  server: McpServer,
  config: IAMConfig,
  maxTokenCall = 20000
): void {
  const registerTool = (server as any).tool.bind(server) as AnyTool;

  registerTool(
    'get_user',
    'Get detailed information about an IAM user: ARN, creation date, password last used, ' +
    'attached managed policies, inline policy names, and group memberships. ' +
    'Ideal for: investigating compromised accounts, understanding attacker permissions, ' +
    'verifying privilege scope during incident response.',
    GetUserSchema.shape,
    async (args: unknown) => {
      const parsed = GetUserSchema.parse(args);
      const text = await handleGetUser(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'list_users',
    'List IAM users in the account. Supports path prefix filtering and pagination. ' +
    'Shows username, ARN, creation date, and password last used. ' +
    'Ideal for: discovering service accounts, auditing human users, finding dormant accounts.',
    ListUsersSchema.shape,
    async (args: unknown) => {
      const parsed = ListUsersSchema.parse(args);
      const text = await handleListUsers(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'list_access_keys',
    'List IAM access keys for a user, including key ID, status (Active/Inactive), and creation date. ' +
    'Automatically flags keys older than 90 days as a security concern. ' +
    'Ideal for: identifying leaked or stale credentials, auditing long-lived access keys, ' +
    'confirming which key was used in a CloudTrail event.',
    ListAccessKeysSchema.shape,
    async (args: unknown) => {
      const parsed = ListAccessKeysSchema.parse(args);
      const text = await handleListAccessKeys(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );

  registerTool(
    'get_user_inline_policy',
    'Retrieve the full JSON document of an inline policy attached directly to an IAM user. ' +
    'Use get_user first to discover inline policy names. ' +
    'Ideal for: auditing custom permissions, finding overly permissive inline policies ' +
    'that may have been added during an attack.',
    GetUserInlinePolicySchema.shape,
    async (args: unknown) => {
      const parsed = GetUserInlinePolicySchema.parse(args);
      const text = await handleGetUserInlinePolicy(config, parsed);
      const tokenCheck = checkTokenLimit(text, maxTokenCall, parsed.break_token_rule ?? false);
      if (!tokenCheck.allowed) {
        return { content: [{ type: 'text', text: tokenCheck.error! }] };
      }
      return { content: [{ type: 'text', text }] };
    }
  );
}
