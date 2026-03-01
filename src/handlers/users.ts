// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 TocharianOU Contributors

import {
  GetUserCommand,
  ListUsersCommand,
  ListAccessKeysCommand,
  ListAttachedUserPoliciesCommand,
  ListUserPoliciesCommand,
  GetUserPolicyCommand,
  ListGroupsForUserCommand,
} from '@aws-sdk/client-iam';
import { IAMConfig } from '../types.js';
import { createIAMClient } from '../utils/api.js';

// ─────────────────────────────────────────────
// get_user
// ─────────────────────────────────────────────

export interface GetUserArgs {
  userName?: string;
}

export async function handleGetUser(config: IAMConfig, args: GetUserArgs): Promise<string> {
  const client = createIAMClient(config);

  const userResponse = await client.send(
    new GetUserCommand({ UserName: args.userName })
  );
  const user = userResponse.User;
  if (!user) throw new Error('User not found');

  // Fetch attached managed policies
  const attachedPoliciesResp = await client.send(
    new ListAttachedUserPoliciesCommand({ UserName: user.UserName })
  );
  const attachedPolicies = attachedPoliciesResp.AttachedPolicies ?? [];

  // Fetch inline policy names
  const inlinePolicyNamesResp = await client.send(
    new ListUserPoliciesCommand({ UserName: user.UserName })
  );
  const inlinePolicyNames = inlinePolicyNamesResp.PolicyNames ?? [];

  // Fetch group memberships
  const groupsResp = await client.send(
    new ListGroupsForUserCommand({ UserName: user.UserName })
  );
  const groups = groupsResp.Groups ?? [];

  const lines: string[] = [];
  lines.push(`IAM User: ${user.UserName}`);
  lines.push(`User ID:  ${user.UserId}`);
  lines.push(`ARN:      ${user.Arn}`);
  lines.push(`Path:     ${user.Path}`);
  lines.push(`Created:  ${user.CreateDate?.toISOString() ?? 'unknown'}`);
  lines.push(
    `Password last used: ${user.PasswordLastUsed?.toISOString() ?? 'never / no console access'}`
  );
  lines.push('');

  lines.push(`Attached Managed Policies (${attachedPolicies.length}):`);
  if (attachedPolicies.length === 0) {
    lines.push('  (none)');
  } else {
    attachedPolicies.forEach((p) => lines.push(`  • ${p.PolicyName}  ${p.PolicyArn}`));
  }
  lines.push('');

  lines.push(`Inline Policies (${inlinePolicyNames.length}):`);
  if (inlinePolicyNames.length === 0) {
    lines.push('  (none)');
  } else {
    inlinePolicyNames.forEach((name) => lines.push(`  • ${name}`));
  }
  lines.push('');

  lines.push(`Group Memberships (${groups.length}):`);
  if (groups.length === 0) {
    lines.push('  (none)');
  } else {
    groups.forEach((g) => lines.push(`  • ${g.GroupName}  ${g.Arn}`));
  }

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// list_users
// ─────────────────────────────────────────────

export interface ListUsersArgs {
  pathPrefix?: string;
  maxItems?: number;
  marker?: string;
}

export async function handleListUsers(config: IAMConfig, args: ListUsersArgs): Promise<string> {
  const client = createIAMClient(config);

  const maxItems = Math.min(args.maxItems ?? 50, 100);

  const response = await client.send(
    new ListUsersCommand({
      PathPrefix: args.pathPrefix,
      MaxItems: maxItems,
      Marker: args.marker,
    })
  );

  const users = response.Users ?? [];
  const lines: string[] = [];
  lines.push(`IAM Users`);
  if (args.pathPrefix) lines.push(`Path prefix: ${args.pathPrefix}`);
  lines.push(`Returned: ${users.length} user(s)`);
  if (response.IsTruncated) {
    lines.push(`⟶ More results available. Use marker: ${response.Marker}`);
  }
  lines.push('');

  if (users.length === 0) {
    lines.push('No IAM users found.');
  } else {
    users.forEach((u) => {
      const created = u.CreateDate?.toISOString().split('T')[0] ?? 'unknown';
      const lastUsed = u.PasswordLastUsed
        ? u.PasswordLastUsed.toISOString().split('T')[0]
        : 'never';
      lines.push(`• ${u.UserName}`);
      lines.push(`  ARN: ${u.Arn}`);
      lines.push(`  Created: ${created} | Password last used: ${lastUsed}`);
    });
  }

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// list_access_keys
// ─────────────────────────────────────────────

export interface ListAccessKeysArgs {
  userName?: string;
}

export async function handleListAccessKeys(
  config: IAMConfig,
  args: ListAccessKeysArgs
): Promise<string> {
  const client = createIAMClient(config);

  const response = await client.send(
    new ListAccessKeysCommand({ UserName: args.userName })
  );

  const keys = response.AccessKeyMetadata ?? [];
  const userName = args.userName ?? '(current caller)';

  const lines: string[] = [];
  lines.push(`IAM Access Keys for: ${userName}`);
  lines.push(`Found: ${keys.length} key(s)`);
  lines.push('');

  if (keys.length === 0) {
    lines.push('No access keys found.');
  } else {
    keys.forEach((k) => {
      const statusIcon = k.Status === 'Active' ? '🟢 Active' : '🔴 Inactive';
      const created = k.CreateDate?.toISOString() ?? 'unknown';
      lines.push(`• ${k.AccessKeyId}`);
      lines.push(`  Status:  ${statusIcon}`);
      lines.push(`  Created: ${created}`);

      // Flag old active keys as a security concern
      if (k.Status === 'Active' && k.CreateDate) {
        const ageDays = Math.floor(
          (Date.now() - k.CreateDate.getTime()) / (1000 * 60 * 60 * 24)
        );
        if (ageDays > 90) {
          lines.push(`  ⚠️  Key is ${ageDays} days old – consider rotation`);
        }
      }
    });
  }

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// get_user_inline_policy
// ─────────────────────────────────────────────

export interface GetUserInlinePolicyArgs {
  userName: string;
  policyName: string;
}

export async function handleGetUserInlinePolicy(
  config: IAMConfig,
  args: GetUserInlinePolicyArgs
): Promise<string> {
  const client = createIAMClient(config);

  const response = await client.send(
    new GetUserPolicyCommand({
      UserName: args.userName,
      PolicyName: args.policyName,
    })
  );

  const decoded = decodeURIComponent(response.PolicyDocument ?? '{}');
  let pretty: string;
  try {
    pretty = JSON.stringify(JSON.parse(decoded), null, 2);
  } catch {
    pretty = decoded;
  }

  const lines: string[] = [];
  lines.push(`IAM Inline Policy: ${args.policyName}`);
  lines.push(`User: ${args.userName}`);
  lines.push('');
  lines.push('Policy Document:');
  lines.push(pretty);

  return lines.join('\n');
}
