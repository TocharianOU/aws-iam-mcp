// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 TocharianOU Contributors

import {
  GetPolicyCommand,
  GetPolicyVersionCommand,
  ListAttachedUserPoliciesCommand,
  ListAttachedRolePoliciesCommand,
  SimulatePrincipalPolicyCommand,
  GetRoleCommand,
  ListRolesCommand,
} from '@aws-sdk/client-iam';
import { IAMConfig } from '../types.js';
import { createIAMClient } from '../utils/api.js';

// ─────────────────────────────────────────────
// list_attached_policies
// ─────────────────────────────────────────────

export interface ListAttachedPoliciesArgs {
  principalArn: string;
  entityType: 'User' | 'Role';
}

export async function handleListAttachedPolicies(
  config: IAMConfig,
  args: ListAttachedPoliciesArgs
): Promise<string> {
  const client = createIAMClient(config);

  // Extract name from ARN for the SDK call
  const arnParts = args.principalArn.split('/');
  const entityName = arnParts[arnParts.length - 1];

  let policies: Array<{ PolicyName?: string; PolicyArn?: string }> = [];

  if (args.entityType === 'User') {
    const resp = await client.send(
      new ListAttachedUserPoliciesCommand({ UserName: entityName })
    );
    policies = resp.AttachedPolicies ?? [];
  } else {
    const resp = await client.send(
      new ListAttachedRolePoliciesCommand({ RoleName: entityName })
    );
    policies = resp.AttachedPolicies ?? [];
  }

  const lines: string[] = [];
  lines.push(`Attached Managed Policies for ${args.entityType}: ${entityName}`);
  lines.push(`ARN: ${args.principalArn}`);
  lines.push(`Found: ${policies.length} policy(ies)`);
  lines.push('');

  if (policies.length === 0) {
    lines.push('No managed policies attached.');
    lines.push('Note: Check inline policies and group memberships separately.');
  } else {
    policies.forEach((p) => {
      lines.push(`• ${p.PolicyName}`);
      lines.push(`  ARN: ${p.PolicyArn}`);
    });
  }

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// get_policy_document
// ─────────────────────────────────────────────

export interface GetPolicyDocumentArgs {
  policyArn: string;
  versionId?: string;
}

export async function handleGetPolicyDocument(
  config: IAMConfig,
  args: GetPolicyDocumentArgs
): Promise<string> {
  const client = createIAMClient(config);

  // Get policy metadata to find the default version
  const policyResp = await client.send(new GetPolicyCommand({ PolicyArn: args.policyArn }));
  const policy = policyResp.Policy;
  if (!policy) throw new Error(`Policy not found: ${args.policyArn}`);

  const versionId = args.versionId ?? policy.DefaultVersionId;
  if (!versionId) throw new Error('Could not determine policy version');

  const versionResp = await client.send(
    new GetPolicyVersionCommand({ PolicyArn: args.policyArn, VersionId: versionId })
  );

  const policyVersion = versionResp.PolicyVersion;
  if (!policyVersion?.Document) throw new Error('Policy document is empty');

  const decoded = decodeURIComponent(policyVersion.Document);
  let pretty: string;
  try {
    pretty = JSON.stringify(JSON.parse(decoded), null, 2);
  } catch {
    pretty = decoded;
  }

  const lines: string[] = [];
  lines.push(`IAM Policy: ${policy.PolicyName}`);
  lines.push(`ARN:         ${policy.Arn}`);
  lines.push(`Version:     ${versionId} (default: ${policy.DefaultVersionId})`);
  lines.push(`Created:     ${policy.CreateDate?.toISOString() ?? 'unknown'}`);
  lines.push(`Updated:     ${policy.UpdateDate?.toISOString() ?? 'unknown'}`);
  lines.push(`Description: ${policy.Description ?? '(none)'}`);
  lines.push('');
  lines.push('Policy Document:');
  lines.push(pretty);

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// simulate_policy
// ─────────────────────────────────────────────

export interface SimulatePolicyArgs {
  principalArn: string;
  actionNames: string[];
  resourceArns?: string[];
}

export async function handleSimulatePolicy(
  config: IAMConfig,
  args: SimulatePolicyArgs
): Promise<string> {
  const client = createIAMClient(config);

  const resourceArns =
    args.resourceArns && args.resourceArns.length > 0 ? args.resourceArns : ['*'];

  const response = await client.send(
    new SimulatePrincipalPolicyCommand({
      PolicySourceArn: args.principalArn,
      ActionNames: args.actionNames,
      ResourceArns: resourceArns,
    })
  );

  const results = response.EvaluationResults ?? [];

  const lines: string[] = [];
  lines.push(`IAM Policy Simulation`);
  lines.push(`Principal: ${args.principalArn}`);
  lines.push(`Resources: ${resourceArns.join(', ')}`);
  lines.push(`Actions simulated: ${args.actionNames.length}`);
  lines.push('');

  if (results.length === 0) {
    lines.push('No evaluation results returned.');
  } else {
    results.forEach((r) => {
      const decision = r.EvalDecision ?? 'unknown';
      const icon =
        decision === 'allowed' ? '✅' :
        decision === 'explicitDeny' ? '❌' : '⚠️';
      lines.push(`${icon} ${r.EvalActionName}`);
      lines.push(`   Decision: ${decision}`);

      if (r.MatchedStatements && r.MatchedStatements.length > 0) {
        const sources = r.MatchedStatements
          .map((s) => s.SourcePolicyId)
          .filter(Boolean)
          .join(', ');
        if (sources) lines.push(`   Matched policies: ${sources}`);
      }

      if (r.MissingContextValues && r.MissingContextValues.length > 0) {
        lines.push(`   Missing context: ${r.MissingContextValues.join(', ')}`);
      }
    });
  }

  const allowed = results.filter((r) => r.EvalDecision === 'allowed').length;
  const denied = results.filter((r) => r.EvalDecision !== 'allowed').length;
  lines.push('');
  lines.push(`Summary: ${allowed} allowed, ${denied} denied`);

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// get_role
// ─────────────────────────────────────────────

export interface GetRoleArgs {
  roleName: string;
}

export async function handleGetRole(config: IAMConfig, args: GetRoleArgs): Promise<string> {
  const client = createIAMClient(config);

  const roleResp = await client.send(new GetRoleCommand({ RoleName: args.roleName }));
  const role = roleResp.Role;
  if (!role) throw new Error(`Role not found: ${args.roleName}`);

  const attachedResp = await client.send(
    new ListAttachedRolePoliciesCommand({ RoleName: args.roleName })
  );
  const attachedPolicies = attachedResp.AttachedPolicies ?? [];

  let trustPolicy = '{}';
  if (role.AssumeRolePolicyDocument) {
    const decoded = decodeURIComponent(role.AssumeRolePolicyDocument);
    try {
      trustPolicy = JSON.stringify(JSON.parse(decoded), null, 2);
    } catch {
      trustPolicy = decoded;
    }
  }

  const lines: string[] = [];
  lines.push(`IAM Role: ${role.RoleName}`);
  lines.push(`Role ID:  ${role.RoleId}`);
  lines.push(`ARN:      ${role.Arn}`);
  lines.push(`Path:     ${role.Path}`);
  lines.push(`Created:  ${role.CreateDate?.toISOString() ?? 'unknown'}`);
  lines.push(`Max session duration: ${role.MaxSessionDuration ?? 3600}s`);
  if (role.Description) lines.push(`Description: ${role.Description}`);
  lines.push('');

  lines.push(`Attached Managed Policies (${attachedPolicies.length}):`);
  if (attachedPolicies.length === 0) {
    lines.push('  (none)');
  } else {
    attachedPolicies.forEach((p) => lines.push(`  • ${p.PolicyName}  ${p.PolicyArn}`));
  }
  lines.push('');

  lines.push('Trust Policy (who can assume this role):');
  lines.push(trustPolicy);

  return lines.join('\n');
}

// ─────────────────────────────────────────────
// list_roles
// ─────────────────────────────────────────────

export interface ListRolesArgs {
  pathPrefix?: string;
  maxItems?: number;
  marker?: string;
}

export async function handleListRoles(config: IAMConfig, args: ListRolesArgs): Promise<string> {
  const client = createIAMClient(config);

  const maxItems = Math.min(args.maxItems ?? 50, 100);

  const response = await client.send(
    new ListRolesCommand({
      PathPrefix: args.pathPrefix,
      MaxItems: maxItems,
      Marker: args.marker,
    })
  );

  const roles = response.Roles ?? [];
  const lines: string[] = [];
  lines.push(`IAM Roles`);
  if (args.pathPrefix) lines.push(`Path prefix: ${args.pathPrefix}`);
  lines.push(`Returned: ${roles.length} role(s)`);
  if (response.IsTruncated) {
    lines.push(`⟶ More results available. Use marker: ${response.Marker}`);
  }
  lines.push('');

  if (roles.length === 0) {
    lines.push('No IAM roles found.');
  } else {
    roles.forEach((r) => {
      const created = r.CreateDate?.toISOString().split('T')[0] ?? 'unknown';
      lines.push(`• ${r.RoleName}`);
      lines.push(`  ARN: ${r.Arn}`);
      lines.push(`  Created: ${created}`);
      if (r.Description) lines.push(`  Description: ${r.Description}`);
    });
  }

  return lines.join('\n');
}
