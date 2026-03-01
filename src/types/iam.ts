// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 TocharianOU Contributors

export type EntityType = 'User' | 'Role' | 'Group';

export type PolicyScopeType = 'All' | 'AWS' | 'Local';

export type SimulationResult = 'allowed' | 'explicitDeny' | 'implicitDeny';

export interface AttachedPolicy {
  policyName: string;
  policyArn: string;
}

export interface AccessKeyInfo {
  accessKeyId: string;
  status: 'Active' | 'Inactive';
  createDate?: Date;
  userName: string;
}

export interface UserSummary {
  userId: string;
  userName: string;
  arn: string;
  path: string;
  createDate?: Date;
  passwordLastUsed?: Date;
}

export interface RoleSummary {
  roleId: string;
  roleName: string;
  arn: string;
  path: string;
  createDate?: Date;
  description?: string;
  maxSessionDuration?: number;
}

export interface PolicyStatement {
  effect: string;
  action: string | string[];
  resource: string | string[];
  condition?: Record<string, unknown>;
}
