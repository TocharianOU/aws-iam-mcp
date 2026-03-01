# aws-iam-mcp

AWS IAM MCP Server for security investigations – user/role inspection, policy analysis, access key audit, and privilege simulation.

## Tools

| Tool | Description |
|------|-------------|
| `get_user` | Get IAM user details: policies, groups, password last used |
| `list_users` | List all IAM users with creation date and last login |
| `list_access_keys` | List access keys with status and age (flags keys >90 days) |
| `get_user_inline_policy` | Retrieve full JSON of a user's inline policy |
| `list_attached_policies` | List managed policies attached to a user or role |
| `get_policy_document` | Get full policy JSON (Statement, Action, Resource, Condition) |
| `simulate_policy` | Simulate if a principal can perform specific actions |
| `get_role` | Get role details, attached policies, and trust policy |
| `list_roles` | List IAM roles with creation date and description |

## Configuration

| Variable | Required | Description |
|----------|----------|-------------|
| `AWS_ACCESS_KEY_ID` | Yes | IAM Access Key ID |
| `AWS_SECRET_ACCESS_KEY` | Yes | IAM Secret Access Key |
| `AWS_DEFAULT_REGION` | Yes | Region (IAM is global; `us-east-1` is canonical) |
| `AWS_SESSION_TOKEN` | No | Temporary credentials (AssumeRole / SSO) |
| `AWS_TIMEOUT` | No | Request timeout ms (default: `30000`) |
| `MAX_TOKEN_CALL` | No | Token limit per response (default: `20000`) |

## IAM Minimum Permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GetUser",
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupsForUser",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:SimulatePrincipalPolicy",
        "iam:GetRole",
        "iam:ListRoles"
      ],
      "Resource": "*"
    }
  ]
}
```

## Security Investigation Examples

**Investigate a compromised user:**
```
get_user(userName: "john.doe")
list_access_keys(userName: "john.doe")
list_attached_policies(principalArn: "arn:aws:iam::123456789012:user/john.doe", entityType: "User")
```

**Check if an attacker can escalate privileges:**
```
simulate_policy(
  principalArn: "arn:aws:iam::123456789012:user/attacker",
  actionNames: ["iam:CreateUser", "iam:AttachUserPolicy", "sts:AssumeRole"]
)
```

**Audit a Lambda execution role:**
```
get_role(roleName: "MyLambdaExecutionRole")
get_policy_document(policyArn: "arn:aws:iam::123456789012:policy/LambdaPolicy")
```

## License

Apache 2.0 – Copyright (c) 2024 TocharianOU Contributors
