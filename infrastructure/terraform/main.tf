# Optional Terraform Sandbox Template — Read-Only AWS IAM Role for IdentitySentinel
# IMPORTANT: Do NOT run `terraform apply` without explicit account owner approval.
# Zero paid resources are defined in this file (IAM Role and Policy are free-tier control plane objects).

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "trusted_connector_principal_arn" {
  type        = string
  description = "ARN of the authorised IdentitySentinel lab connector principal allowed to assume the read-only role."
}

variable "sts_external_id" {
  type        = string
  description = "Mandatory STS ExternalId to prevent confused-deputy cross-account assumption."
  sensitive   = true
}

resource "aws_iam_role" "identitysentinel_readonly_lab" {
  name        = "IdentitySentinelReadOnlyLabRole"
  description = "Read-only IAM and CloudTrail discovery role for IdentitySentinel lab"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = var.trusted_connector_principal_arn
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.sts_external_id
          }
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "identitysentinel_readonly_permissions" {
  name = "IdentitySentinelMinimalReadOnlyPolicy"
  role = aws_iam_role.identitysentinel_readonly_lab.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "MinimalReadOnlyIamAndCloudTrail"
        Effect = "Allow"
        Action = [
          "iam:GetAccountSummary",
          "iam:ListUsers",
          "iam:ListRoles",
          "iam:ListPolicies",
          "iam:ListAttachedRolePolicies",
          "iam:ListAttachedUserPolicies",
          "cloudtrail:LookupEvents"
        ]
        Resource = "*"
      }
    ]
  })
}
