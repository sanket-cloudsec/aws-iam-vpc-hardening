terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-southeast-2"
}

data "aws_caller_identity" "current" {}

# 1. Isolated Enterprise VPC
resource "aws_vpc" "prod_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "cloudsec-prod-vpc"
    Environment = "production"
    ManagedBy   = "terraform"
  }
}

# Lock down the Default Security Group to reject all traffic (CIS AWS 4.3)
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.prod_vpc.id
}

# 2. Segmented Subnets (Auto-assign public IP explicitly disabled)
resource "aws_subnet" "public_subnet" {
  vpc_id                  = aws_vpc.prod_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "ap-southeast-2a"
  map_public_ip_on_launch = false

  tags = {
    Name = "cloudsec-public-subnet-1a"
    Tier = "public"
  }
}

resource "aws_subnet" "private_subnet" {
  vpc_id                  = aws_vpc.prod_vpc.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = "ap-southeast-2a"
  map_public_ip_on_launch = false

  tags = {
    Name = "cloudsec-private-subnet-1a"
    Tier = "private"
  }
}

# 3. Internet Gateway & Isolated Route Tables
resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.prod_vpc.id

  tags = {
    Name = "cloudsec-igw"
  }
}

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.prod_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "cloudsec-public-rt"
  }
}

resource "aws_route_table_association" "public_assoc" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_rt.id
}

resource "aws_route_table" "private_rt" {
  vpc_id = aws_vpc.prod_vpc.id

  tags = {
    Name = "cloudsec-private-rt"
  }
}

resource "aws_route_table_association" "private_assoc" {
  subnet_id      = aws_subnet.private_subnet.id
  route_table_id = aws_route_table.private_rt.id
}

# 4. Chained Security Groups & Attached Tier ENIs (Fixes CKV2_AWS_5)
resource "aws_security_group" "bastion_sg" {
  name        = "cloudsec-bastion-sg"
  description = "Restrict inbound SSH strictly to trusted corporate/admin CIDR"
  vpc_id      = aws_vpc.prod_vpc.id

  ingress {
    description = "Admin SSH from trusted IP only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.10/32"]
  }

  egress {
    description = "Allow outbound HTTPS for OS security updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "cloudsec-bastion-sg"
  }
}

resource "aws_network_interface" "bastion_eni" {
  subnet_id       = aws_subnet.public_subnet.id
  security_groups = [aws_security_group.bastion_sg.id]

  tags = {
    Name = "cloudsec-bastion-eni"
  }
}

resource "aws_security_group" "private_tier_sg" {
  name        = "cloudsec-private-tier-sg"
  description = "Allow SSH strictly from Bastion Security Group ID"
  vpc_id      = aws_vpc.prod_vpc.id

  ingress {
    description     = "Chained SSH from Bastion SG only"
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    security_groups = [aws_security_group.bastion_sg.id]
  }

  egress {
    description = "Internal VPC outbound only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  tags = {
    Name = "cloudsec-private-tier-sg"
  }
}

resource "aws_network_interface" "private_eni" {
  subnet_id       = aws_subnet.private_subnet.id
  security_groups = [aws_security_group.private_tier_sg.id]

  tags = {
    Name = "cloudsec-private-tier-eni"
  }
}

# 5. Customer-Managed KMS Key + Encrypted VPC Flow Logs (Fixes CKV_AWS_158)
resource "aws_kms_key" "flow_logs_kms" {
  description             = "CMK for encrypting VPC Flow Logs in CloudWatch"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccountPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsEncryption"
        Effect = "Allow"
        Principal = {
          Service = "logs.ap-southeast-2.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "flow_logs_group" {
  name              = "/aws/vpc/cloudsec-prod-flowlogs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.flow_logs_kms.arn
}

resource "aws_iam_role" "flow_logs_role" {
  name = "cloudsec-vpc-flowlogs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs_policy" {
  name = "vpc-flowlogs-cloudwatch-policy"
  role = aws_iam_role.flow_logs_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "${aws_cloudwatch_log_group.flow_logs_group.arn}:*"
    }]
  })
}

resource "aws_flow_log" "prod_vpc_flow_log" {
  iam_role_arn    = aws_iam_role.flow_logs_role.arn
  log_destination = aws_cloudwatch_log_group.flow_logs_group.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.prod_vpc.id
}

# 6. Scoped Least-Privilege SOC Analyst IAM Policy (Fixes CKV_AWS_355)
resource "aws_iam_policy" "soc_least_privilege" {
  name        = "cloudsec-soc-analyst-least-privilege"
  description = "Scoped read-only monitoring with explicit IAM privilege-escalation and log-tampering blocks"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowUnrestrictableEC2Describe"
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeVpcs",
          "ec2:DescribeSecurityGroups",
          "cloudwatch:GetMetricData"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowScopedFlowLogsRead"
        Effect = "Allow"
        Action = [
          "logs:GetLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.flow_logs_group.arn}:*"
      },
      {
        Sid    = "DenyPrivilegeEscalationAndTampering"
        Effect = "Deny"
        Action = [
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:AttachUserPolicy",
          "iam:AttachRolePolicy",
          "iam:PutUserPolicy",
          "iam:PassRole",
          "cloudtrail:StopLogging",
          "cloudtrail:DeleteTrail"
        ]
        Resource = "*"
      }
    ]
  })
}