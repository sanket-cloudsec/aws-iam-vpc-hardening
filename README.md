# Zero-Trust AWS VPC, Least-Privilege IAM & Automated Checkov IaC Security Gate

![Checkov IaC Security Gate](https://github.com/sanket-cloudsec/aws-iam-vpc-hardening/actions/workflows/iac-security-gate.yml/badge.svg)

Production-hardened AWS network segmentation, least-privilege IAM guardrails, and an automated **Checkov** Infrastructure-as-Code (IaC) security gate built in **Terraform** and **GitHub Actions**.

---

## Architecture Overview

```text
Internet
   │
   ▼
[Internet Gateway: cloudsec-igw]
   │
   ▼
[Public Subnet: 10.0.1.0/24] ──► [Bastion SG (SSH from Admin CIDR only)]
   │
   │  (Chained Security Group Reference: sg-bastion -> sg-private)
   ▼
[Private Subnet: 10.0.2.0/24] ──► [Private Tier SG (Zero Public IP / No IGW Route)]
   │
   ▼
[VPC Flow Logs (ALL Traffic)] ──► [CMK-Encrypted CloudWatch Logs] ──► [Port-22 Probe Alarm]