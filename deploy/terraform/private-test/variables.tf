variable "account_id" {
  description = "AWS account the `priv` profile must resolve to; the provider refuses any other account."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account id."
  }
}

variable "aws_profile" {
  description = "AWS CLI profile. Only `priv` is allowed for this stack."
  type        = string
  default     = "priv"
  validation {
    condition     = var.aws_profile == "priv"
    error_message = "This stack targets the private account only: aws_profile must be \"priv\"."
  }
}

variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "availability_zones" {
  description = "Two AZs: the first holds the instance and the RDS instance (no cross-AZ traffic), the second only satisfies the DB subnet group."
  type        = list(string)
  default     = ["eu-central-1a", "eu-central-1b"]
  validation {
    condition     = length(var.availability_zones) == 2
    error_message = "Exactly two availability zones."
  }
}

variable "vpc_cidr" {
  description = "Must not overlap the k3s pod/service CIDRs (10.42.0.0/16, 10.43.0.0/16), Tailscale (100.64.0.0/10) or the account's existing VPCs (172.31.0.0/16, 10.0.0.0/16)."
  type        = string
  default     = "10.70.0.0/16"
}

variable "instance_type" {
  description = "t4g.* is arm64 and needs arm64 (multi-arch) release images; see the runbook."
  type        = string
  default     = "t4g.medium"
}

variable "root_volume_gb" {
  type    = number
  default = 30
}

variable "ubuntu_build" {
  description = "Canonical Ubuntu 24.04 build date; selects /aws/service/canonical/ubuntu/server/24.04/stable/<build>/<arch>/hvm/ebs-gp3/ami-id. Bumping it replaces the instance."
  type        = string
  default     = "20261205"
}

variable "k3s_version" {
  type    = string
  default = "v1.37.3+k3s1"
}

variable "k3s_sha256" {
  description = "SHA-256 of the k3s binary for the instance architecture, from the release's sha256sum-<arch>.txt."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.k3s_sha256))
    error_message = "k3s_sha256 must be 64 lowercase hex characters."
  }
}

variable "tailscale_version" {
  type    = string
  default = "1.106.4"
}

variable "tailscale_sha256" {
  description = "SHA-256 of tailscale_<version>_<arch>.tgz from pkgs.tailscale.com/stable (the .sha256 file next to it)."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.tailscale_sha256))
    error_message = "tailscale_sha256 must be 64 lowercase hex characters."
  }
}

variable "tailscale_hostname" {
  type    = string
  default = "yardlock-test"
}

variable "tailnet_domain" {
  description = "MagicDNS suffix of the tailnet (admin console > DNS), e.g. tail1a2b3c.ts.net. The app is https://<tailscale_hostname>.<tailnet_domain>."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]+\\.ts\\.net$", var.tailnet_domain))
    error_message = "tailnet_domain must look like tailXXXX.ts.net."
  }
}

variable "tailscale_authkey_parameter" {
  description = "SecureString created by hand before apply (never by Terraform, so the key never enters state)."
  type        = string
  default     = "/yardlock/private-test/tailscale-auth-key"
}

variable "postgres_version" {
  type    = string
  default = "16.16"
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "db_password_version" {
  description = "Bump to generate and write new DB passwords (write-only attributes); then re-run bootstrap/render-secrets.sh and helm upgrade."
  type        = number
  default     = 1
}

variable "image_repository" {
  description = "Release images from .github/workflows/image.yml: ghcr.io/<owner>/<repo> and <...>-scanner, lowercase."
  type        = string
  default     = "ghcr.io/blackwebwolf/yardlock"
}

variable "gateway_image_digest" {
  description = "Digest of the cosign-verified gateway image (runbook: Images)."
  type        = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.gateway_image_digest))
    error_message = "gateway_image_digest must be sha256:<64 hex>."
  }
}

variable "scanner_image_digest" {
  description = "Digest of the cosign-verified scanner image from the same release tag."
  type        = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.scanner_image_digest))
    error_message = "scanner_image_digest must be sha256:<64 hex>."
  }
}

variable "anchor_retention_days" {
  description = "Default Object Lock retention (GOVERNANCE) on the audit-anchors bucket."
  type        = number
  default     = 7
}
