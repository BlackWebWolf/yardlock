terraform {
  required_version = "1.14.1"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.74.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }

  # Local state by default. For the S3 backend see docs/runbooks/private-test.md ("State").
}

provider "aws" {
  region              = var.region
  profile             = var.aws_profile
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      Project     = "yardlock"
      Environment = "private-test"
      ManagedBy   = "terraform"
    }
  }
}
