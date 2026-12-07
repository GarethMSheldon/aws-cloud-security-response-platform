terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  # Remote state is strongly recommended. Uncomment and fill in after creating the bucket and lock table
  # (see docs/DEPLOYMENT.md, "Bootstrap remote state").
  # backend "s3" {
  #   bucket         = "your-org-terraform-state"
  #   key            = "csr-platform/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "terraform-locks"
  # }
}
