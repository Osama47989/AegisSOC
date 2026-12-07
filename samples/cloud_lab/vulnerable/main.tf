provider "aws" {
  region = "eu-west-1"
}

resource "aws_s3_bucket" "insecure_storage" {
  bucket = "aegissoc-insecure-lab"
}

resource "aws_s3_bucket_public_access_block" "insecure_access" {
  bucket = aws_s3_bucket.insecure_storage.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_security_group" "insecure_network" {
  name        = "aegissoc-insecure-network"
  description = "Intentionally insecure laboratory configuration"

  ingress {
    description = "Unrestricted SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Unrestricted RDP"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "insecure_storage" {
  availability_zone = "eu-west-1a"
  size              = 20
  encrypted         = false
}

resource "aws_iam_policy" "excessive_permissions" {
  name = "aegissoc-insecure-policy"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}