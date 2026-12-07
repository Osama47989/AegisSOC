provider "aws" {
  region = "eu-west-1"
}

# Customer-managed encryption key

resource "aws_kms_key" "security_key" {
  description             = "AegisSOC encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

# Secure S3 storage

resource "aws_s3_bucket" "secure_storage" {
  bucket = "aegissoc-secure-lab"
}

resource "aws_s3_bucket_public_access_block" "secure_access" {
  bucket = aws_s3_bucket.secure_storage.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "secure_versioning" {
  bucket = aws_s3_bucket.secure_storage.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_encryption" {
  bucket = aws_s3_bucket.secure_storage.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.security_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

# Dedicated access logging bucket

resource "aws_s3_bucket" "audit_logs" {
  bucket = "aegissoc-audit-logs-lab"
}

resource "aws_s3_bucket_public_access_block" "audit_access" {
  bucket = aws_s3_bucket.audit_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_versioning" {
  bucket = aws_s3_bucket.audit_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_encryption" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "audit_policy" {
  bucket = aws_s3_bucket.audit_logs.id

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Effect = "Allow"

        Principal = {
          Service = "logging.s3.amazonaws.com"
        }

        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.audit_logs.arn}/access-logs/*"

        Condition = {
          ArnLike = {
            "aws:SourceArn" = aws_s3_bucket.secure_storage.arn
          }
        }
      }
    ]
  })
}

resource "aws_s3_bucket_logging" "secure_logging" {
  bucket = aws_s3_bucket.secure_storage.id

  target_bucket = aws_s3_bucket.audit_logs.id
  target_prefix = "access-logs/"
}

# Restricted network access

resource "aws_security_group" "secure_network" {
  name        = "aegissoc-secure-network"
  description = "Restricted laboratory network access"

  ingress {
    description = "SSH from authorised private network"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.10.0/24"]
  }

  ingress {
    description = "RDP from authorised private network"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["10.0.10.0/24"]
  }

  egress {
    description = "HTTPS to internal services"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.20.0/24"]
  }
}

# Encrypted EBS storage

resource "aws_ebs_volume" "secure_storage" {
  availability_zone = "eu-west-1a"
  size              = 20
  encrypted         = true
  kms_key_id        = aws_kms_key.security_key.arn
}

# Least-privilege IAM policy

resource "aws_iam_policy" "restricted_permissions" {
  name = "aegissoc-restricted-policy"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.secure_storage.arn}/*"
      }
    ]
  })
}