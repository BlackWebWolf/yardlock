locals {
  name         = "yardlock-private-test"
  param_prefix = "/yardlock/private-test"
  namespace    = "yardlock"
  db_name      = "yardlock"
  db_roles = {
    owner   = "yardlock_owner"
    gateway = "yardlock_gateway"
    jobs    = "yardlock_jobs"
    scan    = "yardlock_scan"
    audit   = "yardlock_audit"
  }
  arch          = contains(data.aws_ec2_instance_type.host.supported_architectures, "arm64") ? "arm64" : "amd64"
  blobs_bucket  = "${local.name}-blobs-${var.account_id}"
  anchor_bucket = "${local.name}-anchors-${var.account_id}"
  app_host      = "${var.tailscale_hostname}.${var.tailnet_domain}"
  s3_cidrs      = sort([for e in data.aws_ec2_managed_prefix_list.s3.entries : e.cidr])

  # Google: any account (personal Gmail too), narrowed to google_allowed_emails; groups alone grant access.
  # e2e-strict: the test IdP again, but requiring a group, so the e2e suite exercises "Waiting for access".
  auth_providers = concat(
    var.google_client_id == "" ? [] : [merge(
      {
        id                 = "google"
        name               = "Google"
        kind               = "google"
        client_id          = var.google_client_id
        client_secret_file = "/var/run/yardlock/auth/google-client-secret"
        allow_any_account  = true
      },
      length(var.google_allowed_emails) > 0 ? { allowed_emails = var.google_allowed_emails } : null,
    )],
    var.test_identity_provider ? [{
      id                 = "e2e-strict"
      name               = "Test IdP (group required)"
      kind               = "oidc"
      issuer             = "https://${local.app_host}/idp"
      client_id          = "yardlock-test"
      client_secret_file = "/var/run/yardlock/auth/devidp-client-secret"
      require_group      = true
    }] : [],
  )
}

data "aws_ec2_instance_type" "host" {
  instance_type = var.instance_type
}

data "aws_ssm_parameter" "ami" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/${var.ubuntu_build}/${local.arch}/hvm/ebs-gp3/ami-id"
}

data "aws_ec2_managed_prefix_list" "s3" {
  name = "com.amazonaws.${var.region}.s3"
}

# ---------------------------------------------------------------- KMS

resource "aws_kms_key" "main" {
  description             = "${local.name}: S3, RDS, EBS and SSM parameters"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "main" {
  name          = "alias/${local.name}"
  target_key_id = aws_kms_key.main.key_id
}

# ---------------------------------------------------------------- network

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

# Strips the default SG's allow-all rules so nothing can attach to it by accident.
resource "aws_default_security_group" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = local.name }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 0)
  availability_zone       = var.availability_zones[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.name}-public" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 10 + count.index)
  availability_zone = var.availability_zones[count.index]
  tags              = { Name = "${local.name}-private-${var.availability_zones[count.index]}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${local.name}-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${local.name}-private" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# Free gateway endpoint: blob/anchor traffic stays off the internet path and the
# NetworkPolicy can allow S3 by its prefix-list CIDRs.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id, aws_route_table.private.id]
  tags              = { Name = "${local.name}-s3" }
}

resource "aws_security_group" "host" {
  name        = "${local.name}-host"
  description = "k3s host: no inbound at all; reached only via Tailscale and SSM"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_egress_rule" "host_all" {
  security_group_id = aws_security_group.host.id
  description       = "Tailscale, SSM, GHCR, upstream registries, RDS, S3"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "db" {
  name        = "${local.name}-db"
  description = "RDS: PostgreSQL from the k3s host only"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_host" {
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from the k3s host (pods are SNATed to the host)"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.host.id
}

# ---------------------------------------------------------------- secrets (SSM)

# Ephemeral + write-only: the generated passwords never enter state or plan output.
ephemeral "random_password" "db" {
  for_each = local.db_roles
  length   = 40
  special  = false
}

resource "aws_ssm_parameter" "db_password" {
  for_each         = local.db_roles
  name             = "${local.param_prefix}/db/${each.key}-password"
  description      = "Password of PostgreSQL role ${each.value}"
  type             = "SecureString"
  key_id           = aws_kms_key.main.arn
  value_wo         = ephemeral.random_password.db[each.key].result
  value_wo_version = var.db_password_version
}

resource "aws_ssm_parameter" "db_endpoint" {
  name  = "${local.param_prefix}/db/endpoint"
  type  = "String"
  value = aws_db_instance.main.address
}

# ---------------------------------------------------------------- RDS

resource "aws_db_subnet_group" "main" {
  name       = local.name
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_parameter_group" "main" {
  name   = "${local.name}-pg16"
  family = "postgres16"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "main" {
  identifier     = local.name
  engine         = "postgres"
  engine_version = var.postgres_version
  instance_class = var.db_instance_class

  allocated_storage     = 20
  max_allocated_storage = 0
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.main.arn

  db_name             = local.db_name
  username            = local.db_roles.owner
  password_wo         = ephemeral.random_password.db["owner"].result
  password_wo_version = var.db_password_version

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  parameter_group_name   = aws_db_parameter_group.main.name
  availability_zone      = var.availability_zones[0]
  publicly_accessible    = false
  multi_az               = false
  ca_cert_identifier     = "rds-ca-rsa2048-g1"

  backup_retention_period   = 7
  backup_window             = "01:00-01:30"
  maintenance_window        = "sun:02:00-sun:03:00"
  copy_tags_to_snapshot     = true
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.name}-final"

  auto_minor_version_upgrade   = false
  allow_major_version_upgrade  = false
  performance_insights_enabled = false
  monitoring_interval          = 0
}

# ---------------------------------------------------------------- S3

resource "aws_s3_bucket" "blobs" {
  bucket = local.blobs_bucket
}

resource "aws_s3_bucket" "anchors" {
  bucket              = local.anchor_bucket
  object_lock_enabled = true
}

locals {
  buckets = {
    blobs   = aws_s3_bucket.blobs
    anchors = aws_s3_bucket.anchors
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = local.buckets
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  for_each = local.buckets
  bucket   = each.value.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = local.buckets
  bucket   = each.value.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = local.buckets
  bucket   = each.value.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.main.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "blobs" {
  bucket = aws_s3_bucket.blobs.id

  rule {
    id     = "noncurrent-and-incomplete"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

# GOVERNANCE, not the COMPLIANCE mode ADR 0005 asks for in production: a test bucket must stay
# deletable (by a principal with s3:BypassGovernanceRetention) before the retention runs out.
resource "aws_s3_bucket_object_lock_configuration" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.anchor_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

data "aws_iam_policy_document" "bucket" {
  for_each = local.buckets

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [each.value.arn, "${each.value.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  dynamic "statement" {
    for_each = each.key == "anchors" ? [1] : []
    content {
      sid    = "HostRoleCannotRewriteAnchors"
      effect = "Deny"
      actions = [
        "s3:BypassGovernanceRetention",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutLifecycleConfiguration",
        "s3:PutBucketPolicy",
        "s3:PutBucketVersioning",
      ]
      resources = [each.value.arn, "${each.value.arn}/*"]
      principals {
        type        = "AWS"
        identifiers = [aws_iam_role.host.arn]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  for_each   = local.buckets
  bucket     = each.value.id
  policy     = data.aws_iam_policy_document.bucket[each.key].json
  depends_on = [aws_s3_bucket_public_access_block.this]
}

# ---------------------------------------------------------------- IAM (shared by every pod on the host)

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "host" {
  name               = "${local.name}-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

data "aws_iam_policy_document" "host" {
  # Session Manager only (no Run Command, no AmazonSSMManagedInstanceCore: that grants ssm:GetParameter on *).
  statement {
    sid = "SessionManager"
    actions = [
      "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ReadOwnParameters"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${var.account_id}:parameter${local.param_prefix}/*"]
  }

  statement {
    sid       = "KmsViaSsmAndS3"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.main.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.region}.amazonaws.com", "s3.${var.region}.amazonaws.com"]
    }
  }

  # Unconditional ListBucket so a missing blob is a 404, not a 403.
  statement {
    sid       = "BlobsList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.blobs.arn]
  }

  statement {
    sid = "BlobsObjects"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:AbortMultipartUpload",
    ]
    resources = [
      "${aws_s3_bucket.blobs.arn}/quarantine/*",
      "${aws_s3_bucket.blobs.arn}/approved/*",
    ]
  }

  statement {
    sid       = "AnchorsList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.anchors.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["audit-anchors/*", "audit-anchors/"]
    }
  }

  statement {
    sid       = "AnchorsWriteOnce"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.anchors.arn}/audit-anchors/*"]
  }
}

resource "aws_iam_role_policy" "host" {
  name   = "yardlock"
  role   = aws_iam_role.host.id
  policy = data.aws_iam_policy_document.host.json
}

resource "aws_iam_instance_profile" "host" {
  name = "${local.name}-host"
  role = aws_iam_role.host.name
}

# ---------------------------------------------------------------- EC2 (k3s + Tailscale)

resource "aws_instance" "host" {
  ami                         = data.aws_ssm_parameter.ami.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.host.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.host.name

  # Hop limit 2: pods (one bridge hop away) need IMDSv2 to get the host role's credentials.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
    instance_metadata_tags      = "disabled"
  }

  credit_specification {
    cpu_credits = "standard"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    kms_key_id            = aws_kms_key.main.arn
    delete_on_termination = true
  }

  user_data = templatefile("${path.module}/bootstrap/cloud-init.yaml.tftpl", {
    host_env = templatefile("${path.module}/bootstrap/host.env.tftpl", {
      region              = var.region
      arch                = local.arch
      param_prefix        = local.param_prefix
      namespace           = local.namespace
      ts_authkey_param    = var.tailscale_authkey_parameter
      ts_hostname         = var.tailscale_hostname
      ts_version          = var.tailscale_version
      ts_sha256           = var.tailscale_sha256
      k3s_version         = var.k3s_version
      k3s_sha256          = var.k3s_sha256
      db_name             = local.db_name
      db_role_owner       = local.db_roles.owner
      db_role_gateway     = local.db_roles.gateway
      db_role_jobs        = local.db_roles.jobs
      db_role_scan        = local.db_roles.scan
      db_role_audit       = local.db_roles.audit
      google_secret_param = var.google_client_id == "" ? "" : var.google_client_secret_parameter
      test_idp            = var.test_identity_provider ? 1 : 0
    })
    aws_sh         = base64gzip(file("${path.module}/bootstrap/aws.sh"))
    host_setup_sh  = base64gzip(file("${path.module}/bootstrap/host-setup.sh"))
    render_secrets = base64gzip(file("${path.module}/bootstrap/render-secrets.sh"))
    tls_cert_sh    = base64gzip(file("${path.module}/bootstrap/tls-cert.sh"))
    test_users_py  = base64gzip(file("${path.module}/bootstrap/test-users.py"))
    host_manifest  = base64gzip(file("${path.module}/bootstrap/yardlock-host.yaml"))
  })
  user_data_replace_on_change = false

  tags = { Name = local.name }

  depends_on = [aws_iam_role_policy.host]
}
