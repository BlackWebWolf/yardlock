output "instance_id" {
  value = aws_instance.host.id
}

output "ssm_session_command" {
  description = "Break-glass shell (no SSH key exists)."
  value       = "aws ssm start-session --profile ${var.aws_profile} --region ${var.region} --target ${aws_instance.host.id}"
}

output "architecture" {
  value = local.arch
}

output "ami_id" {
  value = data.aws_ssm_parameter.ami.insecure_value
}

output "db_address" {
  value = aws_db_instance.main.address
}

output "blobs_bucket" {
  value = aws_s3_bucket.blobs.id
}

output "anchors_bucket" {
  value = aws_s3_bucket.anchors.id
}

output "kms_key_arn" {
  value = aws_kms_key.main.arn
}

output "host_role_arn" {
  value = aws_iam_role.host.arn
}

output "ssm_parameter_names" {
  description = "Names only; values are SecureStrings readable by the host role."
  value       = concat([for p in aws_ssm_parameter.db_password : p.name], [aws_ssm_parameter.db_endpoint.name, var.tailscale_authkey_parameter])
}

# Non-secret Helm overlay: `terraform output -raw helm_values_infra > values-infra.yaml`.
output "helm_values_infra" {
  value = yamlencode({
    # vulnDb reuses the scanner image (no vuln-db mirror image exists yet); see values-private-test.yaml.
    image = {
      gateway = { repository = var.image_repository, digest = var.gateway_image_digest }
      scanner = { repository = "${var.image_repository}-scanner", digest = var.scanner_image_digest }
      vulnDb  = { repository = "${var.image_repository}-scanner", digest = var.scanner_image_digest }
    }
    gateway = {
      ingress = {
        hosts = [{ host = local.app_host, paths = ["/"] }]
        tls   = [{ secretName = "yardlock-tls", hosts = [local.app_host] }]
      }
    }
    config = {
      publicUrl   = "https://${local.app_host}"
      s3          = { bucket = aws_s3_bucket.blobs.id, region = var.region }
      auditAnchor = { bucket = aws_s3_bucket.anchors.id }
    }
    networkPolicy = {
      postgresCIDRs = aws_subnet.private[*].cidr_block
      s3CIDRs       = local.s3_cidrs
    }
  })
}
