# shellcheck shell=bash
# Minimal AWS access without the AWS CLI (not packaged for Ubuntu 24.04): IMDSv2 role credentials
# plus curl --aws-sigv4. Credentials travel through pipes (curl -K -), never argv, so `ps` never shows them.

imds() {
  local token
  token=$(curl -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' http://169.254.169.254/latest/api/token)
  curl -fsS -H "X-aws-ec2-metadata-token: ${token}" "http://169.254.169.254/latest/$1"
}

# ssm_get NAME: writes the decrypted parameter value to stdout.
ssm_get() {
  local name=$1 role
  role=$(imds meta-data/iam/security-credentials/)
  imds "meta-data/iam/security-credentials/${role}" |
    python3 -c '
import json, sys
c = json.load(sys.stdin)
name, region = sys.argv[1], sys.argv[2]
q = lambda s: s.replace("\\", "\\\\").replace("\"", "\\\"")
print("url = \"https://ssm.%s.amazonaws.com/\"" % region)
print("aws-sigv4 = \"aws:amz:%s:ssm\"" % region)
print("user = \"%s:%s\"" % (q(c["AccessKeyId"]), q(c["SecretAccessKey"])))
print("header = \"X-Amz-Security-Token: %s\"" % q(c["Token"]))
print("header = \"Content-Type: application/x-amz-json-1.1\"")
print("header = \"X-Amz-Target: AmazonSSM.GetParameter\"")
print("data = \"%s\"" % q(json.dumps({"Name": name, "WithDecryption": True})))
' "$name" "$REGION" |
    curl -fsS -K - |
    python3 -c 'import json, sys; sys.stdout.write(json.load(sys.stdin)["Parameter"]["Value"])'
}
