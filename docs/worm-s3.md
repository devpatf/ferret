# WORM copy in S3 with Object Lock

The `s3` audit sink (docs/audit-format.md §6.4) is the external copy that makes tail truncation and
history rewrites by root on the bastion detectable (spec §9.1). It only does that if the bucket and the
credentials are set up so that the bastion **cannot destroy or hide what it wrote**. This page is the
required setup. All examples use the bucket `ferret-audit` and the prefix `ferret/prod`.

## Why versions matter

Object Lock protects object **versions**, not keys. Whoever holds write credentials can still

- `PUT` a new object under an existing key: it becomes the new current version and hides the
  original from every reader that does not list versions;
- `DELETE` a key without a version id: this adds a delete marker, the key disappears from normal
  listings, the locked version stays.

Ferret therefore writes every WORM object exactly once (`If-None-Match: *`, and it compares an
existing object instead of overwriting it), and `ferret audit verify --against` lists **all versions**
(`ListObjectVersions`), uses the **oldest** version of every key and reports additional versions with
other content and delete markers as `external_mismatch`. Root on the bastion has the Ferret S3
credentials (they are encrypted with the master key, which root can read), so the bucket must make
destroying versions impossible even with those credentials.

## Bucket

1. Versioning **enabled** and Object Lock **enabled** (Object Lock can only be enabled when the bucket
   is created on most stores).
2. A default retention in **COMPLIANCE** mode at least as long as the audit retention
   (`retention.audit_days`, default 365). Ferret also sets `x-amz-object-lock-mode` and
   `retain-until` on every object (sink options `mode`, `retention_days`); keep `mode: COMPLIANCE`.
   GOVERNANCE retention can be bypassed by anyone with `s3:BypassGovernanceRetention`.
3. No lifecycle rule that expires noncurrent versions or delete markers below the retention period.
4. `heartbeat: true` overwrites `heartbeat.json` every minute; with a default retention every one of
   those versions is kept for the whole period. Leave it off (default) or point a separate sink with
   its own bucket at it.

AWS CLI:

```sh
aws s3api create-bucket --bucket ferret-audit --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket ferret-audit --object-lock-configuration \
  '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}'
aws s3api get-bucket-versioning --bucket ferret-audit     # must say "Enabled"
```

MinIO / RustFS (`mc`):

```sh
mc mb --with-lock lab/ferret-audit                         # enables versioning and Object Lock
mc retention set --default COMPLIANCE 365d lab/ferret-audit
mc version info lab/ferret-audit                           # must say "enabled"
```

## Credentials of the bastion

The access key configured in the sink may write new objects and read them back, nothing else. In
particular it must **not** have `s3:DeleteObject` (delete markers), `s3:DeleteObjectVersion`,
`s3:BypassGovernanceRetention`, `s3:PutBucketVersioning`, `s3:PutBucketObjectLockConfiguration`,
`s3:PutLifecycleConfiguration` or the right to change bucket policies. `s3:PutObjectRetention` is needed
because Ferret sends the retention headers with every PUT; in COMPLIANCE mode a retention can only be
extended, never shortened, so it cannot be abused to release objects early. (If you rely on the
bucket default retention only, you may drop it together with the sink's `mode` and `retention_days`
headers – not supported by Ferret v1.)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "FerretWriteOnce",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::ferret-audit/ferret/prod/*"
    },
    {
      "Sid": "FerretBucketChecks",
      "Effect": "Allow",
      "Action": ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:ListBucket", "s3:ListBucketVersions"],
      "Resource": "arn:aws:s3:::ferret-audit"
    },
    {
      "Sid": "FerretNeverDestroys",
      "Effect": "Deny",
      "Action": [
        "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
        "s3:PutObjectLegalHold", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration",
        "s3:PutLifecycleConfiguration", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:DeleteBucket"
      ],
      "Resource": ["arn:aws:s3:::ferret-audit", "arn:aws:s3:::ferret-audit/*"]
    }
  ]
}
```

Attach it to a dedicated user (AWS IAM, `mc admin policy create` + `mc admin policy attach` on MinIO,
the equivalent on RustFS). Keep the account that administers the bucket away from the bastion.

## Credentials of the auditor

`ferret audit verify --against s3://ferret-audit/ferret/prod` needs read access only, ideally with
separate credentials that never touch the bastion:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::ferret-audit/ferret/prod/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::ferret-audit"
    }
  ]
}
```

Without `s3:GetBucketVersioning`/`s3:GetBucketObjectLockConfiguration` the verifier cannot confirm the
bucket protection and says so in a note.

## What remains possible for root on the bastion

- Writing **new** keys (for example a rewritten chain under new segment names). The verifier compares
  every event of every downloaded segment with the local chain and reports two different histories in
  the bucket.
- Stopping delivery: the copy then ends early. That is visible as lag on the integrity page, as
  `audit.sink.lag` and through missing heartbeats in an external monitor (spec §9.5).
- Anything below the retention horizon: after `retain-until` versions may be removed by the bucket
  owner; verify within the retention period.

## Checking a store

The env-gated integration test exercises delivery, retention, the conditional write and the
detection of overwrites and delete markers against a real store:

```sh
FERRET_TEST_S3_ENDPOINT=s3.example.com:9000 FERRET_TEST_S3_INSECURE=1 \
FERRET_TEST_S3_BUCKET=ferret-audit-test FERRET_TEST_S3_ACCESS_KEY=… FERRET_TEST_S3_SECRET_KEY=… \
  scripts/go test ./internal/audit -run TestS3Integration -v
```

The test bucket is created with Object Lock if it does not exist. The test deliberately overwrites a
checkpoint and adds a delete marker with the given credentials, so use test credentials that are allowed
to do that, not the restricted bastion credentials above.
