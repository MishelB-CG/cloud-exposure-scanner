# cloud-exposure-scanner: scope and build plan

Status: built, 29 Dec 2026. See README.md for usage and for what has been verified live.

## 1. Goal

Given a cloud identifier, find the publicly exposed or externally discoverable resources tied to it, with **no credentials for the target**, and say how sure we are that each one belongs to it.

| Cloud | Primary input | Optional seeds |
|---|---|---|
| AWS | 12-digit account ID | names, domains, keywords, known resource names |
| GCP | project ID, project number, org ID, name | domains, app configs, JS/APK files, API keys already found |
| Azure | tenant ID or domain | names, keywords, subscription IDs |

Out of scope: authenticated asset inventory (CloudFox, Prowler and ScoutSuite already do it), exploitation, writing to target resources, assuming target roles, downloading target data.

## 2. What the tool can and cannot promise

The report must say "discovered", never "complete".

| Cloud | Can be listed directly from the ID | Needs name guessing | Not possible externally |
|---|---|---|---|
| AWS | AMIs, EBS snapshots, FPGA images, visible VPC endpoint services. RDS/Aurora/DocDB/Neptune snapshots and SSM documents by listing all public ones and filtering | S3, IAM users/roles, SQS, SNS, ECR, Lambda layers | Full inventory. Random hostnames (Lambda URLs, API Gateway, CloudFront) need OSINT |
| GCP | A few names derived from the project ID/number (default buckets, App Engine, Firebase) | Most things | Listing an org's projects; domain to org ID |
| Azure | Tenant metadata | Nearly all resources | Listing by tenant or subscription; all domains of a tenant (the known unauthenticated methods are restricted or reported dead). Random-hash hostnames need OSINT |

So an AWS account ID alone gives useful results. A GCP org ID alone gives nothing; the tool will say so and ask for a domain, name or project ID. An Azure tenant ID alone gives very little without a domain or brand name to seed guesses.

## 3. Pipeline

```
input -> seeds -> candidate names -> existence check -> access check -> attribution -> report
```

Attribution levels, stored with the evidence for each finding:

| Level | Meaning | Examples |
|---|---|---|
| confirmed | Provider data ties it to the target | AMI owner ID; IAM principal ARN under the account; Azure tenant ID in a 401 header; GCP project number match |
| probable | Strong indirect link | target's own domain or app references it; account ID is inside the name (names can still be squatted) |
| unverified | Name match only | `acme-backup` bucket with no owner proof |
| mismatch | Proven to belong to someone else | dropped from the report, kept in the log |

For a private S3 bucket there may be no working ownership test (AWS restricted the VPC endpoint method in 2025), so it stays `unverified`.

## 4. Tiers and modes

Each check declares a tier. All tiers run by default; `-m` narrows the run (see README.md).

| Tier | Meaning |
|---|---|
| 0 quiet | Target should see nothing: provider catalog queries, DNS, checks that log only in our own account |
| 1 visible | May appear in target logs: anonymous HTTP to their resources |
| 2 intrusive | Reveals our identity, runs target code (Cloud Functions, Cloud Run), uses their quota, user-account enumeration |
| 3 third party | Sends the target's ID or domain to an outside service |

Never implemented: AssumeRole on a discovered role, listing or downloading object contents, image pulls, snapshot copies, Pub/Sub pulls, sign-ups.

`--scope` is optional. When given, typed targets must be listed, and GCP intrusive checks skip discovered projects that are not. Intrusive GCP checks never run on keyword-guessed projects.

## 5. Modules

### AWS (needs our own AWS account)

| Module | Method | Tier |
|---|---|---|
| `aws.public-catalog` | `DescribeImages`, `DescribeSnapshots`, `DescribeFpgaImages`, `DescribeVpcEndpointServices` by owner, all regions, paginated, including deprecated/disabled AMIs | 0 |
| `aws.public-shared` | Public RDS and cluster snapshots, public SSM documents, filtered by account ID | 0 |
| `aws.iam` | Principal validation through a resource policy in our account; includes service-linked roles, which show which services the target uses | 0 |
| `aws.s3` | Account-derived names (CDK, Glue and similar), then keyword permutations; `x-amz-expected-bucket-owner` and `s3:ResourceAccount` for ownership | 1 |
| `aws.named` | SQS, SNS, ECR, Lambda layers by name | 0 or 1, set after lab test |
| `aws.web` | awsapps alias, Beanstalk CNAME, ECR Public gallery | 1 |

### GCP

| Module | Method | Tier |
|---|---|---|
| `gcp.projects` | Candidate project IDs from seeds, app configs (`/__/firebase/init.json`), service account emails; show existence (App Engine certificate, Firestore error, `_cloudbuild` bucket) and map ID to number where possible | 1 |
| `gcp.storage` | Default and permuted buckets; anonymous `testPermissions` | 1 |
| `gcp.firebase` | Hosting, Realtime Database, Firestore, Storage | 1 |
| `gcp.web` | App Engine; Cloud Run and Functions URLs | 1; invoking functions is 2 |
| `gcp.registry` | Artifact Registry and GCR `tags/list` | 1 |
| `gcp.authenticated` | `allAuthenticatedUsers` pass: buckets, BigQuery, Pub/Sub, images | 2 |

### Azure

| Module | Method | Tier |
|---|---|---|
| `azure.tenant` | OpenID configuration, user realm, onmicrosoft name candidates, subscription to tenant | 0 |
| `azure.dns` | Name permutations across the service DNS suffixes, with wildcard detection | 0 |
| `azure.attribution` | Tenant ID from storage, Key Vault and other auth challenges | 1 |
| `azure.blob` | Anonymous container listing check | 1 |
| `azure.acr` | Anonymous catalog check | 1 |
| `azure.gallery` | Community VM image galleries (needs our subscription) | 0 |
| `azure.users` | GetCredentialType | 2 |
| `azure.domains-3p` | Third-party tenant-to-domain lookup | 3 |

## 6. Wordlists

Fetched by `ces wordlists update`, pinned to a commit and hash in a manifest, not copied into the repo. Each entry records its license.

| Use | Source | License |
|---|---|---|
| Mutations (all clouds) | initstring/cloud_enum `fuzz.txt` | MIT |
| S3 names | AWSBucketDump `BucketNames.txt`; Plerion `s3_wordlist.txt` (account/region templates) | MIT; free with attribution |
| IAM roles and users | IAMFinder `rolelist.txt`, `userlist.txt`; pacu default lists; quiet-riot service-linked roles and name lists; Plerion `iam_wordlist.txt` | MIT; BSD-3; attribution |
| SQS | Plerion `sqs_wordlist.txt` | attribution |
| GCP | GCPBucketBrute `permutations.txt`; gcpwn bucket and function lists | BSD-3 |
| Azure | MicroBurst `permutations.txt`; goblob folder names | BSD-3; MIT |

Not used: RyanJarv/roles code and goaltdns words (no license).

Permutations: `k`, `k-w`, `w-k`, `kw`, `wk`, `k.w`, `w.k`, `k_w`, `w_k`, filtered by a validator per service (length and allowed characters), then deduplicated. Seeds come from the input names, domain labels, onmicrosoft name and federation brand name. Custom lists can be added with `-w`.

## 7. Architecture

Python 3.11+, threads with `httpx`, `boto3`, `google-auth`, `dnspython`. Azure needs no SDK for most checks. Techniques are implemented natively; existing tools are references, not subprocess dependencies.

```
ces/
  cli.py
  core/       scope, tiers, rate limiting, retries, SQLite state, findings
  seeds/      keyword derivation, permutations, validators
  providers/  aws/  gcp/  azure/     one file per module
  report/     json, csv, html
  wordlists/  manifest.toml
tests/
```

- A module declares: provider, inputs it needs, tier, service. Adding a check means adding one file.
- Finding: provider, service, region, resource, URL or ARN, exists, access (public / authenticated-only / private), attribution and evidence, tier, timestamp.
- SQLite keeps candidates and results, so long runs resume.
- Per-host and per-API rate limits with backoff. AWS's testing policy prohibits request flooding, so defaults are conservative.
- Probe resources created in our own accounts are tagged and removed at the end, plus `ces cleanup`.

```
ces aws --account-id 123456789012 -k acme --scope scope.yaml
ces gcp --project acme-prod -d acme.com --scope scope.yaml
ces azure -d acme.com --scope scope.yaml
ces <cloud> ... --dry-run        # show checks, tiers and request counts
```

## 8. Build order

| Phase | Deliverable | Done when |
|---|---|---|
| 0 Lab check | Confirm unverified techniques against our own target accounts, and record what each probe logs | Each technique marked works / broken, with its tier |
| 1 Core | CLI, scope, tiers, rate limiter, state, wordlist manager, JSON report | Dry run works; unit tests pass |
| 2 AWS | `public-catalog`, `public-shared`, `iam`, `s3`, then `named`, `web` | Finds every planted resource in the lab account |
| 3 Azure | `tenant`, `dns`, `attribution`, `blob`, then the rest | Same, in a lab tenant |
| 4 GCP | `projects`, `storage`, `firebase`, then the rest | Same, in a lab project |
| 5 Report | HTML report, CSV, run diffing | Readable without the raw JSON |

Testing: mocked provider responses for unit tests; live tests only against accounts we own, with deliberately public and private resources.

### Phase 0 items

- S3: `x-amz-expected-bucket-owner` and `s3:ResourceAccount` behaviour.
- AWS principal validation, and which error differences still reveal SQS, SNS, ECR and Lambda names.
- Azure: subscription 401 header; which services still return the tenant ID; ACR anonymous flow.
- GCP: which responses distinguish "missing" from "private"; whether bucket metadata exposes the project number to public callers.

## 9. Operator prerequisites

- AWS: a dedicated account and an IAM identity limited to the read calls and probe resources.
- GCP: a dedicated project and identity (only for the authenticated and principal modules).
- Azure: a tenant and subscription (community galleries and lab testing).
- Lab "target" accounts for phase 0 and testing. They must be separate from the operator accounts.

## 10. Later, not in the first build

Searching inside public snapshots and images for secrets (dufflebag-style, in our own account), OSINT collectors (certificate transparency, passive DNS, code search) for random hostnames, and Azure DevOps public projects.
