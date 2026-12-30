# cloud-exposure-scanner

Finds externally exposed and discoverable resources of an AWS account, GCP project or Azure tenant, with no credentials for the target.

**Use it only against targets you are authorized to assess.** By default every check runs, including ones the target can see and ones that run its code.

The report lists what was **discovered**. It is never a complete inventory.

## Install

Python 3.11 or newer.

```
pip install -e .
ces wordlists update
```

`python -m ces` works in place of `ces`.

## Use

```
ces aws   --account-id 123456789012 --profile my-operator-profile -k acme
ces azure -d example.com -k acme
ces gcp   --project example-prod -d example.com --seed-file app-config.js
ces modules                     # every module and the modes that run it
ces cleanup aws --profile ...   # remove probe queues left by an interrupted run
```

While it runs, only results and serious warnings are printed, above a status line with progress and estimated time left for the current module. Results are colored: red for public, yellow for open to any signed-in cloud user, green otherwise. Set `NO_COLOR` to turn colors off, and use `-v` to see module steps, coverage notes and error details.

Results go to `runs/<provider>-<target>/` as `findings.html`, `findings.json` and `findings.csv`.

### Modes (`-m`)

| Mode | Runs |
|---|---|
| `all` (default) | everything |
| `quiet` | only checks the target should not see |
| `standard` | quiet, plus checks that may appear in the target's logs |
| `visible` | only checks that may appear in the target's logs |
| `intrusive` | only checks that reveal you, run target code, use its quota or test user accounts |
| `thirdparty` | only lookups in outside services (they receive the target's domain) |

Combine with `-m quiet -m intrusive` or `-m quiet,intrusive`. Azure and GCP modules that build on earlier discoveries need `--resume` when run in a later, separate command.

### Common options

| Option | Purpose |
|---|---|
| `-k`, `-d` | names and domains that seed guesses (repeatable) |
| `-w FILE` | extra wordlist |
| `--only`, `--skip` | pick modules |
| `--limit N` | first N lines of each built-in list, for a quick run |
| `--resume` | keep earlier results, skip what was already checked |
| `--rate`, `--workers` | requests per second per service (20), concurrency (16) |
| `--scope FILE` | refuse targets not listed (`targets: [...]`) |
| `--dry-run` | show what would run |

Guesses are much better with `-k` or `-d`. Without them, AWS tries only account-derived S3 names, generic queue and repository names, and common IAM names.

## What you need

| Cloud | Your own credentials |
|---|---|
| AWS | Needed for all but S3, SQS and web-name checks. `ec2`/`rds`/`ssm` describe and list calls, `sts:GetCallerIdentity`, and `sqs:CreateQueue`, `SetQueueAttributes`, `DeleteQueue`, `ListQueues` for IAM enumeration. Use an account that is not the target |
| GCP | Only for `gcp.authenticated`. Without `--credentials` it uses your Application Default Credentials, so your own identity can appear in the target's logs |
| Azure | Only for `azure.gallery` (`az` CLI token or `AZURE_ACCESS_TOKEN`) |

Sessions picked up without `--login`:

| Cloud | Used automatically | Not picked up |
|---|---|---|
| AWS | environment variables, `--profile`, default profile, instance or container role | |
| Azure | `AZURE_ACCESS_TOKEN`, else the `az login` session | Azure PowerShell, service principal environment variables |
| GCP | `--credentials`, else Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS` or `gcloud auth application-default login`) | the `gcloud auth login` session |

If there is no session and you gave no credentials, a scan that could use them asks first: run unauthenticated (the default) or sign in, and how. Without a terminal, or with `--no-prompt`, it runs unauthenticated. Unauthenticated, these are skipped: `aws.public-catalog`, `aws.public-shared`, `aws.iam`, `aws.s3-signed`, `azure.gallery`, `gcp.authenticated`; `aws.named` checks only SQS, and AWS uses the 17 default regions.

`--login METHOD` signs you in first and uses that session. Sign in with your own account, never the target's.

| Cloud | Methods | What is left behind |
|---|---|---|
| AWS | `browser`, `device` (uses `aws login`, profile `ces` unless `--profile`), `sso`, `sso-device` (configured profile), `keys` (prompt) | the AWS CLI's session in that profile (`aws logout --profile ces`); `keys` are kept in memory only |
| Azure | `browser`, `device` (no Azure CLI needed), `cli` (`az login`); `--login-tenant` picks your tenant | nothing for `browser` and `device`; the `az` session for `cli` |
| GCP | `browser`, `device` (needs `gcloud`); `--quota-project` if Google asks for one | nothing: a separate gcloud folder, revoked and removed after the run |


## Reading the results

| Attribution | Meaning |
|---|---|
| confirmed | the provider's own data ties it to the target |
| probable | strong indirect link |
| unverified | the name matched; it may belong to anyone |

A GCP project that exists is not thereby the target's: keyword guesses stay `unverified`. A project that is not listed may still exist.

Resources proven to belong to someone else are left out. A private S3 bucket found by name cannot be verified from outside.

The report's "Not checked or failed" section lists gaps. Read it before concluding that something is absent.

## Verification status

"Live" means seen working against the real cloud. Everything else is covered only by tests with simulated responses.

| Provider | Live | Simulated only |
|---|---|---|
| AWS | IAM role detection, SQS behaviour, S3 existence checks, account sign-in page, `s3-account` (temporary, own and changed roles) | finding a public bucket, snapshot, AMI, topic, repository or layer; signed-in S3 check; requests to addresses found on websites |
| Azure | tenant and domain lookup, user-name checks (throttled by Microsoft), DNS lookups, DKIM record parsing, DevOps organizations, app status, deployment slots, registry probes (on a public demo name) | storage, container, registry, gallery and attribution checks; newer DNS zones; SharePoint |
| GCP | project existence, service-account certificate answers (public Google projects) | buckets, Firebase, functions, registry, project and organization access |

The keyboard menu, the arrow-key prompts and `--login` have not been tried with real key presses or a real sign-in.

## Known gaps

What the tool does not look for, so its silence says nothing about these.

**All clouds**
- Scripts are read, not run: addresses assembled or fetched at run time (string joining, configuration loaded from an API) are not seen. The number of hosts, pages and scripts is capped by `--level`.
- No search-engine, passive DNS or web archive lookups. Third parties are asked only by `azure.domains-3p` and the crt.sh subdomain lookup.
- Names are guessed. A resource with a random name is found only if the target's site or DNS mentions it.
- Found names are not fed back to guess further names.
- Dangling records are looked for only on the host names that were discovered.

What is built and what is not, item by item: [CHECKLIST.md](CHECKLIST.md).

**AWS**
- Database, broker, IoT and EKS endpoints are reported when referenced, never connected to.
- Cognito guest access is tested only for identity pools found in the target's site, and only after you confirm each one.
- Public exposure through resource policies is not read for services with no name to guess or no anonymous test: KMS keys, EventBridge buses, CodeArtifact, Secrets Manager, OpenSearch and others.
- SNS, ECR and Lambda layers: a private resource cannot be told apart from a missing one.
- S3 access points and multi-region access points are not guessed.
- Snapshots and images published by *other* accounts that mention the target are not searched.
- Catalog lookups (AMIs, snapshots, shared documents) cover only the regions enabled in your account.
- IAM users and roles are found only if their name is in a list, and only the default and service-linked paths are tried.

**Azure**
- Only the public Azure cloud; not US Government or China.
- Azure DevOps repositories, pipelines and feeds are not checked; organizations are matched by name only.
- Container registry tags are tried only for a few likely repository names.
- Container names are guessed; blobs readable without listing are not detected.
- Default host names with a random part (newer App Service apps, Front Door, Static Web Apps, registries) cannot be guessed; they are found only when the target's site or DNS mentions them.
- A tenant ID alone lists no domains.

**GCP**
- An organization's projects cannot be listed from its ID or domain.
- Public Google Groups archives are not checked.
- API gateway, Apigee and Endpoints hosts are reported when referenced, but their routes and MCP endpoints are not probed.
- Referenced Cloud Run and function addresses are reported, not requested.
- Bigtable, Spanner, Healthcare stores and GKE nodes are not checked.
- Secret, queue and dataset names are a short guess list, and queues are tried in `us-central1` unless `--region` is given.
- Cloud Run and Cloud Functions are tried in a limited set of regions (add more with `--region`); services open to signed-in users only are not invoked.
- Compute snapshots, disks and machine images shared with any Google user are not listed; images are.
- Only the default Firestore database is checked, and Artifact Registry language repositories (Python, npm, Maven) are not.
- Legacy domain-scoped project IDs (`domain.com:project`) are not accepted.

**By design**
- Object and blob contents are never read, images never pulled, snapshots never copied, and no sign-ups or password attempts are made. The one check that leaves something behind, the Cognito guest probe, asks first.

## Wordlists

Downloaded to `~/.cache/cloud-exposure-scanner/` and not stored in this repository. Sources and licenses are in [ces/wordlists.toml](ces/wordlists.toml). Includes lists by [Plerion](https://www.plerion.com/blog/find-hidden-aws-resources-with-effective-wordlists), cloud_enum, AWSBucketDump, IAMFinder, pacu, quiet-riot, GCPBucketBrute, gcpwn, MicroBurst and goblob.

## Tests

```
python -m unittest discover -s tests -t .
```

## Rate limits

Each service is paced separately: 20 requests per second by default (`--rate`), lower where the vendor documents less. `--rate` never raises a documented limit. DNS lookups go to your resolver rather than to a cloud API, so they have their own rate, 200 per second (`--dns-rate`), which drops automatically if lookups time out.

| Calls | Ceiling per second | Source of the figure |
|---|---|---|
| EC2 `DescribeSnapshots` / other EC2 reads | 10 / 20 per region | AWS |
| RDS, Lambda, SNS | 12, 15, 30 per region | AWS |
| Azure Resource Graph | 3 | Microsoft (15 per 5 s) |
| Azure user-name checks | 3 | our own caution; Microsoft documents none |

Most anonymous endpoints have no documented caller limit, so they run at `--rate`. Lower it if you see throttling. The links are in `ces/core/limits.py`.

## All three clouds at once

```
ces multicloud -d example.com -a 123456789012 -p my-project
ces mc -d example.com -a 123456789012 --unauthenticated
```

Runs each provider that has a target (AWS needs `-a`; Azure a tenant, domain or keyword; GCP a project, domain, keyword or seed file), reads the website once, and writes a report per cloud plus a combined `multicloud-*` report.

At the start you tick which providers to sign in to. **None are ticked by default**, so existing sessions are not used unless you choose them. Ticking AWS lists your CLI profiles to pick from (or sign in anew); Azure and GCP use the current session or ask how to sign in. `--unauthenticated`, `--no-prompt` or no terminal means no credentials at all, unless `--profile` or `--credentials` names some. Region options are `--aws-region` and `--gcp-region`.

## While a scan runs

Press `s` (in an interactive terminal) to pause and see the status, then choose:

| Choice | Effect |
|---|---|
| Resume | carry on |
| Create checkpoint and exit | write the report and print the command that continues the scan |
| Skip current module | abandon it and start the next |
| Select modules | check boxes for the modules still to come; the active and finished ones are locked |
| Exit | write the report and stop |

Requests already sent still complete while paused. Ctrl+C stops the whole scan and writes the report; `--resume` continues from what was already checked.

## Levels

`-l`, `--level` sets how many names are tried. `--mode` still decides what kind of requests are made.

| Level | Names |
|---|---|
| `quick` | about 35 common words; large third-party lists left out |
| `normal` (default) | the standard lists with keyword permutations |
| `deep` | adds more lists (including people names), numbers, years and keyword-environment-word names |
| `max` | adds the largest lists and combines more words with environments; can take many hours |

Extra lists are declared in `ces/wordlists.toml` with `extends` and `level`. `ces wordlists update` downloads them all.

## Resources referenced by the target's website

With `-d`, `<cloud>.website` looks for cloud resources in the target's own web presence:

1. **Subdomains:** common names, certificate transparency logs (crt.sh, which therefore learns the domain) and a DNS word list sized by `--level` (none at `quick`, 5,000 at `normal`, 20,000 at `deep`, 110,000 at `max`). DNS guessing is skipped for wildcard domains. `--no-subdomains` keeps to the domain and `www`.
2. **Crawl:** pages of each live host and the scripts they load. Public libraries and widgets (library CDNs, analytics, chat, consent, payment scripts, and self-hosted copies such as `jquery.min.js`) are not inspected.
3. **Script tree:** further files are found by reading the code: `import` statements, file name lists, webpack chunk tables and source maps (including the original sources inside them). **No script is ever run**, so a hostile site cannot execute anything on your machine.
4. **CNAMEs:** of every name above, including dangling ones.

Addresses on your own machine or private network are never requested by the crawl, redirects included, and each file is read up to 15 MB.

The crawl finds S3, GCS and Azure storage, CloudFront distributions, API addresses and similar. Sites also point at vendors' and other companies' resources, so a reference is **requested only if its name carries a name of the target** (from `-d` or `-k`), matches `--approve PATTERN`, or you tick it when asked. Opaque names such as CloudFront and API Gateway addresses always need approval. The rest are listed in the report as `web-reference`, unrequested.

## Cognito guest access

With `-d`, each Cognito identity pool named in the target's pages or scripts is offered for a guest access probe. You confirm every pool (the default is No), and `--approve` does not skip the question. Without a terminal, or with `--no-prompt`, it is not tested.

The probe asks the pool for a guest identity and temporary credentials, then asks AWS which role they belong to (`sts:GetCallerIdentity`). Nothing else is done with them, and they are not stored. **The new identity stays in the pool**; its ID is in the report so the owner can delete it.

## Which account owns a bucket

```
ces s3-account s3://bucket/path/to/object --profile me
```

Finds the 12-digit account ID of a bucket or object you can read, then offers to scan it. It assumes a role in **your** account with a narrowing policy (the technique of `s3-account-search`); 

The role is the "oracle": each session is narrowed with a session policy, and your own identity only assumes it. Three ways to provide it:

| You can | Run with | Permissions needed |
|---|---|---|
| use a role that already reads the target | `--role-arn ARN` | `sts:AssumeRole` on it (or be named in its trust policy) |
| change an existing role but not create one | `--role-arn ARN`, then agree when asked (or `--update-role`) | `iam:ListRolePolicies`, `PutRolePolicy`, `DeleteRolePolicy`; also `iam:GetRole`, `UpdateAssumeRolePolicy` if you cannot assume it yet |
| create roles | neither: a temporary role is created and deleted | `iam:CreateRole`, `TagRole`, `PutRolePolicy`, `ListRolePolicies`, `DeleteRolePolicy`, `DeleteRole`, `sts:AssumeRole` |

A changed role gets an inline policy `ces-account-search` (read access to that one bucket) and, only if needed, a trust statement for you. Both are undone afterwards. A new trust statement usually takes IAM about 5 minutes to honour, so that case is slow. What to undo is saved under `runs/` first: if the process is killed, `ces cleanup aws`, run from the same folder, restores the role. While the search runs, anything else using the role has the extra access too, so prefer an unused role.

## Name lists from people

`--people FILE` (AWS and Azure), one full name per line, adds user names such as `first.last` and `flast`.

