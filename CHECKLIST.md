# Development checklist

Unauthenticated and identifier-only techniques, mostly compared against the HackTricks Cloud pages
(refresh them with `python scripts/fetch_hacktricks.py <section URL> -o research/<name>`).

- `[x]` built and seen working against the real cloud
- `[~]` built, tested with simulated responses only
- `[ ]` not built

Update this file when a check is added or first verified.

## All clouds

- [~] Subdomain discovery: certificate logs and DNS word list
- [~] Script tree followed without running it: imports, chunk tables, source maps
- [~] Public libraries and widgets left out of inspection
- [~] Multi-cloud run with per-provider sign-in choice (unauthenticated run seen live)
- [ ] Interaction with pages (clicking, forms, signed-in areas)
- [ ] Run-time values (would need JavaScript execution), web archives

## AWS

- [x] IAM roles and users by name, including service-linked roles
- [x] S3 buckets by account-derived and keyword names; anonymous listing
- [x] Account ID of a public S3 bucket or object (`s3-account`)
- [x] Account sign-in page exists for the account ID
- [~] Account aliases matching keywords
- [~] Signed-in S3 access check
- [~] Public AMIs, EBS snapshots, FPGA images, endpoint services
- [~] Public RDS and cluster snapshots, SSM documents
- [~] SQS queues (existence seen live, open queues not)
- [~] SNS topics, ECR repositories (listing and pull-only), Lambda layers
- [~] Cognito default role names
- [~] Cognito identity pool guest access (confirmed per pool)
- [~] Redshift Serverless workgroups by DNS
- [~] Access portals, Elastic Beanstalk, ECR Public
- [~] Website and DNS references: CloudFront, API Gateway, Lambda URL, ELB, AppSync, App Runner, Amplify
- [~] References to databases, Redshift, OpenSearch, EKS, brokers, IoT, SQS, developer portals (reported only)
- [~] Access key IDs and AppSync keys in site code (masked, never used)
- [~] Referenced bucket that does not exist; CNAME to a missing Beanstalk, load balancer or distribution
- [ ] Dangling NS delegations; dangling CloudFront by its error page
- [ ] Public images of other accounts that name the target
- [ ] Origin reachable around CloudFront or WAF
- [ ] Anonymous EKS API, InfluxDB version, database and broker port reachability
- [ ] Identity Center region from the portal page
- [ ] Account ID of a Lambda or API URL (signed call that would run the target's code)
- [ ] Global Accelerator and AWS address classification
- [ ] EKS OIDC issuer, CloudSearch anonymous search, API Gateway portal content
- [ ] S3 access points and multi-region access points

## Azure

- [x] Tenant ID, brand and federation from a domain
- [x] User names (GetCredentialType)
- [x] Resources by DNS name across public zones
- [~] API Management developer, portal, management and SCM hosts; newer Cosmos and IoT zones
- [x] Anonymous status of apps and deployment slots
- [x] Azure DevOps organizations matching keywords
- [~] Public DevOps projects (listing)
- [~] Container registry catalog and anonymous tags of likely repositories
- [~] Storage containers with anonymous listing
- [~] Owner tenant of storage accounts and key vaults
- [~] Community galleries (needs your own sign-in)
- [~] Tenant name from DKIM records; SharePoint and OneDrive hosts
- [~] Website and DNS references, including random default host names
- [~] Storage keys and SAS tokens in site code (masked, never used)
- [~] Referenced resource that does not resolve; CNAME to a missing claimable host
- [ ] Function, Logic Apps, webhook and client secrets in site code
- [ ] DevOps repositories, pipelines, feeds
- [ ] Static website endpoint (`z<N>.web.core.windows.net`) of a guessed storage account
- [ ] Power Pages anonymous Web API
- [ ] Sensitive files served by App Service (HEAD checks)
- [ ] Domains of a tenant from Autodiscover
- [ ] Mail routing and Desktop SSO per domain
- [ ] AKS anonymous API
- [ ] Origin reachable around Front Door; wildcard CORS on API Management
- [ ] Generated guest (`#EXT#`) user names
- [ ] Teams user search, VM extension publishers
- [ ] US Government and China clouds

## GCP

- [x] Project existence from several public signals
- [x] Service account existence (public certificate endpoint)
- [~] Buckets by name, anonymous permissions
- [~] Firebase databases and apps; Cloud Functions and Cloud Run by name
- [~] Container and Artifact Registry
- [~] Project and organization access for any signed-in Google user
- [~] Secrets, task queues and BigQuery datasets open to signed-in users (permissions only)
- [~] Google Workspace in use for a domain
- [~] Website and DNS references: Cloud Run, gateways, Apigee, Endpoints, Looker Studio reports
- [~] API keys and service account keys in the target's files (masked)
- [ ] MCP endpoints and API routes of gateways, Apigee and Endpoints
- [ ] Requests to referenced Cloud Run and function addresses
- [ ] Public Google Groups archives
- [ ] Bigtable, Spanner, Healthcare stores
- [ ] GKE node (kubelet) exposure
- [ ] Project IDs disclosed by GitHub build checks
- [ ] Artifact Registry language repositories
- [ ] Passive DNS, URLScan

## Left out on purpose

These read data, create or take over something, need a victim, or try credentials.

- Reading object, blob, row or secret contents; pulling images; copying snapshots
- Assuming discovered roles; using any key or token that is found
- Sign-ups and self-registration (the Cognito guest probe is the one exception, after confirmation)
- Claiming dangling records or missing buckets
- Sending, publishing or writing to queues, topics, event grids or tasks
- Password attempts, spraying and phishing
- Bypass payloads and server-side request forgery
