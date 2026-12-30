"""Request-rate ceilings per rate-limit key (requests per second), from vendor documentation.

--rate can lower these, never raise them. Keys not listed run at --rate (default 20): either no limit is
documented for them (most anonymous endpoints) or the documented one is higher than the default.
AWS and Azure limits are shared with anything else using your account or identity.
"""

CEILINGS = {
    # https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-throttling.html (per account, per region)
    "aws:ec2:": 20,
    "aws:ec2-snapshots:": 10,       # DescribeSnapshots without filters or pagination
    # https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-api-throttling.html (all RDS actions together)
    "aws:rds:": 12,
    # https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html (control plane, all together)
    "aws:lambda:": 15,
    # https://docs.aws.amazon.com/general/latest/gr/sns.html (GetTopicAttributes, lowest regional figure)
    "aws:sns:": 30,
    # https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/guidance-for-throttled-requests
    "http:resource-graph": 3,       # 15 queries per 5 seconds per user
    # NOT documented by Microsoft: our own caution, because GetCredentialType throttles readily
    "http:login-users": 3,
}


def ceiling(key: str) -> float | None:
    return next((rps for prefix, rps in CEILINGS.items() if key.startswith(prefix)), None)
