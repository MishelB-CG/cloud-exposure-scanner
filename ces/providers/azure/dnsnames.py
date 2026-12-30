"""Resource names guessed against the DNS zones of Azure services. No request reaches the target."""
from __future__ import annotations

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module

_label = seeds.validator


def hyphenated(minimum: int, maximum: int, first: str = "a-z0-9"):
    return _label(rf"[{first}](?!.*--)(?:[a-z0-9\-]*[a-z0-9])?", minimum, maximum)


storage_name = _label(r"[a-z0-9]+", 3, 24)
STORAGE = ("blob", "file", "queue", "table", "dfs")
# (service, DNS suffix, name validator)
SERVICES = [
    ("app-service", "azurewebsites.net", hyphenated(2, 60)),
    ("key-vault", "vault.azure.net", hyphenated(3, 24, "a-z")),
    ("sql-server", "database.windows.net", hyphenated(1, 63)),
    ("postgresql", "postgres.database.azure.com", hyphenated(3, 63)),
    ("mysql", "mysql.database.azure.com", hyphenated(3, 63)),
    ("cosmos-db", "documents.azure.com", hyphenated(3, 44)),
    ("container-registry", "azurecr.io", _label(r"[a-z0-9]+", 5, 50)),
    ("service-bus", "servicebus.windows.net", hyphenated(6, 50, "a-z")),
    ("search", "search.windows.net", hyphenated(2, 60)),
    ("api-management", "azure-api.net", hyphenated(1, 50, "a-z")),
    ("openai", "openai.azure.com", hyphenated(2, 64)),
    ("cognitive-services", "cognitiveservices.azure.com", hyphenated(2, 64)),
    ("ai-services", "services.ai.azure.com", hyphenated(2, 64)),
    ("cdn", "azureedge.net", hyphenated(1, 50)),
    ("front-door", "azurefd.net", hyphenated(5, 64)),
    ("redis", "redis.cache.windows.net", hyphenated(1, 63)),
    ("cloud-service", "cloudapp.net", hyphenated(3, 63, "a-z")),
    ("traffic-manager", "trafficmanager.net", hyphenated(1, 63)),
    ("signalr", "service.signalr.net", hyphenated(3, 63, "a-z")),
    ("web-pubsub", "webpubsub.azure.com", hyphenated(3, 63, "a-z")),
    ("app-configuration", "azconfig.io", hyphenated(5, 50)),
    ("iot-hub", "azure-devices.net", hyphenated(3, 50)),
    ("synapse", "azuresynapse.net", hyphenated(1, 50)),
    ("data-lake", "azuredatalakestore.net", _label(r"[a-z0-9]+", 3, 24)),
    ("hdinsight", "azurehdinsight.net", hyphenated(3, 59)),
    ("managed-hsm", "managedhsm.azure.net", hyphenated(3, 24, "a-z")),
    ("power-pages", "powerappsportals.com", hyphenated(3, 63)),
    ("cosmos-table", "table.cosmos.azure.com", hyphenated(3, 44)),
    ("cosmos-mongo", "mongo.cosmos.azure.com", hyphenated(3, 44)),
    ("cosmos-cassandra", "cassandra.cosmos.azure.com", hyphenated(3, 44)),
    ("cosmos-gremlin", "gremlin.cosmos.azure.com", hyphenated(3, 44)),
    ("cosmos-mongo-vcore", "global.mongocluster.cosmos.azure.com", hyphenated(3, 40)),
    ("iot-provisioning", "azure-devices-provisioning.net", hyphenated(3, 64)),
]
# names that carry their region: <name>.<region>.<zone>
REGIONAL = [("vm-dns-label", "cloudapp.azure.com"), ("container-instance", "azurecontainer.io"),
            ("data-explorer", "kusto.windows.net"), ("batch-account", "batch.azure.com"),
            ("managed-redis", "redis.azure.net")]
SLOTS = ("dev", "staging", "stage", "test", "uat", "qa", "preprod", "beta")
REGIONS = (
    "eastus eastus2 westus westus2 westus3 centralus northcentralus southcentralus westcentralus canadacentral "
    "canadaeast brazilsouth mexicocentral northeurope westeurope uksouth ukwest francecentral germanywestcentral "
    "italynorth norwayeast polandcentral spaincentral swedencentral switzerlandnorth australiaeast "
    "australiasoutheast australiacentral newzealandnorth centralindia southindia japaneast japanwest koreacentral "
    "koreasouth eastasia southeastasia uaenorth qatarcentral israelcentral southafricanorth"
).split()
REGION_WORDS = ("dev", "test", "prod", "vm", "web", "app", "vpn", "api")  # names x regions: kept short


class DnsNames(Module):
    name = "azure.dns"
    description = "storage, web, vault, database and other resources whose names match the keywords"

    def run(self, ctx: Context) -> None:
        if not ctx.seeds:
            ctx.note("needs --keyword or --domain: Azure resources cannot be listed from a tenant ID")
            return
        names = seeds.permute(ctx.seeds, ctx.words("azure_mutations", "mutations"), seeds.dns_label,
                              separators=("", "-"), level=ctx.level)
        self.unchecked = 0  # zones whose wildcard test failed
        jobs = [("storage-account", "", n) for n in names if storage_name(n)]
        for service, suffix, valid in SERVICES:
            if self.usable(ctx, suffix):
                jobs += [(service, suffix, n) for n in names if valid(n)]
        regional = seeds.permute(ctx.seeds, REGION_WORDS, hyphenated(3, 63, "a-z"), separators=("", "-"), level=ctx.level)
        for service, zone in REGIONAL:
            for region in REGIONS:
                suffix = f"{region}.{zone}"
                if self.usable(ctx, suffix):
                    jobs += [(service, suffix, n) for n in regional]
        if not self.usable(ctx, "blob.core.windows.net"):
            jobs = [j for j in jobs if j[0] != "storage-account"]
        if self.unchecked:
            zones = len(SERVICES) + len(REGIONAL) * len(REGIONS) + 1
            ctx.note(f"DNS lookups failed: {self.unchecked} of {zones} Azure zones were not checked. "
                     "Check your DNS or VPN, then run again with --resume", important=True)
        ctx.note("VM DNS labels were tried with a short word list; default hostnames with a random hash "
                 "(newer App Service apps, registries, Front Door, Static Web Apps) cannot be guessed")
        ctx.debug(f"testing {len(jobs)} names")
        ctx.map(lambda job: self.check(ctx, *job), jobs, workers=ctx.workers * 4, resume_key="/".join)

    def usable(self, ctx: Context, suffix: str) -> bool:
        try:
            if not ctx.dns.is_wildcard(suffix):
                return True
            ctx.note(f"*.{suffix} is a wildcard: names under it were not checked")
        except Exception as exc:
            ctx.error(f"{type(exc).__name__}: {exc}")
            self.unchecked += 1
            ctx.note(f"wildcard test for {suffix} failed: names under it were not checked")
        return False

    def check(self, ctx: Context, service: str, suffix: str, name: str) -> None:
        details = {"name": name}
        if service == "storage-account":
            found = {s: ctx.dns.exists(f"{name}.{s}.core.windows.net") for s in ("blob", "file")}
            if not any(found.values()):  # file-only premium accounts have no blob endpoint
                return
            found.update({s: ctx.dns.exists(f"{name}.{s}.core.windows.net") for s in STORAGE[2:]})
            details["endpoints"] = [s for s in STORAGE if found[s]]
            host = f"{name}.{details['endpoints'][0]}.core.windows.net"
            resource, evidence = name, f"DNS resolves ({', '.join(details['endpoints'])}); name match only"
        else:
            host = f"{name}.{suffix}"
            if not ctx.dns.exists(host):
                return
            resource, evidence = host, "DNS resolves; name match only"
        region = suffix.split(".")[0] if suffix.split(".")[0] in REGIONS else ""
        ctx.add(Finding("azure", service, resource, access=Access.EXISTS, attribution=Attribution.UNVERIFIED,
                        evidence=evidence, region=region, url=f"https://{host}/", tier=Tier.QUIET, details=details))
        if service == "app-service":
            for slot in SLOTS:
                slot_host = f"{name}-{slot}.{suffix}"
                if ctx.dns.exists(slot_host):
                    ctx.add(Finding("azure", "app-service-slot", slot_host, access=Access.EXISTS,
                                    evidence=f"'{slot}' deployment slot (or a separate app) next to {name}; "
                                             "name match only",
                                    url=f"https://{slot_host}/", tier=Tier.QUIET, details=details))
        if service == "api-management":
            for part in ("developer", "portal", "management", "scm"):
                sibling = f"{name}.{part}.{suffix}"
                if ctx.dns.exists(sibling):
                    ctx.add(Finding("azure", f"api-management-{part}", sibling, access=Access.EXISTS,
                                    evidence=f"{part} endpoint of the API gateway resolves; name match only",
                                    url=f"https://{sibling}/", tier=Tier.QUIET, details=details))
        if service == "app-service" and ctx.dns.exists(f"{name}.scm.{suffix}"):
            ctx.add(Finding("azure", "app-service-scm", f"{name}.scm.{suffix}", access=Access.EXISTS,
                            evidence="deployment (Kudu) endpoint of the app resolves; name match only",
                            url=f"https://{name}.scm.{suffix}/", tier=Tier.QUIET, details=details))
