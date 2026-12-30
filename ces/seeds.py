"""Keyword seeds, permutations and per-service name validators."""
from __future__ import annotations

import re
from typing import Callable, Iterable

SEPARATORS = ("", "-", ".", "_")

# --level: how many names are tried. It does not change what kind of requests are made (that is --mode).
LEVELS = ("quick", "normal", "deep", "max")
QUICK, NORMAL, DEEP, MAX = range(4)

# the most common words in bucket and resource names, in rough order
CORE = ("dev prod test staging qa uat backup backups data logs assets static media files uploads public private "
        "internal web app api cdn www config db docs images admin tmp archive terraform tfstate").split()
ENVIRONMENTS = "dev prod test stage staging qa uat".split()
NUMBERS = ("1", "2", "3", "01", "02", "03", "001")
YEARS = tuple(str(year) for year in range(2020, 2028))

_COMMON_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}


def domain_labels(domain: str) -> list[str]:
    """'www.acme-corp.co.uk' -> ['acme-corp', 'acmecorp']"""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return parts
    index = -3 if len(parts) > 2 and parts[-2] in _COMMON_SECOND_LEVEL else -2
    label = parts[index]
    return list(dict.fromkeys([label, label.replace("-", "")]))


def keywords(names: Iterable[str] = (), domains: Iterable[str] = ()) -> list[str]:
    out: list[str] = []
    for name in names:
        name = name.lower().strip()
        if not name:
            continue
        words = name.split()
        out += [name] if len(words) == 1 else ["-".join(words), "".join(words)]
    for domain in domains:
        out += domain_labels(domain)
    return list(dict.fromkeys(out))


def domain_names(domains: Iterable[str]) -> list[str]:
    """Whole domains as bucket names: acme.com, www.acme.com, acme-com, acmecom."""
    out: list[str] = []
    for domain in domains:
        domain = domain.lower().strip(".")
        bare = domain.removeprefix("www.")
        out += [domain, bare, f"www.{bare}", bare.replace(".", "-"), bare.replace(".", "")]
    return list(dict.fromkeys(out))


def permute(seeds: Iterable[str], words: Iterable[str], valid: Callable[[str], bool],
            separators: Iterable[str] = SEPARATORS, level: int = NORMAL) -> list[str]:
    """seed, then seed<sep>word and word<sep>seed; validated and deduplicated, order preserved.

    deep adds numbers, years and seed-environment-word; max also puts every word next to an environment.
    """
    seeds, words, separators = list(seeds), list(words), list(separators)
    out: dict[str, None] = {}

    def keep(candidate: str) -> None:
        if valid(candidate):
            out.setdefault(candidate, None)

    for seed in seeds:
        keep(seed)
    for seed in seeds:
        for word in words:
            word = word.lower().strip()
            if not word:
                continue
            for sep in separators:
                keep(f"{seed}{sep}{word}")
                keep(f"{word}{sep}{seed}")
    if level >= DEEP:
        # capped: every word times every environment would run into millions
        paired = list(dict.fromkeys(CORE + words[:300])) if level >= MAX else CORE
        for seed in seeds:
            for sep in separators:
                for suffix in NUMBERS + YEARS:
                    keep(f"{seed}{sep}{suffix}")
                for environment in ENVIRONMENTS:
                    for word in paired:
                        word = word.lower().strip()
                        if word and word != environment:
                            keep(sep.join((seed, environment, word)))
                            keep(sep.join((seed, word, environment)))
    return list(out)


def validator(pattern: str, minimum: int = 1, maximum: int = 63) -> Callable[[str], bool]:
    regex = re.compile(pattern)
    return lambda name: minimum <= len(name) <= maximum and regex.fullmatch(name) is not None


s3_bucket = validator(r"[a-z0-9](?!.*\.\.)[a-z0-9.\-]*[a-z0-9]", 3, 63)
dns_label = validator(r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?", 1, 63)
