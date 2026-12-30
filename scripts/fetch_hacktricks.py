"""Save the HTML of every HackTricks Cloud page under a section, for reviewing techniques offline.

    python scripts/fetch_hacktricks.py                      # the GCP unauthenticated section
    python scripts/fetch_hacktricks.py <section URL> -o DIR

Pages come from the sitemap and from links between them. The content belongs to HackTricks: it is
saved under research/, which git ignores, and is not to be committed or redistributed.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlsplit
from xml.etree import ElementTree

import httpx

SECTION = ("https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/"
           "gcp-unauthenticated-enum-and-access/")
USER_AGENT = "cloud-exposure-scanner research script"
PAUSE = 1.0  # seconds between requests


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag, attrs):
        href = dict(attrs).get("href")
        if tag == "a" and href:
            self.found.append(href)


def page_url(url: str) -> str:
    """One form per page: no fragment or query, and the folder form is its index.html."""
    url = urldefrag(url)[0].split("?")[0]
    return url + "index.html" if url.endswith("/") else url


def from_sitemap(client: httpx.Client, section: str) -> set[str]:
    root = "{0.scheme}://{0.netloc}/sitemap.xml".format(urlsplit(section))
    pages, queue = set(), [root]
    while queue:
        response = client.get(queue.pop())
        if response.status_code != 200:
            print(f"  sitemap: {response.status_code} for {response.url}")
            continue
        for element in ElementTree.fromstring(response.content).iter():
            if element.tag.endswith("loc") and element.text:
                address = element.text.strip()
                if address.endswith(".xml"):
                    queue.append(address)
                elif address.startswith(section):
                    pages.add(page_url(address))
    return pages


def file_name(section: str, url: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "__", url[len(section):]) or "index.html"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("section", nargs="?", default=SECTION)
    parser.add_argument("-o", "--output", default="research/hacktricks-gcp")
    args = parser.parse_args()
    section = args.section.rstrip("/").removesuffix("index.html").rstrip("/") + "/"
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)

    saved, failed = {}, {}
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=30, follow_redirects=True) as client:
        listed = from_sitemap(client, section)
        print(f"{len(listed)} page(s) in the sitemap under {section}")
        queue = [section + "index.html", *sorted(listed)]
        seen = set()
        while queue:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            time.sleep(PAUSE)
            response = client.get(url)
            if response.status_code != 200:
                failed[url] = response.status_code
                print(f"  {response.status_code}  {url}")
                continue
            name = file_name(section, url)
            (output / name).write_bytes(response.content)
            saved[name] = url
            print(f"  saved {name} ({len(response.content)} bytes)")
            links = Links()
            links.feed(response.text)
            for href in links.found:
                target = page_url(urljoin(url, href))
                if target.startswith(section) and target.endswith(".html") and target not in seen:
                    queue.append(target)

    (output / "pages.json").write_text(json.dumps({"section": section, "saved": saved, "failed": failed}, indent=2),
                                       encoding="utf-8")
    print(f"{len(saved)} page(s) saved to {output}, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
