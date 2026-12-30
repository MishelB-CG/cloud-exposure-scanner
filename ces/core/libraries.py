"""Third-party libraries and widgets, whose code says nothing about the target."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

# public library CDNs and vendors of analytics, consent, chat, payment and video widgets
HOSTS = (
    "cdnjs.cloudflare.com cdn.jsdelivr.net unpkg.com esm.sh cdn.skypack.dev code.jquery.com ajax.googleapis.com "
    "ajax.aspnetcdn.com bootstrapcdn.com fontawesome.com fonts.googleapis.com gstatic.com apis.google.com "
    "www.google.com www.googletagmanager.com google-analytics.com googleadservices.com doubleclick.net "
    "connect.facebook.net platform.twitter.com snap.licdn.com youtube.com player.vimeo.com hotjar.com "
    "cdn.segment.com js.stripe.com js.hs-scripts.com js.hsforms.net js.hs-analytics.net hsappstatic.net "
    "widget.intercom.io js.intercomcdn.com cdn.cookielaw.org cookiebot.com challenges.cloudflare.com "
    "static.cloudflareinsights.com sentry-cdn.com js.datadoghq-browser-agent.com js-agent.newrelic.com "
    "polyfill.io s0.wp.com stats.wp.com s7.addthis.com clarity.ms"
).split()
# the same libraries served from the target's own site; app bundles (main, vendor, chunk) never match
FILES = re.compile(
    r"/(?:jquery(?:-ui|-migrate)?|bootstrap(?:\.bundle)?|react(?:-dom)?|angular|vue(?:-router)?|lodash|moment|"
    r"popper|modernizr|polyfills?|swiper(?:-bundle)?|slick|gsap|aws-sdk|html5shiv|fontawesome)"
    r"(?:[.\-@]v?\d+(?:\.\d+)*)?(?:[.\-](?:min|slim|production|development))*\.js$", re.I)


def is_library(url: str, domains=()) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if FILES.search(parts.path):
        return True
    if any(host == d or host.endswith("." + d) for d in domains):
        return False
    return any(host == h or host.endswith("." + h) for h in HOSTS)
