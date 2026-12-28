"""Turn what someone pasted into a web address we can reason about.

The key idea is the *registrable domain*: the part someone actually bought. For
login.paypal.co.uk that is paypal.co.uk, not co.uk. No hand-written rule gets this
right for every country, so we use the Public Suffix List through tldextract.
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# suffix_list_urls=() uses the copy bundled with the package, so nothing is downloaded
# at runtime. Private domains make alice.github.io and mallory.github.io separate sites.
_extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None)

# Places where anyone can publish a page, but which aren't on the Public Suffix List.
# The host being famous says nothing about the page.
SHARED_HOSTS = frozenset(
    {
        "sites.google.com",
        "docs.google.com",
        "forms.gle",
        "script.google.com",
        "drive.google.com",
        "storage.googleapis.com",
        "forms.office.com",
        "1drv.ms",
        "dropbox.com",
        "canva.com",
        "notion.site",
        "jotform.com",
        "typeform.com",
        "dweb.link",
        "ipfs.io",
        "telegra.ph",
        "linktr.ee",
    }
)

_LINK = re.compile(
    r"(?<![@\w])(?:https?://[^\s<>\"']+|(?:[\w-]+\.)+[^\W\d_]{2,}(?::\d+)?(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)


class InvalidLink(ValueError):
    """There is no public web address here that we can check. The message is shown to users."""


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    scheme: str
    hostname: str  # lowercase ASCII ("punycode") form
    unicode_hostname: str  # what a person would see
    registrable_domain: str
    label: str  # "paypal" in paypal.co.uk
    unicode_label: str
    subdomain: str
    suffix: str  # "co.uk"
    is_ip: bool
    is_shared_host: bool  # anyone can publish here


def find_link(text: str) -> str:
    """The first web address in some text, so people can paste a whole message."""
    # Security people write hxxp://bad[.]com so nobody clicks it by accident.
    cleaned = text.replace("[.]", ".").replace("hxxp", "http")
    for match in _LINK.finditer(cleaned):
        link = match.group().rstrip(".,;:!?)]}*_")
        if link.lower().startswith(("http://", "https://")):
            return link
        if _extract(link.split("/")[0].split(":")[0]).suffix:  # "amazon.com" yes, "hello.There" no
            return "http://" + link
    raise InvalidLink("I couldn't find a web link in that. Paste the link or the whole message.")


def parse_target(url: str) -> Target:
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").rstrip(".").lower()
        _ = parts.port  # raises ValueError for a nonsense port
    except ValueError as exc:
        raise InvalidLink("That doesn't look like a valid web address.") from exc
    if parts.scheme not in {"http", "https"} or not host:
        raise InvalidLink("That doesn't look like a web address.")

    ascii_host = to_ascii(host)
    if (ip := _as_ip(ascii_host)) is not None:
        if not is_public_ip(ip):
            raise InvalidLink("That address is on a private network, so I can't check it.")
        return Target(url, parts.scheme, ascii_host, ascii_host, ascii_host, "", "", "", "", True, False)

    ext = _extract(ascii_host)
    if not ext.suffix:
        raise InvalidLink("That address isn't on the public internet, so I can't check it.")
    if not ext.domain:  # the suffix itself, such as "github.io" or "www.gov.uk"'s "gov.uk"
        registrable, label = ascii_host, ascii_host.split(".")[0]
    else:
        registrable, label = f"{ext.domain}.{ext.suffix}", ext.domain
    return Target(
        url=url,
        scheme=parts.scheme,
        hostname=ascii_host,
        unicode_hostname=to_unicode(ascii_host),
        registrable_domain=registrable,
        label=label,
        unicode_label=to_unicode(label),
        subdomain=ext.subdomain,
        suffix=ext.suffix,
        is_ip=False,
        is_shared_host=ext.is_private or ascii_host in SHARED_HOSTS or registrable in SHARED_HOSTS,
    )


def to_ascii(host: str) -> str:
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidLink("That web address contains characters that aren't allowed.") from exc


def to_unicode(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global and not ip.is_multicast


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def registrable_domain(host: str) -> str:
    ext = _extract(host.lower().rstrip("."))
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host.lower()


def same_site(host_a: str, host_b: str) -> bool:
    return registrable_domain(host_a) == registrable_domain(host_b)
