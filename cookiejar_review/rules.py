"""Pure scope rules.

Nothing in this module touches a cookie store or the network.  The functions
only answer "is this value inside that scope" questions, which keeps every
individual decision independently testable.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, Mapping


def normalize_host(value: str) -> str:
    """Lower-case a host or domain and strip the surrounding dots."""
    return value.strip().strip(".").lower()


def split_host(value: str) -> tuple[str, int | None]:
    """Split ``host:port`` while leaving IPv6 literals intact."""
    host = value.strip()
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return normalize_host(host), None
        literal = host[: end + 1].lower()
        rest = host[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return literal, int(rest[1:])
        return literal, None
    if host.count(":") == 1:
        name, _, port_text = host.partition(":")
        if port_text.isdigit():
            return normalize_host(name), int(port_text)
    return normalize_host(host), None


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


class DomainTree:
    """Domain parent/child relationships supplied by the test author.

    ``public_suffixes`` is authoritative for "may a Domain attribute point at
    this label".  ``domain_parents`` optionally overrides label stripping when
    the test wants an explicit parent-child map instead of a plain suffix walk
    (for example ``co.uk -> uk``).
    """

    def __init__(
        self,
        public_suffixes: Iterable[str] = (),
        domain_parents: Mapping[str, str | None] | None = None,
    ):
        self.public_suffixes = frozenset(normalize_host(d) for d in public_suffixes)
        self.domain_parents: dict[str, str | None] = {}
        for child, parent in (domain_parents or {}).items():
            self.domain_parents[normalize_host(child)] = (
                normalize_host(parent) if parent else None
            )

    def is_public_suffix(self, domain: str) -> bool:
        return normalize_host(domain) in self.public_suffixes

    def parent_of(self, domain: str) -> str | None:
        domain = normalize_host(domain)
        if domain in self.domain_parents:
            return self.domain_parents[domain]
        if "." not in domain:
            return None
        return domain.split(".", 1)[1]

    def registrable_domain(self, domain: str) -> str | None:
        """Return the registrable domain (public suffix + one label)."""
        domain = normalize_host(domain)
        if not domain or is_ip_address(domain):
            return None
        if self.is_public_suffix(domain):
            return None
        current = domain
        seen: set[str] = set()
        while current not in seen:
            seen.add(current)
            parent = self.parent_of(current)
            if parent is None:
                break
            if self.is_public_suffix(parent):
                return current
            current = parent
        labels = domain.split(".")
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return None

    def ancestors(self, domain: str) -> list[str]:
        """All domains from ``domain`` up to the root, inclusive."""
        chain: list[str] = []
        current: str | None = normalize_host(domain)
        while current and current not in chain:
            chain.append(current)
            current = self.parent_of(current)
        return chain


def domain_match(host: str, domain: str) -> bool:
    """True when ``host`` equals ``domain`` or is a subdomain of it."""
    host = normalize_host(host)
    domain = normalize_host(domain)
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


def is_in_domain(host: str, domain: str) -> bool:
    """RFC 6265 domain-match, with an explicit IP-literal guard."""
    host = normalize_host(host)
    domain = normalize_host(domain)
    if host == domain:
        return True
    if is_ip_address(host) or is_ip_address(domain):
        return False
    return host.endswith("." + domain)


def path_match(request_path: str, cookie_path: str) -> bool:
    """RFC 6265 path-match; the comparison respects directory boundaries."""
    if not request_path.startswith("/") or not cookie_path.startswith("/"):
        return False
    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    if cookie_path.endswith("/"):
        return True
    return (
        len(request_path) > len(cookie_path)
        and request_path[len(cookie_path)] == "/"
    )


def default_path(request_path: str) -> str:
    """RFC 6265 default-path of a request URI."""
    if not request_path.startswith("/"):
        return "/"
    if request_path.count("/") <= 1:
        return "/"
    return request_path[: request_path.rfind("/")] or "/"


def is_cross_site(request_site: str, top_level_site: str) -> bool:
    return request_site != top_level_site
