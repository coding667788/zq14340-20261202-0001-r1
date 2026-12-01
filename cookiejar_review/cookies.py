"""Cookie records and the storage-keyed jar.

The storage key is ``(name, domain, path, partition)``.  Deletions and updates
therefore always address a full key; a name on its own is never enough.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

StorageKey = tuple[str, str, str, str]


def make_key(name: str, domain: str, path: str, partition: str | None) -> StorageKey:
    return (name, domain, path, partition or "")


def key_to_dict(key: StorageKey) -> dict:
    name, domain, path, partition = key
    return {
        "name": name,
        "domain": domain,
        "path": path,
        "partition": partition or None,
    }


@dataclass
class Cookie:
    name: str
    value: str
    domain: str
    path: str
    host_only: bool
    secure: bool
    http_only: bool
    same_site: str
    partition: str | None = None
    creation: int = 0
    expires_at: int | None = None
    source_record: str = ""
    source_hop: int = 0
    prefix: str | None = None

    @property
    def key(self) -> StorageKey:
        return make_key(self.name, self.domain, self.path, self.partition)

    @property
    def key_dict(self) -> dict:
        return key_to_dict(self.key)

    def copy(self) -> "Cookie":
        return replace(self)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "value": self.value,
            "domain": self.domain,
            "path": self.path,
            "host_only": self.host_only,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "partition": self.partition,
            "creation": self.creation,
            "expires_at": self.expires_at,
            "prefix": self.prefix,
            "source": {"record_id": self.source_record, "hop": self.source_hop},
        }


class CookieStore:
    """A deterministic, order-stable cookie jar."""

    def __init__(self) -> None:
        self._cookies: dict[StorageKey, Cookie] = {}
        self._seq = 0

    # -- creation ordering -------------------------------------------------
    @property
    def watermark(self) -> int:
        """The creation number the next brand-new cookie would receive."""
        return self._seq + 1

    def put(self, cookie: Cookie) -> tuple[Cookie, bool]:
        """Store ``cookie``; return ``(stored_cookie, replaced_existing)``.

        RFC 6265 keeps the original creation time when a cookie with the same
        storage key is replaced, so ordering stays stable across refreshes.
        """
        replaced = cookie.key in self._cookies
        if replaced:
            cookie.creation = self._cookies[cookie.key].creation
        else:
            self._seq += 1
            cookie.creation = self._seq
        self._cookies[cookie.key] = cookie
        return cookie, replaced

    def remove(self, key: StorageKey) -> Cookie | None:
        return self._cookies.pop(key, None)

    def get(self, key: StorageKey) -> Cookie | None:
        return self._cookies.get(key)

    def by_name(self, name: str) -> list[Cookie]:
        return [c for c in self._cookies.values() if c.name == name]

    def all(self) -> list[Cookie]:
        """Every stored cookie in creation order."""
        return sorted(self._cookies.values(), key=lambda c: (c.creation, c.name))

    def __len__(self) -> int:
        return len(self._cookies)

    def __contains__(self, key: object) -> bool:
        return key in self._cookies


@dataclass
class MutationOutcome:
    """Result of one Set-Cookie header or one explicit remove directive."""

    kind: str  # "set" | "remove"
    record_id: str
    hop_index: int
    name: str
    status: str  # stored | replaced | rejected | deleted | delete_miss
    reason: str | None = None
    detail: str = ""
    key: dict | None = None
    cookie: Cookie | None = None
    candidates: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def accepted(self) -> bool:
        return self.status in ("stored", "replaced", "deleted")

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "record_id": self.record_id,
            "hop": self.hop_index,
            "name": self.name,
            "status": self.status,
            "reason": self.reason,
            "detail": self.detail,
            "key": self.key,
            "cookie": self.cookie.to_dict() if self.cookie else None,
            "same_name_candidates": self.candidates,
            "notes": self.notes,
            "input": self.raw,
        }
