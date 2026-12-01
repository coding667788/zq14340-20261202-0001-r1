"""The request-side context every check function receives."""

from __future__ import annotations

from dataclasses import dataclass

from .rules import is_cross_site


@dataclass(frozen=True)
class RequestContext:
    """One hop of a navigation, as declared by the input document."""

    record_id: str
    chain_id: str
    hop_index: int
    method: str
    host: str
    path: str
    secure: bool
    site: str
    top_level_site: str
    top_level_navigation: bool = False
    arrived_from_site: str | None = None
    chain_barrier: int | None = None
    via_script: bool = False
    at: int = 0

    @property
    def scheme(self) -> str:
        return "https" if self.secure else "http"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}{self.path}"

    @property
    def cross_site(self) -> bool:
        """The request site differs from the current top-level site."""
        return is_cross_site(self.site, self.top_level_site)

    @property
    def arrived_cross_site(self) -> bool:
        """This hop was reached by a redirect that changed site."""
        return (
            self.arrived_from_site is not None
            and self.arrived_from_site != self.site
        )

    def as_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "chain_id": self.chain_id,
            "hop": self.hop_index,
            "method": self.method,
            "url": self.url,
            "site": self.site,
            "host": self.host,
            "path": self.path,
            "secure": self.secure,
            "top_level_site": self.top_level_site,
            "top_level_navigation": self.top_level_navigation,
            "cross_site": self.cross_site,
            "arrived_cross_site": self.arrived_cross_site,
            "via_script": self.via_script,
        }
