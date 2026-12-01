"""Parsing and validation of the hand-written review document.

The document is plain JSON.  Parsing is strict about structure and lenient
about nothing else: every deviation is collected and reported together so the
reviewer can fix the whole file in one pass.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .context import RequestContext
from .cookies import Cookie, StorageKey, make_key
from .errors import InputError
from .policy import Policy
from .rules import (
    DomainTree,
    default_path,
    normalize_host,
    split_host,
)

MAX_COOKIE_CHANGES = 10
MAX_REQUESTS = 8
MAX_HOPS = 4

_ALLOWED_SAME_SITE = {
    None: None,
    "none": "none",
    "lax": "lax",
    "strict": "strict",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _required_str(mapping: dict, key: str, where: str, problems: list[str]) -> str | None:
    """Fetch a required string, reporting a single precise problem."""
    if key not in mapping:
        problems.append(f"{where}: 缺少必填字段 {key!r}")
        return None
    return _as_str(mapping[key], f"{where}.{key}", problems)


def _required_str(mapping: dict, key: str, where: str, problems: list[str]) -> str | None:
    """Fetch a required string, reporting a single precise problem."""
    if key not in mapping:
        problems.append(f"{where}: 缺少必填字段 {key!r}")
        return None
    return _as_str(mapping[key], f"{where}.{key}", problems)


def _as_str(
    value: Any, where: str, problems: list[str], *, upper: bool = False
) -> str | None:
    if value is None:
        problems.append(f"{where}: 需要字符串，实际为 null")
        return None
    if not isinstance(value, str) or not value:
        problems.append(f"{where}: 需要非空字符串，实际为 {value!r}")
        return None
    return value.upper() if upper else value


def _as_bool(value: Any, where: str, problems: list[str], default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        problems.append(f"{where}: 需要布尔值，实际为 {value!r}")
        return default
    return value


def _as_int(value: Any, where: str, problems: list[str]) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        problems.append(f"{where}: 需要整数，实际为 {value!r}")
        return None
    return value


def _parse_url(url: str, where: str, problems: list[str]) -> tuple[str | None, str, bool]:
    """Return ``(host, path, secure)`` for an absolute URL."""
    scheme, sep, rest = url.partition("://")
    if not sep:
        problems.append(f"{where}: URL 必须是绝对地址，实际 {url!r}")
        return None, "/", False
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        problems.append(f"{where}: 只接受 http/https，实际 {scheme!r}")
    host_part, slash, tail = rest.partition("/")
    path = "/" + tail if slash else "/"
    host, _port = split_host(host_part)
    if not host:
        problems.append(f"{where}: URL 缺少主机名 {url!r}")
        return None, path, scheme == "https"
    return host, path, scheme == "https"


def _clean_path(value: Any, where: str, problems: list[str]) -> str | None:
    if not isinstance(value, str) or not value:
        problems.append(f"{where}: 需要非空字符串路径")
        return None
    if not value.startswith("/"):
        problems.append(f"{where}: 路径必须以 / 开头，实际 {value!r}")
        return None
    if ";" in value or "?" in value or "#" in value:
        problems.append(f"{where}: 路径不能包含 ; ? #，实际 {value!r}")
        return None
    return value


# ---------------------------------------------------------------------------
# Parsed document
# ---------------------------------------------------------------------------


@dataclass
class SiteRecord:
    site: str
    registrable_domain: str | None = None
    cross_site_to: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "site": self.site,
            "registrable_domain": self.registrable_domain,
            "cross_site_to": list(self.cross_site_to),
        }


@dataclass
class SetDirective:
    """One Set-Cookie header, or one explicit deletion directive."""

    name: str
    value: str
    path: str | None
    path_explicit: bool
    domain_attr: str | None
    secure: bool
    http_only: bool
    same_site_raw: str | None
    partitioned: bool
    partition_explicit: str | None
    max_age: int | None
    expires_raw: str | None
    is_delete: bool
    record_id: str
    hop_index: int
    chain_id: str | None
    request_host: str
    request_path: str
    request_secure: bool
    request_site: str
    top_level_site: str
    method: str = "GET"
    at: int = 0
    raw: dict = field(default_factory=dict)

    @property
    def effective_path(self) -> str:
        return self.path if self.path is not None else default_path(self.request_path)

    @property
    def host_only(self) -> bool:
        return self.domain_attr is None

    @property
    def effective_domain(self) -> str:
        return normalize_host(self.domain_attr or self.request_host)

    @property
    def effective_partition(self) -> str | None:
        if not self.partitioned:
            return None
        return self.partition_explicit or self.top_level_site

    def target_key(self) -> StorageKey:
        return make_key(
            self.name,
            self.effective_domain,
            self.effective_path,
            self.effective_partition,
        )


@dataclass
class RequestRecord:
    ctx: RequestContext
    redirect_status: int | None = None
    redirect_target: str | None = None
    redirect_method: str | None = None
    allows_redirect: bool = True
    sets: list[SetDirective] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


@dataclass
class SiteIndex:
    """Site ownership supplied by the document.

    ``sites`` maps a site name to its record; ``_domains`` maps both the site
    name and its registrable domain to that site so a host can be attributed
    without touching DNS.
    """

    sites: dict[str, SiteRecord] = field(default_factory=dict)
    _domains: dict[str, str] = field(default_factory=dict)

    def add(self, record: SiteRecord) -> None:
        self.sites[record.site] = record
        self._domains[record.site] = record.site
        if record.registrable_domain:
            self._domains[record.registrable_domain] = record.site

    def site_for_host(self, host: str, tree: DomainTree) -> str | None:
        host = normalize_host(host)
        if host in self._domains:
            return self._domains[host]
        reg = tree.registrable_domain(host)
        if reg and reg in self._domains:
            return self._domains[reg]
        return None

    def __contains__(self, name: object) -> bool:
        return name in self.sites


@dataclass
class Document:
    doc_id: str
    policy: Policy
    tree: DomainTree
    sites: SiteIndex
    sets: list[SetDirective]
    requests: list[RequestRecord]
    chains: dict[str, list[RequestRecord]]
    notes: list[str] = field(default_factory=list)

    def site_of_host(self, host: str) -> str:
        found = self.sites.site_for_host(host, self.tree)
        if found:
            return found
        return self.tree.registrable_domain(host) or normalize_host(host)

    def cookie_change_count(self) -> int:
        return len(self.sets)


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


def load_document(path: str | Path) -> Document:
    p = Path(path)
    if not p.is_file():
        raise InputError([f"找不到输入文件：{p}"])
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError([f"JSON 解析失败（{p.name} 第 {exc.lineno} 行）：{exc.msg}"]) from exc
    return parse_document(raw)


def parse_document(raw: Any) -> Document:
    problems: list[str] = []
    notes: list[str] = []

    if not isinstance(raw, dict):
        raise InputError(["顶层必须是 JSON 对象"])

    doc_id = raw.get("id") or raw.get("doc_id") or "<unnamed>"
    if not isinstance(doc_id, str):
        problems.append("id: 需要字符串")
        doc_id = "<unnamed>"

    # -- domain tree -------------------------------------------------------
    public_suffixes = raw.get("public_suffixes", [])
    if not isinstance(public_suffixes, list) or not all(
        isinstance(s, str) for s in public_suffixes
    ):
        problems.append("public_suffixes: 需要字符串数组")
        public_suffixes = []

    domain_parents_raw = raw.get("domain_parents", {})
    if not isinstance(domain_parents_raw, dict):
        problems.append("domain_parents: 需要对象（子域 -> 父域）")
        domain_parents_raw = {}
    # -- sites -------------------------------------------------------------
    sites: dict[str, SiteRecord] = {}
    site_index = SiteIndex()
    sites_raw = raw.get("sites", [])
    if not isinstance(sites_raw, list):
        problems.append("sites: 需要数组")
        sites_raw = []
    for idx, item in enumerate(sites_raw):
        where = f"sites[{idx}]"
        if not isinstance(item, dict):
            problems.append(f"{where}: 需要对象")
            continue
        site_name = _as_str(item.get("site"), f"{where}.site", problems)
        if site_name is None:
            continue
        key = normalize_host(site_name)
        if key in sites:
            problems.append(f"{where}: 站点 {key} 重复声明")
            continue
        reg = item.get("registrable_domain")
        if reg is not None and not isinstance(reg, str):
            problems.append(f"{where}.registrable_domain: 需要字符串")
            reg = None
        cross = item.get("cross_site_to", [])
        if not isinstance(cross, list) or not all(isinstance(c, str) for c in cross):
            problems.append(f"{where}.cross_site_to: 需要字符串数组")
            cross = []
        sites[key] = SiteRecord(
            site=key,
            registrable_domain=normalize_host(reg) if reg else None,
            cross_site_to=tuple(normalize_host(c) for c in cross),
        )

    # -- policy ------------------------------------------------------------
    policy_raw = raw.get("policy", {})
    if not isinstance(policy_raw, dict):
        problems.append("policy: 需要对象")
        policy_raw = {}
    try:
        policy = Policy.from_dict(policy_raw)
    except ValueError as exc:
        problems.append(f"policy: {exc}")
        policy = Policy()

    tree = DomainTree(public_suffixes, domain_parents_raw)

    # -- optional explicit registrable domains -----------------------------
    for record in sites.values():
        if record.registrable_domain is None:
            record.registrable_domain = tree.registrable_domain(record.site)
        site_index.add(record)

    # -- requests ----------------------------------------------------------
    requests_raw = raw.get("requests", [])
    if not isinstance(requests_raw, list):
        problems.append("requests: 需要数组")
        requests_raw = []
    sets_raw = raw.get("sets", [])
    if not isinstance(sets_raw, list):
        problems.append("sets: 需要数组")
        sets_raw = []

    if len(requests_raw) > MAX_REQUESTS:
        problems.append(
            f"requests: 至多 {MAX_REQUESTS} 条，实际 {len(requests_raw)} 条"
        )

    requests = _parse_requests(requests_raw, sites, tree, problems)

    # -- sets --------------------------------------------------------------
    sets = _parse_sets(sets_raw, sites, tree, problems)
    change_count = len(sets)
    for req in requests:
        change_count += len(req.sets)
    if change_count > MAX_COOKIE_CHANGES:
        problems.append(
            f"Cookie 变更至多 {MAX_COOKIE_CHANGES} 条，实际 {change_count} 条"
        )

    # -- chains ------------------------------------------------------------
    chains = _group_chains(requests, problems)

    for chain_id, hops in chains.items():
        if len(hops) > MAX_HOPS:
            problems.append(
                f"chains[{chain_id}]: 至多 {MAX_HOPS} 跳，实际 {len(hops)} 跳"
            )
        ordered = sorted(hops, key=lambda r: r.ctx.hop_index)
        for prev, nxt in zip(ordered, ordered[1:]):
            _link_hops(prev, nxt, policy, notes)

    if problems:
        raise InputError(problems)

    return Document(
        doc_id=doc_id,
        policy=policy,
        tree=tree,
        sites=site_index,
        sets=sets,
        requests=requests,
        chains=chains,
        notes=notes,
    )


def _parse_requests(
    raw_list: list,
    sites: dict[str, SiteRecord],
    tree: DomainTree,
    problems: list[str],
) -> list[RequestRecord]:
    requests: list[RequestRecord] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_list):
        where = f"requests[{idx}]"
        if not isinstance(item, dict):
            problems.append(f"{where}: 需要对象")
            continue
        record_id = _as_str(item.get("record_id") or item.get("id"), f"{where}.record_id", problems)
        if record_id is None:
            continue
        if record_id in seen_ids:
            problems.append(f"{where}: record_id {record_id!r} 重复")
            continue
        seen_ids.add(record_id)

        url = _required_str(item, "url", where, problems)
        host = path = None
        url_secure = False
        if url is not None:
            host, path, url_secure = _parse_url(url, f"{where}.url", problems)

        method = _as_str(
            item.get("method", "GET"), f"{where}.method", problems, upper=True
        ) or "GET"
        secure = _as_bool(item.get("secure"), f"{where}.secure", problems, url_secure)
        if item.get("secure") is not None and secure != url_secure:
            problems.append(
                f"{where}: secure={secure} 与 URL 方案（{'https' if url_secure else 'http'}）矛盾"
            )

        site = item.get("site")
        if site is None and host:
            site = _lookup_site(host, sites, tree)
        site = _as_str(site, f"{where}.site", problems) or ""

        top_level = item.get("top_level_site")
        top_level = (
            _as_str(top_level, f"{where}.top_level_site", problems)
            if top_level is not None
            else site
        )

        chain_id = item.get("chain_id")
        if chain_id is not None:
            chain_id = _as_str(chain_id, f"{where}.chain_id", problems)
        hop_index = _as_int(item.get("hop", item.get("hop_index")), f"{where}.hop", problems)
        if hop_index is None:
            hop_index = 0
        if hop_index < 0:
            problems.append(f"{where}.hop: 不能为负")
            hop_index = 0

        top_level_navigation = _as_bool(
            item.get("top_level_navigation"), f"{where}.top_level_navigation", problems, False
        )
        at = _as_int(item.get("at"), f"{where}.at", problems)
        if at is None:
            at = 0

        redirect = item.get("redirect")
        redirect_status = redirect_target = redirect_method = None
        allows_redirect = True
        if redirect is not None:
            if not isinstance(redirect, dict):
                problems.append(f"{where}.redirect: 需要对象")
            else:
                redirect_status = _as_int(
                    redirect.get("status"), f"{where}.redirect.status", problems
                )
                if redirect_status is None:
                    redirect_status = 302
                target = redirect.get("to")
                if target is not None:
                    redirect_target = _as_str(
                        target, f"{where}.redirect.to", problems
                    )
                redirect_method = redirect.get("method")
                if redirect_method is not None:
                    redirect_method = _as_str(
                        redirect_method, f"{where}.redirect.method", problems
                    )
                allows_redirect = _as_bool(
                    redirect.get("allowed", True),
                    f"{where}.redirect.allowed",
                    problems,
                    True,
                )

        if host is None or path is None:
            continue

        ctx = RequestContext(
            record_id=record_id,
            chain_id=chain_id or record_id,
            hop_index=hop_index,
            method=method.upper(),
            host=host,
            path=path,
            secure=secure,
            site=site,
            top_level_site=top_level or "",
            top_level_navigation=top_level_navigation,
            arrived_from_site=item.get("arrived_from_site"),
            chain_barrier=item.get("chain_barrier"),
            via_script=_as_bool(
                item.get("via_script"), f"{where}.via_script", problems, False
            ),
            at=at,
        )
        if ctx.arrived_from_site is not None:
            ctx = RequestContext(
                **{
                    **ctx.__dict__,
                    "arrived_from_site": normalize_host(ctx.arrived_from_site),
                }
            )

        req = RequestRecord(
            ctx=ctx,
            redirect_status=redirect_status,
            redirect_target=redirect_target,
            redirect_method=redirect_method.upper() if redirect_method else None,
            allows_redirect=allows_redirect,
            raw=item,
        )
        req.sets = _parse_inline_sets(
            item.get("cookies", item.get("set_cookie", [])),
            ctx,
            tree,
            problems,
            where,
        )
        requests.append(req)
    return requests


def _lookup_site(host: str, sites: dict[str, SiteRecord], tree: DomainTree) -> str | None:
    """Attribute a host to a site using the document's declared ownership."""
    host = normalize_host(host)
    direct = sites.get(host)
    if direct is not None:
        return direct.site
    for record in sites.values():
        if host == record.registrable_domain or (
            record.registrable_domain and host.endswith("." + record.registrable_domain)
        ):
            return record.site
    reg = tree.registrable_domain(host)
    if reg and reg in sites:
        return sites[reg].site
    return reg


def _parse_inline_sets(
    items: Any,
    ctx: RequestContext,
    tree: DomainTree,
    problems: list[str],
    where: str,
) -> list[SetDirective]:
    if not items:
        return []
    if not isinstance(items, list):
        problems.append(f"{where}.cookies: 需要数组")
        return []
    out: list[SetDirective] = []
    for idx, item in enumerate(items):
        directive = _parse_set_directive(
            item,
            record_id=ctx.record_id,
            hop_index=ctx.hop_index,
            chain_id=ctx.chain_id,
            request_host=ctx.host,
            request_path=ctx.path,
            request_secure=ctx.secure,
            request_site=ctx.site,
            top_level_site=ctx.top_level_site,
            problems=problems,
            where=f"{where}.cookies[{idx}]",
            method=ctx.method,
            at=ctx.at,
        )
        if directive is not None:
            out.append(directive)
    return out


def _parse_sets(
    raw_list: list,
    sites: dict[str, SiteRecord],
    tree: DomainTree,
    problems: list[str],
) -> list[SetDirective]:
    """Standalone set records, each describing its own response."""
    out: list[SetDirective] = []
    for idx, item in enumerate(raw_list):
        where = f"sets[{idx}]"
        if not isinstance(item, dict):
            problems.append(f"{where}: 需要对象")
            continue
        record_id = _as_str(
            item.get("record_id") or item.get("id"), f"{where}.record_id", problems
        )
        if record_id is None:
            continue
        url = _required_str(item, "url", where, problems)
        if url is None:
            continue
        host, path, url_secure = _parse_url(url, f"{where}.url", problems)
        if host is None:
            continue
        method = _as_str(
            item.get("method", "GET"), f"{where}.method", problems, upper=True
        ) or "GET"
        secure = _as_bool(item.get("secure"), f"{where}.secure", problems, url_secure)
        if item.get("secure") is not None and secure != url_secure:
            problems.append(
                f"{where}: secure={secure} 与 URL 方案（{'https' if url_secure else 'http'}）矛盾"
            )
        site = item.get("site")
        if site is None:
            site = _lookup_site(host, sites, tree)
        site = _as_str(site, f"{where}.site", problems) or ""
        top_level = item.get("top_level_site")
        if top_level is None:
            top_level = site
        else:
            top_level = _as_str(top_level, f"{where}.top_level_site", problems)
        hop_index = _as_int(item.get("hop", item.get("hop_index")), f"{where}.hop", problems) or 0
        chain_id = item.get("chain_id")
        if chain_id is not None:
            chain_id = _as_str(chain_id, f"{where}.chain_id", problems)

        cookies = item.get("cookies", item.get("set_cookie", []))
        if not isinstance(cookies, list) or not cookies:
            problems.append(f"{where}.cookies: 需要非空数组")
            continue
        at_standalone = _as_int(item.get("at"), f"{where}.at", problems)
        at_standalone = at_standalone or 0
        for cidx, entry in enumerate(cookies):
            directive = _parse_set_directive(
                entry,
                record_id=record_id,
                hop_index=hop_index,
                chain_id=chain_id,
                request_host=host,
                request_path=path,
                request_secure=secure,
                request_site=site,
                top_level_site=top_level or "",
                problems=problems,
                where=f"{where}.cookies[{cidx}]",
                method=method,
                at=at_standalone,
            )
            if directive is not None:
                out.append(directive)
    return out


def _parse_set_directive(
    item: Any,
    *,
    record_id: str,
    hop_index: int,
    chain_id: str | None,
    request_host: str,
    request_path: str,
    request_secure: bool,
    request_site: str,
    top_level_site: str,
    problems: list[str],
    where: str,
    method: str = "GET",
    at: int = 0,
) -> SetDirective | None:
    if not isinstance(item, dict):
        problems.append(f"{where}: 需要对象")
        return None

    name = _required_str(item, "name", where, problems)
    if name is None:
        return None

    value = item.get("value", "")
    if not isinstance(value, str):
        problems.append(f"{where}.value: 需要字符串，实际 {value!r}")
        value = ""

    is_delete = _as_bool(item.get("delete"), f"{where}.delete", problems, False)

    path = item.get("path")
    path_explicit = path is not None
    if path_explicit:
        path = _clean_path(path, f"{where}.path", problems)
        if path is None:
            path_explicit = False

    domain_attr = item.get("domain")
    if domain_attr is not None:
        domain_attr = _as_str(domain_attr, f"{where}.domain", problems)
        if domain_attr is not None:
            domain_attr = normalize_host(domain_attr)

    secure = _as_bool(item.get("secure"), f"{where}.secure", problems, False)
    http_only = _as_bool(item.get("http_only"), f"{where}.http_only", problems, False)

    same_site_raw = item.get("same_site")
    if same_site_raw is not None:
        if not isinstance(same_site_raw, str) or same_site_raw.lower() not in _ALLOWED_SAME_SITE:
            problems.append(
                f"{where}.same_site: 需要 strict/lax/none 之一，实际 {same_site_raw!r}"
            )
            same_site_raw = None
        else:
            same_site_raw = same_site_raw.lower()

    partitioned = _as_bool(item.get("partitioned"), f"{where}.partitioned", problems, False)
    partition_explicit = item.get("partition")
    if partition_explicit is not None:
        partition_explicit = _as_str(partition_explicit, f"{where}.partition", problems)
        if partition_explicit is not None:
            partition_explicit = normalize_host(partition_explicit)
        if not partitioned:
            problems.append(
                f"{where}: 声明了 partition 但没有设置 partitioned=true"
            )

    max_age = _as_int(item.get("max_age"), f"{where}.max_age", problems)
    expires_raw = item.get("expires")
    if expires_raw is not None and not isinstance(expires_raw, str):
        problems.append(f"{where}.expires: 需要字符串（ISO 时间或 HTTP 日期）")
        expires_raw = None

    if is_delete and item.get("value") not in (None, ""):
        problems.append(f"{where}: 删除指令不应携带非空 value")

    return SetDirective(
        name=name,
        value=value,
        path=path,
        path_explicit=path_explicit,
        domain_attr=domain_attr,
        secure=secure,
        http_only=http_only,
        same_site_raw=same_site_raw,
        partitioned=partitioned,
        partition_explicit=partition_explicit,
        max_age=max_age,
        expires_raw=expires_raw,
        is_delete=is_delete,
        record_id=record_id,
        hop_index=hop_index,
        chain_id=chain_id,
        request_host=request_host,
        request_path=request_path,
        request_secure=request_secure,
        request_site=request_site,
        top_level_site=top_level_site,
        method=method.upper(),
        at=at,
        raw=item,
    )


def _group_chains(
    requests: list[RequestRecord], problems: list[str]
) -> dict[str, list[RequestRecord]]:
    chains: dict[str, list[RequestRecord]] = {}
    for req in requests:
        chains.setdefault(req.ctx.chain_id, []).append(req)
    for chain_id, hops in chains.items():
        indexes = sorted(r.ctx.hop_index for r in hops)
        if len(set(indexes)) != len(indexes):
            problems.append(f"chains[{chain_id}]: hop 编号重复 {indexes}")
        if indexes and indexes != list(range(indexes[0], indexes[0] + len(indexes))):
            problems.append(f"chains[{chain_id}]: hop 编号必须连续，实际 {indexes}")
    return chains


def _link_hops(
    prev: RequestRecord, nxt: RequestRecord, policy: Policy, notes: list[str]
) -> None:
    """Fill in redirect-derived facts and cross-check the document."""
    if prev.redirect_target is None:
        notes.append(
            f"链路提示：{prev.ctx.record_id} 声明了下一跳 {nxt.ctx.record_id}，"
            "但上一跳没有 redirect.to"
        )
        return

    target_host, target_path, target_secure = _parse_url(
        prev.redirect_target, prev.ctx.record_id, problems=[]
    )
    if target_host is None:
        notes.append(
            f"链路提示：{prev.ctx.record_id} 的 redirect.to 无法解析为绝对地址"
        )
        return
    if normalize_host(target_host) != normalize_host(nxt.ctx.host):
        notes.append(
            f"链路提示：{prev.ctx.record_id} 指向 {target_host}，"
            f"实际下一跳是 {nxt.ctx.host}"
        )
    if target_path != nxt.ctx.path:
        notes.append(
            f"链路提示：{prev.ctx.record_id} 指向路径 {target_path}，"
            f"实际下一跳是 {nxt.ctx.path}"
        )
    if target_secure != nxt.ctx.secure:
        notes.append(
            f"链路提示：{prev.ctx.record_id} 指向 {'https' if target_secure else 'http'}，"
            f"实际下一跳为 {'https' if nxt.ctx.secure else 'http'}"
        )
    if not prev.allows_redirect:
        notes.append(
            f"链路提示：{prev.ctx.record_id} 声明 redirect.allowed=false，"
            f"但随后仍有 {nxt.ctx.record_id}；已按文档给出的后续请求继续评审"
        )

    # Method preservation rules for 307/308.
    if prev.redirect_status in (307, 308) and prev.redirect_method is None:
        if policy.preserve_method_on_temporary_redirect and nxt.ctx.method != prev.ctx.method:
            notes.append(
                f"链路提示：{prev.ctx.record_id} 是 {prev.redirect_status}，"
                f"按策略应保留 {prev.ctx.method}，但下一跳是 {nxt.ctx.method}"
            )

    # Cross-site derivation note when the document did not state it.
    if nxt.ctx.arrived_from_site is None:
        nxt.ctx = RequestContext(
            **{**nxt.ctx.__dict__, "arrived_from_site": prev.ctx.site}
        )
