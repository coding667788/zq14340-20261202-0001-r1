"""Independent check functions.

Every rule lives in exactly one small function that takes plain values and
returns a :class:`Decision`.  No check reads the jar and no check calls another
check for its verdict, so each may be unit-tested alone and cited as the sole
authority for one line of the report.
"""

from __future__ import annotations

from dataclasses import dataclass

from .context import RequestContext
from .cookies import Cookie
from .rules import (
    DomainTree,
    default_path,
    domain_match,
    is_cross_site,
    is_ip_address,
    is_in_domain,
    normalize_host,
    path_match,
)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str = "ok"
    detail: str = ""

    def __bool__(self) -> bool:
        return self.allowed


def allow(code: str = "ok", detail: str = "") -> Decision:
    return Decision(True, code, detail)


def block(code: str, detail: str) -> Decision:
    return Decision(False, code, detail)


def first_failure(*items: "tuple[str, Decision]") -> "tuple[str, Decision] | None":
    """Return the first failing ``(rule_name, decision)`` pair, or ``None``.

    Policies that switch a rule off pass an explicit allow, so the report can
    still show that the rule was considered rather than skipped.
    """
    for rule_name, decision in items:
        if not decision:
            return rule_name, decision
    return None


# ---------------------------------------------------------------------------
# Set-side checks: may this Set-Cookie become stored state at all?
# ---------------------------------------------------------------------------


def check_set_origin(method: str) -> Decision:
    """Reject a Set-Cookie that arrives on a non-idempotent method.

    Chromium and Firefox ignore Set-Cookie on methods other than GET/HEAD, so a
    write triggered by a POST never lands in those jars.
    """
    if method.upper() in ("GET", "HEAD"):
        return allow()
    return block(
        "set_method_ignored",
        f"{method.upper()} 响应中的 Set-Cookie 不被接受（仅 GET/HEAD 生效）",
    )


def check_cookie_name(name: str) -> Decision:
    if not name:
        return block("name_empty", "Cookie 名为空")
    for ch in name:
        if ch in '=;, \t"\\' or ord(ch) < 0x21 or ord(ch) > 0x7E:
            return block("name_invalid_char", f"Cookie 名含有非法字符 {ch!r}")
    return allow()


def check_cookie_value(value: str) -> Decision:
    """A synthetic value must stay inside the cookie-octet language."""
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code in (0x22, 0x2C, 0x3B, 0x5C) or code > 0x7E:
            return block(
                "value_invalid_octet",
                f"Cookie 值含有不允许的字符 U+{code:04X}",
            )
    return allow()


def check_secure_set_origin(name: str, secure: bool, request_secure: bool) -> Decision:
    """A Secure cookie may not be planted over a plaintext connection.

    RFC 6265bis §5.6: a secure-only cookie received on a non-secure request is
    ignored.  This is the ``Secure`` counterpart of
    :func:`check_secure_transport`, applied on the write side.
    """
    if not secure or request_secure:
        return allow()
    return block(
        "secure_set_over_http",
        f"Secure Cookie {name} 不能在非安全连接上写入",
    )


def check_domain_attribute(
    request_host: str,
    domain_attr: str,
    tree: DomainTree,
) -> Decision:
    """RFC 6265 5.2.3 / 5.3: the Domain attribute must be an ancestor host.

    A Domain that is not a suffix of the request host would widen the cookie to
    a sibling or unrelated host, so the header is rejected outright.
    """
    host = normalize_host(request_host)
    domain = normalize_host(domain_attr)
    if not domain:
        return block("domain_empty", "Domain 属性为空")
    if is_ip_address(host):
        if host != domain:
            return block(
                "domain_ip_mismatch",
                f"IP 主机的 Cookie 只能以自身为域（请求 {host}，Domain={domain}）",
            )
        return allow()
    if not domain_match(host, domain):
        return block(
            "domain_not_ancestor",
            f"请求主机 {host} 不是 {domain} 的子域，不能把 Cookie 放宽到该域",
        )
    return allow()


def check_public_suffix(domain_attr: str, tree: DomainTree) -> Decision:
    """A Domain attribute may not be a bare public suffix.

    Single-label names (``localhost``, an intranet host) are not public suffixes
    unless the document declares them as one.
    """
    domain = normalize_host(domain_attr)
    if tree.is_public_suffix(domain):
        return block(
            "domain_is_public_suffix",
            f"{domain} 是公共后缀，不能作为 Cookie 域",
        )
    return allow()


def check_samesite_none_requires_secure(same_site: str, secure: bool) -> Decision:
    """SameSite=None is only valid together with Secure."""
    if same_site == "none" and not secure:
        return block(
            "samesite_none_without_secure",
            "SameSite=None 必须同时声明 Secure",
        )
    return allow()


def check_secure_prefix(name: str, secure: bool) -> Decision:
    """``__Secure-`` cookies must be flagged Secure."""
    if name.startswith("__Secure-") and not secure:
        return block(
            "prefix_secure_missing",
            "__Secure- 前缀的 Cookie 必须声明 Secure",
        )
    return allow()


def check_host_prefix(name: str, secure: bool, has_domain_attr: bool) -> Decision:
    """``__Host-`` cookies must be Secure and host-only."""
    if not name.startswith("__Host-"):
        return allow()
    if not secure:
        return block("prefix_host_insecure", "__Host- 前缀的 Cookie 必须声明 Secure")
    if has_domain_attr:
        return block(
            "prefix_host_domain",
            "__Host- 前缀的 Cookie 不能带 Domain 属性（必须宿主专用）",
        )
    return allow()


def check_host_prefix_path(name: str, path: str | None) -> Decision:
    """``__Host-`` cookies must explicitly declare ``Path=/``.

    A missing Path attribute resolves to the default-path, which the ``__Host-``
    invariant does not accept: the attribute itself must be present and be ``/``.
    """
    if not name.startswith("__Host-"):
        return allow()
    if path is None:
        return block(
            "prefix_host_path",
            "__Host- 前缀的 Cookie 必须显式声明 Path=/（缺少 Path 属性）",
        )
    if path != "/":
        return block(
            "prefix_host_path",
            f"__Host- 前缀的 Cookie 必须使用 Path=/（实际 {path}）",
        )
    return allow()


def check_partitioned_requires_secure(partitioned: bool, secure: bool) -> Decision:
    """A partitioned (CHIPS) cookie must be Secure."""
    if partitioned and not secure:
        return block(
            "partitioned_without_secure",
            "分区 Cookie 必须声明 Secure",
        )
    return allow()


def check_max_age_precedence(max_age: int | None, expires_raw: str | None) -> Decision:
    """Max-Age wins over Expires; a conflict is flagged, never rejected."""
    if max_age is not None and expires_raw is not None:
        return allow(
            "max_age_wins",
            "同时给出 Max-Age 与 Expires，按 RFC 6265 以 Max-Age 为准",
        )
    return allow()


# ---------------------------------------------------------------------------
# Send-side checks: may this stored cookie ride on this request?
# ---------------------------------------------------------------------------


def check_expiry(cookie: Cookie, at: int) -> Decision:
    if cookie.expires_at is not None and cookie.expires_at <= at:
        return block(
            "expired",
            f"Cookie 在 t={cookie.expires_at} 已过期（当前 t={at}）",
        )
    return allow()


def check_secure_transport(cookie: Cookie, ctx: RequestContext) -> Decision:
    """Secure cookies travel only over a secure connection."""
    if cookie.secure and not ctx.secure:
        return block(
            "secure_requires_https",
            f"Secure Cookie 不能经 {ctx.scheme} 连接发送（{ctx.url}）",
        )
    return allow()


def check_domain_scope(cookie: Cookie, ctx: RequestContext) -> Decision:
    """Host-only cookies never widen; domain cookies must domain-match."""
    host = normalize_host(ctx.host)
    if cookie.host_only:
        if host != normalize_host(cookie.domain):
            return block(
                "host_only_scope",
                f"宿主专用 Cookie（{cookie.domain}）不能在 {host} 上发送",
            )
        return allow()
    if not is_in_domain(host, cookie.domain):
        return block(
            "domain_scope",
            f"{host} 不在 Cookie 域 {cookie.domain} 内",
        )
    return allow()


def check_path_scope(cookie: Cookie, ctx: RequestContext) -> Decision:
    """Path matching compares directory boundaries, not raw prefixes."""
    if not path_match(ctx.path, cookie.path):
        return block(
            "path_scope",
            f"请求路径 {ctx.path} 不落在 Cookie 路径 {cookie.path} 下",
        )
    return allow()


def check_samesite_token(cookie: Cookie) -> Decision:
    """Reject a SameSite token we could not resolve."""
    if cookie.same_site not in ("strict", "lax", "none"):
        return block("samesite_invalid", f"无法解析的 SameSite 取值 {cookie.same_site!r}")
    return allow()


def check_samesite(
    cookie: Cookie,
    ctx: RequestContext,
    *,
    chain_restricted: bool,
    enforce: bool = True,
) -> Decision:
    """SameSite governs *this navigation*, not just the transport.

    SameSite only bites on cross-site requests.  There, Strict never passes and
    Lax passes only for a top-level GET navigation that the redirect chain has
    not disqualified.  SameSite=None always passes this check.
    """
    if not enforce:
        return allow("samesite_enforcement_off", "策略关闭了 SameSite 发送约束")
    if cookie.same_site == "none":
        return allow()
    if not ctx.cross_site:
        return allow("same_site_context", "同站请求不受 SameSite 约束")

    if cookie.same_site == "lax":
        # The one Lax exception: a direct top-level GET navigation.
        if (
            ctx.top_level_navigation
            and ctx.method.upper() == "GET"
            and not chain_restricted
        ):
            return allow("lax_top_level_get", "Lax 允许跨站顶层 GET 导航")
        if chain_restricted:
            why = "重定向链已跨站或改变方法，不再授予顶层导航资格"
        elif not ctx.top_level_navigation:
            why = "该请求不是顶层导航"
        else:
            why = f"{ctx.method.upper()} 提交不满足 Lax 的顶层 GET 条件"
        return block(
            "samesite_lax_blocked",
            f"SameSite=Lax 不发送：{why}"
            f"（站点 {ctx.site} ≠ 顶层站点 {ctx.top_level_site}）",
        )

    return block(
        "samesite_strict_blocked",
        f"SameSite=Strict 只在同站请求中发送，即使是顶层导航也不豁免"
        f"（站点 {ctx.site} ≠ 顶层站点 {ctx.top_level_site}）",
    )


def check_chain_barrier(
    cookie: Cookie, ctx: RequestContext, barrier: int | None
) -> Decision:
    """Strict redirect policy.

    From the hop on which the chain crossed a site or changed method, a
    non-None SameSite cookie loses its default top-level-navigation privilege.
    """
    if barrier is None or ctx.hop_index < barrier:
        return allow()
    if cookie.same_site == "none":
        return allow()
    return block(
        "redirect_chain_restricted",
        f"跳转链在第 {barrier} 跳跨站或改变了方法，此后仅 SameSite=None+Secure 可发送",
    )


def check_partition(cookie: Cookie, ctx: RequestContext) -> Decision:
    """A partitioned cookie is only visible inside its own top-level site."""
    if cookie.partition is None:
        return allow()
    if cookie.partition != ctx.top_level_site:
        return block(
            "partition_mismatch",
            f"分区 Cookie 属于顶层站点 {cookie.partition}，"
            f"当前顶层站点为 {ctx.top_level_site}",
        )
    return allow()


def check_http_only_script(cookie: Cookie, script_writable: bool) -> Decision:
    """HttpOnly cookies are invisible to ``document.cookie``."""
    if cookie.http_only and script_writable:
        return block(
            "http_only_blocks_script",
            "HttpOnly Cookie 不能被脚本读取或覆盖",
        )
    return allow()


# ---------------------------------------------------------------------------
# Deletion: the storage key, never the bare name
# ---------------------------------------------------------------------------


def check_deletion_scope(
    request_host: str,
    domain_attr: str | None,
    path_attr: str | None,
    tree: DomainTree,
) -> Decision:
    """A deletion directive is validated exactly like a set directive."""
    if domain_attr is not None:
        verdict = check_domain_attribute(request_host, domain_attr, tree)
        if not verdict:
            return block(
                "delete_scope_invalid",
                f"删除指令的作用域本身非法：{verdict.detail}",
            )
        suffix = check_public_suffix(domain_attr, tree)
        if not suffix:
            return block(
                "delete_scope_invalid",
                f"删除指令的作用域本身非法：{suffix.detail}",
            )
    if path_attr is not None and not path_attr.startswith("/"):
        return block("delete_path_invalid", f"删除指令的路径 {path_attr!r} 非法")
    return allow()


def deletion_target_key(
    name: str,
    domain_attr: str | None,
    request_host: str,
    path_attr: str | None,
    partition: str | None,
    request_path: str | None = None,
) -> tuple[str, str, str, str]:
    """Compute the exact storage key a deletion directive addresses.

    ``Path`` falls back to the RFC 6265 default-path of the *response URI*, which
    is what a browser would compute for the delete response itself.  Callers
    that already resolved a default path may pass ``request_path`` explicitly;
    without either, ``/`` is the conservative fallback.
    """
    domain = normalize_host(domain_attr or request_host)
    if path_attr is not None:
        path = path_attr
    elif request_path is not None:
        path = default_path(request_path)
    else:
        path = "/"
    return (name, domain, path, partition or "")


def find_deletion_matches(
    cookies: list[Cookie],
    key: tuple[str, str, str, str],
) -> tuple[list[Cookie], list[Cookie]]:
    """Split the jar into exact-key hits and same-name near misses."""
    exact = [c for c in cookies if c.key == key]
    partial = [c for c in cookies if c.name == key[0] and c.key != key]
    return exact, partial


def check_request_site(request_site: str, top_level_site: str) -> Decision:
    """Record, for the audit trail, whether the navigation is cross-site."""
    if is_cross_site(request_site, top_level_site):
        return allow("cross_site", f"跨站请求：{request_site} ≠ {top_level_site}")
    return allow("same_site", f"同站请求：{request_site}")
