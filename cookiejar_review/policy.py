"""Declared policy knobs.

The brief says redirect-chain behaviour follows the policy given in the input,
so each judgement call is a named setting with an explicit default rather than
a hidden constant.
"""

from __future__ import annotations

from dataclasses import dataclass, field

REDIRECT_STRICTNESS = ("none", "cross_site", "cross_site_and_method")


@dataclass(frozen=True)
class Policy:
    #: ``none``            - every hop keeps the top_level_navigation flag as given
    #: ``cross_site``      - once the chain crossed sites, later hops lose the
    #:                       top-level-navigation privilege
    #: ``cross_site_and_method`` - additionally, a method change in the chain
    #:                       (or after a 307/308) triggers the same restriction
    redirect_strictness: str = "cross_site_and_method"

    #: ``browser``  - SameSite=Lax is the default for cookies without the attribute
    #: ``none``    - a cookie without SameSite is treated as SameSite=None
    unspecified_samesite: str = "browser"

    #: whether SameSite constrains sending at all
    enforce_samesite: bool = True

    #: whether the ``Secure`` transport check is enforced
    enforce_secure_transport: bool = True

    #: ignore a Secure cookie that a plaintext response tries to plant
    reject_secure_set_over_http: bool = True

    #: a Set-Cookie on a non-GET/HEAD response is ignored instead of stored
    ignore_set_on_unsafe_method: bool = True

    #: treat 307/308 as preserving the method (and thus the chain's privileges)
    #: unless the document says otherwise
    preserve_method_on_temporary_redirect: bool = True

    extra: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict | None) -> "Policy":
        data = dict(data or {})
        strictness = data.pop("redirect_strictness", "cross_site_and_method")
        if strictness not in REDIRECT_STRICTNESS:
            raise ValueError(
                f"redirect_strictness 必须是 {REDIRECT_STRICTNESS} 之一，收到 {strictness!r}"
            )
        unspecified = data.pop("unspecified_samesite", "browser")
        if unspecified not in ("browser", "none"):
            raise ValueError(
                f"unspecified_samesite 必须是 browser 或 none，收到 {unspecified!r}"
            )
        return cls(
            redirect_strictness=strictness,
            unspecified_samesite=unspecified,
            enforce_samesite=bool(data.pop("enforce_samesite", True)),
            enforce_secure_transport=bool(data.pop("enforce_secure_transport", True)),
            reject_secure_set_over_http=bool(
                data.pop("reject_secure_set_over_http", True)
            ),
            ignore_set_on_unsafe_method=bool(
                data.pop("ignore_set_on_unsafe_method", True)
            ),
            preserve_method_on_temporary_redirect=bool(
                data.pop("preserve_method_on_temporary_redirect", True)
            ),
            extra=data,
        )

    def to_dict(self) -> dict:
        out = {
            "redirect_strictness": self.redirect_strictness,
            "unspecified_samesite": self.unspecified_samesite,
            "enforce_samesite": self.enforce_samesite,
            "enforce_secure_transport": self.enforce_secure_transport,
            "reject_secure_set_over_http": self.reject_secure_set_over_http,
            "ignore_set_on_unsafe_method": self.ignore_set_on_unsafe_method,
            "preserve_method_on_temporary_redirect": self.preserve_method_on_temporary_redirect,
        }
        out.update(self.extra)
        return out


REASON_TEXT = {
    "ok": "允许",
    "expired": "已过期",
    "secure_requires_https": "Secure 项要求安全连接",
    "host_only_scope": "宿主专用项不得扩到其他主机",
    "domain_scope": "请求主机不在 Cookie 域内",
    "path_scope": "路径不在 Cookie 路径范围内",
    "samesite_lax_blocked": "SameSite=Lax 在跨站/受限上下文被阻止",
    "samesite_strict_blocked": "SameSite=Strict 在跨站上下文被阻止",
    "samesite_none_without_secure": "SameSite=None 未声明 Secure",
    "samesite_invalid": "SameSite 取值非法",
    "partition_mismatch": "分区 Cookie 不属于当前顶层站点",
    "redirect_chain_restricted": "跳转链被限制",
    "http_only_blocks_script": "HttpOnly 阻止脚本读取",
    "domain_not_ancestor": "Domain 不是请求主机的祖先域",    "domain_is_public_suffix": "Domain 是公共后缀",
    "domain_ip_mismatch": "IP 主机域不匹配",
    "domain_empty": "Domain 为空",
    "prefix_secure_missing": "__Secure- 缺少 Secure",
    "prefix_host_insecure": "__Host- 缺少 Secure",
    "prefix_host_domain": "__Host- 不得带 Domain",
    "prefix_host_path": "__Host- 的 Path 必须为 /",
    "partitioned_without_secure": "分区 Cookie 缺少 Secure",
    "name_empty": "Cookie 名为空",
    "name_invalid_char": "Cookie 名含非法字符",
    "value_invalid_octet": "Cookie 值含非法字符",
    "set_method_ignored": "非 GET/HEAD 响应中的 Set-Cookie 被忽略",
    "secure_set_over_http": "Secure 项不得在非安全连接上写入",
    "delete_scope_invalid": "删除指令作用域非法",
    "delete_path_invalid": "删除指令路径非法",
}
