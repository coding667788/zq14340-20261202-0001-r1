"""Deterministic replay of the document.

Two decisions are kept strictly apart:

* **Store** — may this Set-Cookie become jar state, and under which key?
* **Send**  — may this stored cookie ride on this particular request?

Requests are replayed chain by chain, in the order the chains first appear in
the document, hops ascending.  Within one hop the jar is frozen for the send
decision and only afterwards are that response's own Set-Cookie headers
applied, so a response can never leak into the request that produced it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .checks import (
    Decision,
    allow,
    check_chain_barrier,
    check_cookie_name,
    check_cookie_value,
    check_deletion_scope,
    check_domain_attribute,
    check_domain_scope,
    check_expiry,
    check_host_prefix,
    check_host_prefix_path,
    check_http_only_script,
    check_max_age_precedence,
    check_partition,
    check_partitioned_requires_secure,
    check_path_scope,
    check_public_suffix,
    check_samesite,
    check_samesite_none_requires_secure,
    check_secure_prefix,
    check_secure_set_origin,
    check_secure_transport,
    check_set_origin,
    check_samesite_token,
    deletion_target_key,
    find_deletion_matches,
    first_failure,
)
from .context import RequestContext
from .cookies import Cookie, CookieStore, MutationOutcome
from .model import Document, RequestRecord, SetDirective
from .policy import Policy


# ---------------------------------------------------------------------------
# Expiry helpers
# ---------------------------------------------------------------------------


def parse_expires(raw: str | None) -> int | None:
    """Turn ``expires`` into an absolute virtual-clock value.

    Accepts an ISO-8601 timestamp or a bare integer epoch.  A value that cannot
    be parsed is treated as absent, which the mutation report flags.
    """
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        return int(text)
    candidate = text.replace("Z", "+00:00")
    for parser in (
        lambda s: datetime.fromisoformat(s),
        lambda s: datetime.strptime(s, "%a, %d %b %Y %H:%M:%S GMT"),
        lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S"),
    ):
        try:
            parsed = parser(candidate)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    return None


def effective_expiry(directive: SetDirective) -> int | None:
    explicit = parse_expires(directive.expires_raw)
    if directive.max_age is not None:
        # RFC 6265 5.3: Max-Age takes precedence over Expires.
        return directive.at + directive.max_age
    return explicit


def resolve_same_site(directive: SetDirective, policy: Policy) -> str:
    """Resolve an absent SameSite attribute using the declared policy."""
    if directive.same_site_raw is not None:
        return directive.same_site_raw
    if policy.unspecified_samesite == "none":
        return "none"
    return "lax"


# ---------------------------------------------------------------------------
# Report structures
# ---------------------------------------------------------------------------


@dataclass
class SendDecision:
    cookie: Cookie
    decision: Decision
    rule: str

    def to_dict(self) -> dict:
        return {
            "name": self.cookie.name,
            "value": self.cookie.value,
            "key": self.cookie.key_dict,
            "secure": self.cookie.secure,
            "http_only": self.cookie.http_only,
            "same_site": self.cookie.same_site,
            "partition": self.cookie.partition,
            "rule": self.rule,
            "allowed": self.decision.allowed,
            "code": self.decision.code,
            "reason": self.decision.detail,
        }


@dataclass
class RequestReport:
    record: RequestRecord
    sendable: list[SendDecision] = field(default_factory=list)
    blocked: list[SendDecision] = field(default_factory=list)
    chain_barrier: int | None = None
    chain_notes: list[str] = field(default_factory=list)
    audit: list[str] = field(default_factory=list)
    jar_after: list[dict] = field(default_factory=list)

    @property
    def cookie_header(self) -> str:
        return "; ".join(f"{d.cookie.name}={d.cookie.value}" for d in self.sendable)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record.ctx.record_id,
            "chain_id": self.record.ctx.chain_id,
            "hop": self.record.ctx.hop_index,
            "request": self.record.ctx.as_dict(),
            "redirect": {
                "status": self.record.redirect_status,
                "to": self.record.redirect_target,
                "method": self.record.redirect_method,
                "allowed": self.record.allows_redirect,
            }
            if self.record.redirect_status is not None
            else None,
            "chain_barrier": self.chain_barrier,
            "chain_notes": self.chain_notes,
            "audit": self.audit,
            "sendable": [d.to_dict() for d in self.sendable],
            "blocked": [d.to_dict() for d in self.blocked],
            "cookie_header": self.cookie_header,
            "jar_after": self.jar_after,
        }


@dataclass
class Report:
    doc: Document
    mutations: list[MutationOutcome]
    requests: list[RequestReport]
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "document": self.doc.doc_id,
            "policy": self.doc.policy.to_dict(),
            "limits": {
                "max_cookie_changes": 10,
                "max_requests": 8,
                "max_hops": 4,
                "cookie_changes_used": self.doc.cookie_change_count(),
            },
            "notes": self.notes + self.doc.notes,
            "mutations": [m.to_dict() for m in self.mutations],
            "requests": [r.to_dict() for r in self.requests],
        }


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class Engine:
    def __init__(self, doc: Document):
        self.doc = doc
        self.policy = doc.policy
        self.store = CookieStore()
        self.mutations: list[MutationOutcome] = []
        self.requests: list[RequestReport] = []

    # -- ordering ----------------------------------------------------------
    def ordered_chains(self) -> list[list[RequestRecord]]:
        seen: list[str] = []
        for req in self.doc.requests:
            if req.ctx.chain_id not in seen:
                seen.append(req.ctx.chain_id)
        return [
            sorted(self.doc.chains[cid], key=lambda r: r.ctx.hop_index)
            for cid in seen
        ]

    @staticmethod
    def derive_chain_barrier(
        hops: list[RequestRecord], policy: Policy
    ) -> tuple[int | None, list[str]]:
        """Find the hop from which the chain lost its navigation privilege.

        ``cross_site``            - only a site change in the chain triggers it
        ``cross_site_and_method`` - a method change triggers it as well
        ``none``                  - the chain never restricts anything

        An explicit ``chain_barrier`` on any hop overrides the derivation: the
        brief says the stricter redirect policy comes from the input, so a
        document that states the barrier keeps that value.
        """
        stated = [r.ctx.chain_barrier for r in hops if r.ctx.chain_barrier is not None]
        if stated:
            barrier = min(stated)
            return barrier, [
                f"跳转链受限点由输入指定为第 {barrier} 跳"
            ]
        if policy.redirect_strictness == "none":
            return None, []
        notes: list[str] = []
        barrier: int | None = None
        for prev, nxt in zip(hops, hops[1:]):
            if prev.ctx.site != nxt.ctx.site:
                notes.append(
                    f"第 {nxt.ctx.hop_index} 跳由 {prev.ctx.site} 跨站到 {nxt.ctx.site}"
                )
                barrier = nxt.ctx.hop_index if barrier is None else min(
                    barrier, nxt.ctx.hop_index
                )
            if (
                policy.redirect_strictness == "cross_site_and_method"
                and prev.ctx.method != nxt.ctx.method
            ):
                notes.append(
                    f"第 {nxt.ctx.hop_index} 跳方法由 {prev.ctx.method} 变为 {nxt.ctx.method}"
                )
                barrier = nxt.ctx.hop_index if barrier is None else min(
                    barrier, nxt.ctx.hop_index
                )
        return barrier, notes

    # -- store phase -------------------------------------------------------
    def apply_seed_sets(self) -> None:
        """The document's standalone ``sets`` describe earlier responses.

        They are applied in document order and before any navigation, because
        they represent the jar as it stood when the replay starts.
        """
        for directive in self.doc.sets:
            self.apply_set(directive)

    def apply_set(self, directive: SetDirective) -> MutationOutcome:
        outcome = (
            self._apply_delete(directive)
            if directive.is_delete
            else self._apply_upsert(directive)
        )
        self.mutations.append(outcome)
        return outcome

    def _reject_with_key(
        self, directive: SetDirective, rule: str, decision: Decision
    ) -> MutationOutcome:
        from .cookies import key_to_dict

        return MutationOutcome(
            kind="remove" if directive.is_delete else "set",
            record_id=directive.record_id,
            hop_index=directive.hop_index,
            name=directive.name,
            status="rejected",
            reason=f"{rule}:{decision.code}",
            detail=decision.detail,
            key=key_to_dict(directive.target_key()),
            raw=directive.raw,
        )

    def _apply_upsert(self, directive: SetDirective) -> MutationOutcome:
        policy = self.policy
        tree = self.doc.tree

        name_verdict = check_cookie_name(directive.name)
        if not name_verdict:
            return self._reject_with_key(directive, "cookie_name", name_verdict)

        if policy.ignore_set_on_unsafe_method:
            origin = check_set_origin(directive.method)
            if not origin:
                return self._reject_with_key(directive, "set_origin", origin)

        if directive.domain_attr is not None:
            domain_verdict = check_domain_attribute(
                directive.request_host, directive.domain_attr, tree
            )
            if not domain_verdict:
                return self._reject_with_key(directive, "domain_attribute", domain_verdict)
            suffix_verdict = check_public_suffix(directive.domain_attr, tree)
            if not suffix_verdict:
                return self._reject_with_key(directive, "public_suffix", suffix_verdict)

        prefix_verdict = first_failure(
            ("secure_prefix", check_secure_prefix(directive.name, directive.secure)),
            (
                "host_prefix",
                check_host_prefix(
                    directive.name, directive.secure, directive.domain_attr is not None
                ),
            ),
            (
                "host_prefix_path",
                check_host_prefix_path(
                    directive.name, directive.path if directive.path_explicit else None
                ),
            ),
            (
                "partitioned_secure",
                check_partitioned_requires_secure(
                    directive.partitioned, directive.secure
                ),
            ),
        )
        if prefix_verdict:
            return self._reject_with_key(directive, *prefix_verdict)

        same_site = resolve_same_site(directive, policy)
        none_verdict = check_samesite_none_requires_secure(same_site, directive.secure)
        if not none_verdict:
            return self._reject_with_key(directive, "samesite_none_secure", none_verdict)

        value_verdict = check_cookie_value(directive.value)
        if not value_verdict:
            return self._reject_with_key(directive, "cookie_value", value_verdict)

        if policy.reject_secure_set_over_http:
            write_verdict = check_secure_set_origin(
                directive.name, directive.secure, directive.request_secure
            )
            if not write_verdict:
                return self._reject_with_key(directive, "secure_set_origin", write_verdict)

        notes: list[str] = []
        precedence = check_max_age_precedence(directive.max_age, directive.expires_raw)
        if precedence.code != "ok":
            notes.append(precedence.detail)
        if directive.expires_raw is not None and parse_expires(directive.expires_raw) is None:
            notes.append(f"expires 无法解析为时间，按会话 Cookie 处理：{directive.expires_raw!r}")
        if same_site == "none" and directive.same_site_raw is None:
            notes.append("未声明 SameSite，按策略 unspecified_samesite=none 解析为 None")
        if same_site != "none" and directive.same_site_raw is None:
            notes.append(f"未声明 SameSite，按策略解析为 {same_site}")

        expires_at = effective_expiry(directive)
        key = directive.target_key()

        if expires_at is not None and expires_at <= directive.at:
            return self._expire_existing(
                directive,
                key,
                reason="max_age_non_positive" if directive.max_age is not None else "expires_past",
                detail=(
                    f"过期时间 t={expires_at} 不晚于写入时刻 t={directive.at}，"
                    "按 RFC 6265 立即删除该存储键"
                ),
                kind="set",
            )
        cookie = Cookie(
            name=directive.name,
            value=directive.value,
            domain=key[1],
            path=key[2],
            host_only=directive.host_only,
            secure=directive.secure,
            http_only=directive.http_only,
            same_site=same_site,
            partition=key[3] or None,
            expires_at=expires_at,
            source_record=directive.record_id,
            source_hop=directive.hop_index,
        )
        stored, replaced = self.store.put(cookie)
        return MutationOutcome(
            kind="set",
            record_id=directive.record_id,
            hop_index=directive.hop_index,
            name=directive.name,
            status="replaced" if replaced else "stored",
            detail=(
                f"已覆盖同键旧项 {stored.key}" if replaced else f"写入 {stored.key}"
            ),
            key=stored.key_dict,
            cookie=stored,
            notes=notes,
            raw=directive.raw,
        )

    def _apply_delete(self, directive: SetDirective) -> MutationOutcome:
        tree = self.doc.tree
        # A deletion directive that omits Path must not silently address "/":
        # browsers keep the cookie at the default-path of the response, so an
        # omitted Path is resolved the same way a set would resolve it.
        path_attr = directive.path if directive.path_explicit else None
        scope = check_deletion_scope(
            directive.request_host,
            directive.domain_attr,
            path_attr,
            tree,
        )
        if not scope:
            return self._reject_with_key(directive, "delete_scope", scope)

        key = deletion_target_key(
            directive.name,
            directive.domain_attr,
            directive.request_host,
            path_attr,
            directive.effective_partition,
            request_path=directive.request_path,
        )
        return self._expire_existing(
            directive,
            key,
            reason="delete",
            detail="删除指令按 (name, domain, path, partition) 定位",
            kind="remove",
        )

    def _expire_existing(
        self,
        directive: SetDirective,
        key: tuple[str, str, str, str],
        *,
        reason: str,
        detail: str,
        kind: str = "remove",
    ) -> MutationOutcome:
        from .cookies import key_to_dict

        existing = self.store.all()
        exact, partial = find_deletion_matches(existing, key)
        if exact:
            for cookie in exact:
                self.store.remove(cookie.key)
            return MutationOutcome(
                kind=kind,
                record_id=directive.record_id,
                hop_index=directive.hop_index,
                name=directive.name,
                status="deleted",
                reason=reason,
                detail=f"{detail}；命中 {len(exact)} 项",
                key=key_to_dict(key),
                candidates=[c.key_dict for c in partial],
                raw=directive.raw,
            )
        return MutationOutcome(
            kind=kind,
            record_id=directive.record_id,
            hop_index=directive.hop_index,
            name=directive.name,
            status="delete_miss",
            reason="delete_key_mismatch",
            detail=(
                f"{detail}；键 {key} 未命中任何存储项。"
                + (
                    f"同名但键不同的项有 {len(partial)} 个，未被删除："
                    + ", ".join(str(c.key) for c in partial)
                    if partial
                    else "存储中没有同名项"
                )
            ),
            key=key_to_dict(key),
            candidates=[c.key_dict for c in partial],
            raw=directive.raw,
        )

    # -- send phase --------------------------------------------------------
    def evaluate_request(
        self, req: RequestRecord, barrier: int | None
    ) -> RequestReport:
        ctx = req.ctx
        chain_restricted = barrier is not None and ctx.hop_index >= barrier
        report = RequestReport(record=req, chain_barrier=barrier)

        for cookie in self.store.all():
            decision, rule = self._send_decision(cookie, ctx, barrier)
            entry = SendDecision(cookie=cookie, decision=decision, rule=rule)
            (report.sendable if decision.allowed else report.blocked).append(entry)

        report.sendable.sort(key=lambda d: sort_key_for_send(d.cookie))
        report.blocked.sort(key=lambda d: (sort_key_for_send(d.cookie), d.decision.code))
        report.audit = send_audit_notes(ctx)
        return report

    def _send_decision(
        self, cookie: Cookie, ctx: RequestContext, barrier: int | None
    ) -> tuple[Decision, str]:
        policy = self.policy
        items: list[tuple[str, Decision]] = [
            ("expiry", check_expiry(cookie, ctx.at)),
            (
                "secure_transport",
                check_secure_transport(cookie, ctx)
                if policy.enforce_secure_transport
                else allow("policy_off", "策略关闭了 Secure 连接约束"),
            ),
            ("domain_scope", check_domain_scope(cookie, ctx)),
            ("path_scope", check_path_scope(cookie, ctx)),
            ("partition", check_partition(cookie, ctx)),
            ("samesite_token", check_samesite_token(cookie)),
            ("http_only_script", check_http_only_script(cookie, ctx.via_script)),
            ("redirect_chain_barrier", check_chain_barrier(cookie, ctx, barrier)),
        ]
        failure = first_failure(*items)
        if failure:
            return failure[1], failure[0]
        same_site = check_samesite(
            cookie,
            ctx,
            chain_restricted=barrier is not None and ctx.hop_index >= barrier,
            enforce=policy.enforce_samesite,
        )
        return same_site, "samesite"

    # -- driver ------------------------------------------------------------
    def run(self) -> Report:
        self.apply_seed_sets()
        notes: list[str] = []
        for hops in self.ordered_chains():
            barrier, chain_notes = self.derive_chain_barrier(hops, self.policy)
            for req in hops:
                report = self.evaluate_request(req, barrier)
                report.chain_notes = list(chain_notes)
                for directive in req.sets:
                    self.apply_set(directive)
                report.jar_after = [c.key_dict for c in self.store.all()]
                self.requests.append(report)
            if barrier is not None:
                notes.append(
                    f"链 {hops[0].ctx.chain_id}：自第 {barrier} 跳起进入受限状态"
                    f"（策略 {self.policy.redirect_strictness}）"
                )
        return Report(
            doc=self.doc,
            mutations=self.mutations,
            requests=self.requests,
            notes=notes,
        )


def sort_key_for_send(cookie: Cookie) -> tuple[int, int]:
    """RFC 6265 5.4 step 2: longer paths first, then earliest creation."""
    return (-len(cookie.path), cookie.creation)


def send_audit_notes(ctx: RequestContext) -> list[str]:
    """Non-blocking observations that belong in the audit trail."""
    notes = []
    if ctx.via_script:
        notes.append("该请求由脚本发起：HttpOnly 项不可被脚本读取")
    if ctx.arrived_cross_site:
        notes.append(
            f"本跳由 {ctx.arrived_from_site} 重定向而来，属于跨站到达"
        )
    return notes
