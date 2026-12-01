"""Human-readable rendering of a :class:`Report`.

The text output is laid out per request: the sendable cookies in transmission
order, then every stored cookie that was blocked together with the reason it
was blocked and the rule that decided it.
"""

from __future__ import annotations

from .engine import Report
from .policy import REASON_TEXT


def _flag(value: bool) -> str:
    return "是" if value else "否"


def _same_site(attribute: str) -> str:
    return {"strict": "Strict", "lax": "Lax", "none": "None"}.get(attribute, attribute)


def _cookie_line(entry) -> str:
    c = entry.cookie
    attrs = [
        "host-only" if c.host_only else f"Domain={c.domain}",
        f"Path={c.path}",
    ]
    if c.secure:
        attrs.append("Secure")
    if c.http_only:
        attrs.append("HttpOnly")
    attrs.append(f"SameSite={_same_site(c.same_site)}")
    if c.partition:
        attrs.append(f"Partitioned({c.partition})")
    return f"{c.name}={c.value}  [{', '.join(attrs)}]"


def render_mutations(report: Report) -> list[str]:
    lines = ["== 落盘裁决（Set-Cookie / 删除） =="]
    if not report.mutations:
        lines.append("  （无 Cookie 变更）")
        return lines
    for i, outcome in enumerate(report.mutations, 1):
        status = {
            "stored": "写入",
            "replaced": "覆盖",
            "rejected": "拒绝",
            "deleted": "删除",
            "delete_miss": "删除未命中",
        }.get(outcome.status, outcome.status)
        lines.append(
            f"  [{i:>2}] {outcome.record_id} hop={outcome.hop_index} "
            f"{outcome.name}: {status}"
        )
        if outcome.detail:
            lines.append(f"       {outcome.detail}")
        if outcome.reason and outcome.status == "rejected":
            lines.append(f"       规则：{outcome.reason}")
        for note in outcome.notes:
            lines.append(f"       注：{note}")
    return lines


def render_request(index: int, req_report) -> list[str]:
    ctx = req_report.record.ctx
    lines = [
        f"-- 请求 {index}: {ctx.record_id}（链 {ctx.chain_id} 第 {ctx.hop_index} 跳） --",
        f"   {ctx.method} {ctx.url}"
        f"  站点={ctx.site}  顶层站点={ctx.top_level_site}"
        f"  {'跨站' if ctx.cross_site else '同站'}"
        f"  {'安全连接' if ctx.secure else '非安全连接'}",
    ]
    if req_report.chain_barrier is not None:
        lines.append(
            f"   跳转链受限：自第 {req_report.chain_barrier} 跳起生效"
        )
    if ctx.top_level_navigation:
        lines.append("   顶层导航：是")
    for note in req_report.audit:
        lines.append(f"   审计：{note}")

    lines.append(f"   可发送（{len(req_report.sendable)} 项，顺序即发送顺序）：")
    if req_report.sendable:
        for i, entry in enumerate(req_report.sendable, 1):
            lines.append(f"     {i}. {_cookie_line(entry)}")
        lines.append(f"   Cookie 头：{req_report.cookie_header}")
    else:
        lines.append("     （无）")

    lines.append(f"   被阻止（{len(req_report.blocked)} 项）：")
    if req_report.blocked:
        for entry in req_report.blocked:
            lines.append(f"     - {_cookie_line(entry)}")
            lines.append(
                f"       原因：{REASON_TEXT.get(entry.decision.code, entry.decision.code)}"
                f"（规则 {entry.rule} / 代码 {entry.decision.code}）"
            )
            if entry.decision.detail:
                lines.append(f"       细节：{entry.decision.detail}")
    else:
        lines.append("     （无）")
    return lines


def render(report: Report) -> str:
    doc = report.doc
    lines: list[str] = [
        f"Cookie 作用域决策对照：{doc.doc_id}",
        "",
        "== 策略 ==",
    ]
    for key, value in doc.policy.to_dict().items():
        lines.append(f"  {key} = {value}")
    lines.append(
        f"  用量：Cookie 变更 {doc.cookie_change_count()}/10，"
        f"请求 {len(doc.requests)}/8，单链至多 4 跳"
    )
    lines.append("")

    lines.extend(render_mutations(report))
    lines.append("")

    lines.append("== 发送裁决（逐请求） ==")
    if not report.requests:
        lines.append("  （无请求）")
    for index, req_report in enumerate(report.requests, 1):
        lines.extend(render_request(index, req_report))
        lines.append("")

    if report.notes:
        lines.append("== 说明 ==")
        for note in report.notes:
            lines.append(f"  - {note}")
    return "\n".join(lines).rstrip() + "\n"
