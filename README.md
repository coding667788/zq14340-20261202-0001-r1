# 浏览器安全 Cookie 的作用域决策对照

一个离线的 Cookie 防护评审工具。它读取人工给定的结构化文档（响应、后续导航、
请求元数据），逐条裁决 **落盘** 与 **发送**，并给每个请求列出**有序的可发送项**和
**每一项的阻止原因**。

不运行浏览器，不发起任何网络请求，不查 DNS。站点归属与域父子关系全部来自输入文档。
Cookie 只应使用带名字和非敏感代号的合成值（如 `v-host`、`v-domain`），不要放入真实凭据。

## 快速开始

```powershell
# 人类可读报告
python -m cookiejar_review fixtures/main-scope-matrix.json

# 同时输出机器可读结果
python -m cookiejar_review fixtures/main-scope-matrix.json --json report.json

# 作为回归门禁：只要有任何 Cookie 被阻止就以 1 退出
python -m cookiejar_review fixtures/main-scope-matrix.json --check

# 测试
python -m unittest discover -s tests -t .
```

退出码：`0` 正常；`1` 配合 `--check` 使用且存在阻止项；`2` 输入文档不合法。

## 输入文档

```jsonc
{
  "id": "main-scope-matrix",
  "public_suffixes": ["com", "test"],          // 决定 Domain 能否落到某个标签上
  "domain_parents": {                          // 可选：显式覆盖父域推导
    "app.example.com": "example.com",
    "example.com": "com",
    "com": null
  },
  "sites": [                                   // 站点归属，替代 DNS 查询
    {"site": "example", "registrable_domain": "example.com"}
  ],
  "policy": {                                  // 全部可选，见「策略」
    "redirect_strictness": "cross_site_and_method",
    "unspecified_samesite": "browser"
  },
  "sets": [                                    // 回放开始前就存在的响应
    {
      "record_id": "seed-hostonly-sid",
      "url": "https://app.example.com/app/login",
      "method": "GET",
      "at": 100,
      "cookies": [
        {"name": "sid", "value": "v-host", "path": "/app",
         "secure": true, "http_only": true, "same_site": "lax"}
      ]
    }
  ],
  "requests": [                                // 导航链，每条一个 hop
    {
      "record_id": "nav-app-0",
      "chain_id": "nav-app",
      "hop": 0,
      "url": "https://app.example.com/app/settings/index",
      "method": "GET",
      "site": "example",                       // 可省略，由 url + sites 推导
      "top_level_site": "example",             // 缺省等于 site
      "top_level_navigation": true,
      "at": 200,
      "cookies": [                             // 该 hop 响应里的 Set-Cookie / 删除
        {"name": "prefs", "delete": true, "path": "/app/settings"}
      ],
      "redirect": {"status": 302, "to": "http://app.example.com/app/settings/next"}
    }
  ]
}
```

### Cookie 字段

| 字段 | 说明 |
| --- | --- |
| `name`, `value` | 必填；值为合成代号 |
| `domain` | 省略 = 宿主专用（host-only）；给出则必须是被请求主机的祖先域 |
| `path` | 省略 = 该响应 URL 的 RFC 6265 默认路径 |
| `secure`, `http_only` | 布尔 |
| `same_site` | `strict` / `lax` / `none`；省略时按 `unspecified_samesite` 解析 |
| `partitioned`, `partition` | 分区项；`partition` 缺省取该响应的顶层站点 |
| `max_age`, `expires` | 过期；`max_age` 优先于 `expires` |
| `delete` | `true` 表示删除指令，按 `(name, domain, path, partition)` 存储键定位 |

### 请求字段

| 字段 | 说明 |
| --- | --- |
| `record_id`, `chain_id`, `hop` | 请求标识；`hop` 在链内连续递增 |
| `url` | 必填绝对地址；`https` 即安全连接 |
| `method` | 默认 `GET` |
| `site`, `top_level_site` | 省略时分别由 `url` + `sites` 推导、等于 `site` |
| `top_level_navigation` | 是否顶层导航，决定 Lax 的例外资格 |
| `via_script` | 由脚本发起；此时 HttpOnly 项对脚本不可见 |
| `arrived_from_site` | 由哪一跳重定向而来（省略则由上一跳推导） |
| `chain_barrier` | 显式指定链受限起始 hop，覆盖策略推导 |
| `at` | 虚拟时钟，用于过期判断；整数 |
| `cookies` | 该响应携带的 Set-Cookie / 删除指令 |
| `redirect` | `{"status", "to", "method", "allowed"}` |

### 约束

- 至多 **10** 条 Cookie 变更（`sets` + 各 hop 的 `cookies` 合计）
- 至多 **8** 个请求
- 每条链至多 **4** 跳，`hop` 编号必须从首个值起连续

违反任一项都会一次性列出全部问题并以退出码 2 结束。

## 策略（`policy`）

| 键 | 取值 | 默认 | 含义 |
| --- | --- | --- | --- |
| `redirect_strictness` | `none` / `cross_site` / `cross_site_and_method` | `cross_site_and_method` | 跳转链中途跨站或方法改变后，后续 hop 失去顶层导航资格 |
| `unspecified_samesite` | `browser` / `none` | `browser` | 未声明 SameSite 时按 Lax 还是按 None 处理 |
| `enforce_samesite` | 布尔 | `true` | 是否执行 SameSite 发送约束 |
| `enforce_secure_transport` | 布尔 | `true` | 是否执行 Secure 连接约束 |
| `reject_secure_set_over_http` | 布尔 | `true` | 明文响应中的 Secure Cookie 是否拒收 |
| `ignore_set_on_unsafe_method` | 布尔 | `true` | 非 GET/HEAD 响应中的 Set-Cookie 是否忽略 |

任何 hop 上显式写 `chain_barrier: N` 会**覆盖**推导结果——“遵守输入给定的严格策略”。

## 判定规则

落盘与发送分别裁决，规则各自独立成函数（`cookiejar_review/checks.py`），报告里每条
阻止原因都会点名是哪条规则。

### 落盘（Set-Cookie）

- `check_set_origin`：非 GET/HEAD 响应里的 Set-Cookie 忽略
- `check_domain_attribute`：`Domain` 必须是被请求主机的祖先域，否则拒绝（禁止放宽到兄弟主机）
- `check_public_suffix`：`Domain` 不得是公共后缀
- `check_secure_prefix` / `check_host_prefix` / `check_host_prefix_path`：`__Secure-`、`__Host-` 前缀约束
- `check_partitioned_requires_secure`：分区项必须 Secure
- `check_samesite_none_requires_secure`：`SameSite=None` 必须同时声明 `Secure`
- `check_secure_set_origin`：明文响应不能写入 Secure Cookie
- `check_max_age_precedence`：`Max-Age` 优先于 `Expires`（提示而非拒绝）
- 过期时间不晚于写入时刻 → 按 RFC 6265 立即删除该存储键

### 发送（每个 hop）

按存储键/作用域逐项检查；**先失败者即阻止原因**：

1. `check_expiry`：已过期
2. `check_secure_transport`：`Secure` 项不得经非安全连接（只约束连接）
3. `check_domain_scope`：宿主专用项只能回原主机；域项必须 domain-match
4. `check_path_scope`：Path 按**目录边界**比较（`/apple` 不匹配 `/app`）
5. `check_partition`：分区项只在原顶层站点分区内可见
6. `check_samesite_token`：SameSite 取值必须可解析
7. `check_chain_barrier`：受限跳转链里只放行 `SameSite=None`
8. `check_samesite`：**约束实际导航**——仅跨站时生效；Strict 一律阻止，
   Lax 只在“未被限制的顶层 GET 导航”放行，None 始终放行

同站请求不受 SameSite 约束；这与 Secure 只约束连接是两条独立的规则。

### 删除

删除必须命中 `(name, domain, path, partition)` 组成的存储键。未命中时报告
`delete_miss`，并列出**同名但键不同**的候选项——它们不会被删。因此“删除较窄路径”
不会误伤更宽路径上的同名 Cookie。

### 发送顺序

按 RFC 6265 5.4：`Path` 更长者优先，其次创建时间更早者优先。报告里的顺序即
`Cookie` 头的拼接顺序。

## 代码结构

| 文件 | 职责 |
| --- | --- |
| `rules.py` | 纯作用域规则（path/domain 匹配、公共后缀、默认路径） |
| `checks.py` | 独立检查函数，每个返回 `Decision`；不读 jar、不互调 |
| `context.py` | 请求上下文 `RequestContext` |
| `cookies.py` | Cookie 记录、以存储键为键的 `CookieStore` |
| `model.py` | 输入解析与校验 |
| `engine.py` | 确定性回放：先落盘、后发送 |
| `report.py` | 人类可读报告 |
| `cli.py` | 命令行入口 |

## 测试覆盖的关键场景

- 二级域同名：`app.example.com` 与 `shop.example.com` 各自 `sid` 互不可见，域 Cookie 两者可见
- 跨站重定向后返回：链中途跨站后，返回 hop 丢掉 Lax，仅 None 仍可发送
- 方法改变：严格策略下 POST→303→GET 也会触发链限制
- 删除较窄路径：`/app/settings` 删除后 `/app` 上的同名项仍在
- 顶层站点切换：分区项在原分区可见，切换顶层站点后不可见
- 落盘 ≠ 发送：Secure 项能落盘、但明文连接不发送；`SameSite=None` 无 Secure 干脆落不了盘
