# URLFinder-rs 开发路线图（ROADMAP）

> 对标基线：[pingc0y/URLFinder](https://github.com/pingc0y/URLFinder)（沿用 Python 时代的 CLI / 配置语义，主干已用 Go 重写并在 2026.6 加固）。
> 目标：**功能对齐上游，并在准确率、规则、工程化上超越上游。**

## 已确认的决策

| 事项 | 决定 |
|---|---|
| 人力 | 1 人全职 |
| 配置兼容 | 与上游 `config.yaml` 键名完全兼容（`jsFind` / `urlFind` / `infoFind` / `jsFiler` / `urlFiler` / `risks` / `jsFuzzPath` / `urlSteps` / `jsSteps` / `max` / `thread` / `timeout` / `proxy` / `headers`，并兼容旧键 `infoFiler`） |
| P5 高阶能力 | 纳入本期（`ast` / `browser` 以可选 feature 提供，不影响默认构建） |

## 版本线

| 版本 | 目标 |
|---|---|
| v0.1.1 | 止血：URL 拼接、规则预编译、HTML 转义、并发、依赖治理、CI |
| v0.2.0 | **功能对齐上游**：递归调度、JS 深入、`-m 3` 安全深入、状态码验证、`-z` Fuzz、`-ff`、输出格式 |
| v0.3.0 | 超越 · 准确率与规则：DOM 解析、JS 启发式、SourceMap、扩展敏感规则、端点归一化、子域名分组（主域按公共后缀列表）、被动源 |
| v0.4.0 | 超越 · 工程与体验：更多参数、Ctrl+C 保存、HTML 报告 v2、补全、基准、模糊测试 |
| v0.5.0 | 高阶可选能力：`ast`（oxc 语法树提取）、`browser`（无头渲染 SPA） |
| v1.0.0 | 发布：跨平台产物（Makefile / PowerShell / bat 打包）、文档 |

## 阶段计划

假设：1 人全职，人天为净开发时间（含单测）。W1 = 2026-12-07。

| 阶段 | 周次 | 主要工作 | 验收 | 人天 |
|---|---|---|---|---|
| **P0 止血与地基** | W1 | 重写 URL 规范化；规则预编译和去重；修 HTML 转义；目标并发处理；解耦 `Crawler::new`；升级依赖；建 CI；补单测；修 README | 输出 URL 全部合法，CI 通过 | 5–6 |
| **P1 核心对齐** | W2–W3 | 调度器（BFS、`urlSteps`/`jsSteps`、`max`、去重）；真正抓取并解析 JS；`-m 3` 改为危险路由拦截；协议自动识别；`<base>`、字符集、响应体上限；配置兼容上游、校验、自动生成；`-d` 过滤和分组 | JS 深入提取可用 | 9 |
| **P2 验证 / Fuzz / 输出** | W4–W5 | 状态码验证和进度；`-s`、排序、着色；`-ff`；`-o` 语义；csv/json/html/txt；`-z 1/2/3`；JS 爆破；与上游差分脚本 | **v0.2.0** | 9 |
| **P3 超越：准确率与规则** | W6–W7 | DOM 解析；JS 启发式；SourceMap；分类敏感规则包；端点归一化；子域名分组；Wayback 被动源 | **v0.3.0** | 10 |
| **P4 超越：工程与体验** | W8–W9 | `-H`、`--retry`、`--verify-tls`、`--host-concurrency`、stdin、`-v`；Ctrl+C 保存；HTML 报告 v2；shell 补全；基准调优；模糊测试 | **v0.4.0** | 9 |
| **P5 高阶可选能力** | W10–W11 | `ast`（oxc）；`browser`（无头渲染） | v0.5.0 | 10 |
| **P6 发布** | W12 | Windows/Linux/macOS 双架构、musl 静态；打包脚本（Makefile / PowerShell / bat，不做 Docker）；文档；更新提示（opt-in） | **v1.0.0** | 4 |

- 合计约 56 人天（含 15% 缓冲约 64 人天），12–13 周；关键路径 P0 → P1 → P2 → P3 → P4 → P6，P5 不阻塞 v0.4。
- 规则包热更新原在 P5，顺延到 v1.0 之后：它需要规则源、签名校验和失效策略，是一个独立的功能面；在此之前规则仍由配置文件和上游兼容的 `config.yaml` 提供。
- 里程碑（按 12/07 开工估算）：v0.2.0 ≈ 2027-01-08，v0.3.0 ≈ 01-22，v0.4.0 ≈ 02-05，v1.0.0 ≈ 03-05（跨春节，后段顺延约 1 周）。

## 进度

| 阶段 | 状态 | 说明 |
|---|---|---|
| P0 止血与地基 | 完成 | 随 v0.2.0 一起提交 |
| P1 核心对齐 | 完成 | 随 v0.2.0 一起提交 |
| P2 验证 / Fuzz / 输出 | 完成 · v0.2.0 | `97f04f3`；与上游的差分测试 `e5b9b8b`（`tests/upstream_diff.rs`） |
| P3 超越：准确率与规则 | 完成 · v0.3.0 | 敏感信息规则包 `f2547cc`、`--passive` `c7df612`、`--unique` `7977843`、主域按公共后缀列表 + Domain 段子域名分组 `1079aa6` |
| P4 超越：工程与体验 | 完成 · v0.4.0 | 已随 v0.2.0 提前完成：`-H`、`--retry`、`--verify-tls`、`--host-concurrency`、stdin、`-v`、shell 补全。本期：基准 `tests/benchmark.rs` `2dc945e`（结果见「验收标准」）；HTML 报告 v2 `687a7c0`（筛选、复制、折叠、深色模式，Domain 表按主域合并单元格）；无依赖的模糊测试 `tests/fuzz.rs` `8bc144a`；性能——启发式正则预编译 `34253c9`、`-o` 单写盘线程 `5cbcfa1`；退出修复 `5cbcfa1`——先关运行时再退出（消除 6.7% 的退出崩溃）、收尾期间持有 Ctrl+C 监听者（连按两次退出码仍是 130）、`-f` 每个目标独立的连接池（收尾从 ~160 ms 降到 ~16 ms，上千目标不再挂上万个套接字）；连接健壮性 `5dbde41`——本机端口耗尽（`os error 10048`）的连接自动重试，各阶段失败的请求数始终可见；文档 `ceeec9e` |
| P5 高阶可选能力 | 完成 · v0.5.0 | `ast` 完成 `fcec6f6`：oxc 0.75（精确锁定版本，子节点表由脚本生成），解析前无递归地估算栈深度，解析在独立线程上；读出字符串拼接、模板字符串、`join`、常量与常量对象属性里的引用，含 HTML 内联 `<script>`。`browser` 完成 `df7df0d`：chromiumoxide 0.9（精确锁定版本，不带 `fetcher`，不下载浏览器），一次运行一个浏览器、每个页面独立的上下文、最多 4 页同时渲染；读渲染后的 DOM 并入结果，页面发出的请求连同实际状态码与正文长度记入结果（`-s` 不再重复请求）；本机没有浏览器时启动即报错退出，`--no-extra-rules` 下不可用。默认构建不变（`d047977` 升到 0.5.0）。`960fae7`：未 `close` 就丢弃的浏览器由 `Drop` 结束进程后再删 profile（此前会留下目录）。规则包热更新顺延到 v1.0 之后 |
| P6 发布 | 进行中 | 打包脚本 `7d30db6`（不做 Docker）：`Makefile`（Linux / macOS / 装了 make 的 Windows，产出 tar.gz）与 `scripts\build.bat` → `build.ps1`（Windows，产出 zip），一条命令完成检查、构建、打包与 `SHA256SUMS`；包内是二进制、`README.md`、`LICENSE` 和默认 `config.yaml`。实测 Windows x86_64 与 Ubuntu 24.04 x86_64。更新提示 `0ad7fd6`：`--check-update`（默认不联网）启动时向 GitHub 查询最新版本，只在 stderr 提示，不改 stdout、`-o` 的文件和退出码；请求经 `-x` 代理，不带目标的 Cookie 和请求头，校验证书；`URLFINDER_UPDATE_URL` 可换查询地址。发布工作流 `4bd40c3`：`.github/workflows/release.yml`，推送 `v*` 标签（或手动触发）后在 6 个目标上各跑一遍 `make dist` / `scripts\build.bat -Dist`（Linux x86_64 / aarch64 的 musl 静态版、macOS 两种架构、Windows 两种架构），产物与合成的 `SHA256SUMS` 挂到 Release。未实测：工作流本身，以及 musl、macOS、Windows ARM64 产物（本机没有这些环境，脚本和工作流已覆盖）。待做：在 GitHub 上跑一次工作流（先手动触发）后发布 v1.0.0 |

## 目标架构

```
src/
├── lib.rs / main.rs / cli.rs / banner.rs
├── config.rs          # 上游兼容的 YAML 配置 + 启动校验 + 默认配置生成
├── rules.rs           # 规则一次性编译；不兼容语法自动降级 fancy-regex
├── urlx.rs            # URL 拼接、规范化、去重键、可注册域名（公共后缀列表）、端点归一化
├── net.rs             # reqwest 0.13（rustls）：抓取、限速、重试、响应体上限、字符集
├── model.rs           # Link / InfoFinding / TargetResult
├── extract/           # regex（上游兼容）· dom · js 启发式 · sourcemap · 扩展规则 · ast（oxc，可选 feature）
├── crawler.rs         # BFS 调度：urlSteps / jsSteps / max / risks / -d
├── verify.rs          # 状态码 / 标题 / 长度 / 302 验证
├── fuzz.rs            # -z 1/2/3 目录 Fuzz、jsFuzzPath 爆破
├── passive.rs         # Wayback CDX（--passive）
├── browser.rs         # 无头浏览器（--browser，可选 feature）：渲染页面、收集页面发出的请求
├── update.rs          # 更新提示（--check-update，opt-in）：向 GitHub 查询最新版本，只在 stderr 提示
├── runner.rs          # 串起 抓取 → 验证 → Fuzz → 输出
└── output/            # console · csv/json/txt · html 报告
```

## 验收标准

- **URL 合法性**：提取结果 100% 能被 `url::Url` 解析。
- **召回**：对离线夹具（SPA、GBK、sourcemap、带端口、相对路径），上游输出的 URL 至少 98% 出现在本项目结果中。—— 由 `tests/upstream_diff.rs` 差分测试保证：2026-12-07 实测 100%（328/328，上游自身的无效链接除外），`--no-extra-rules` 下与上游一致，`-s` 验证的状态码与大小一致。
- **稳定性**：Ctrl+C 后结果文件可读；恶意输入不 panic。—— 2026-12-07 实测：最终代码 170 次运行（`-m 1`、`-s all -m 2`、带 `-o`）退出码全部为 0，加上同一退出路径此前的 270 次；修复前约 6.7% 在退出时崩溃。Ctrl+C 36 次（单按、45 ms 内连按 10 次、连按两次、带 / 不带 `-o`）全部退出 130，带 `-o` 的结果文件照常写出。100 个目标连续运行 88 次（含探针在旁强制制造 TIME_WAIT 的 14 次）结果全部完整——修复前约 1/7 的慢运行会静默丢掉整个目标（本机端口耗尽）。
- **性能目标**（原定 P2 末用基准校准）：100 目标批量耗时不超过上游的 1/3，峰值内存低于 500 MB。—— 2026-12-07 由 `tests/benchmark.rs` 校准（100 个本地 mock 站点，每种配置 5 次取最快，release 构建）：`-m 1 -f` 302 ms 对上游 994 ms（0.30）；`-m 1 -ff` 130 / 759 ms（0.17）；`-s all -m 2 -f` 2.9 s / 105.2 s（0.03）；`-s all -m 2 -ff` 0.83 / 7.5 s（0.11）；`--no-extra-rules -s all -m 2 -f` 2.9 / 106.0 s（0.03）；`--no-extra-rules -s all -m 2 -ff` 0.93 / 7.3 s（0.13）。峰值内存最高 143 MB，`-m 1` 时 37–60 MB。
- **可选能力不改变默认构建**：不开 feature 时的依赖、测试和结果集与之前相同；`--no-extra-rules` 下与上游一致（由差分测试保证）。—— 2026-12-08 实测（三种配置的 fmt、clippy `-D warnings`、test、doc 都通过）：默认 lib 140 + 二进制 24 + cli 16 + fuzz 5 + 差分 2 + doctest 1；`ast` lib 168；`browser` lib 146 + `tests/browser.rs` 4（真实启动本机 Chrome，没有浏览器时跳过）；`ast,browser` lib 174，其余相同。渲染用本地单页应用夹具校准：服务端只给空壳，渲染后的 DOM 给出 `/users/42` 与脚本设置的标题；页面发出的 `/api/users` 200、`/api/missing` 404、`load` 之后 300 ms 才加载的 `/static/lazy.js` 200、它再发出的 `/from-lazy` 404 全部记录，Size 为解码后的正文长度（与普通抓取一致）；debug 构建下单页约 3.5 s（启动 + 2 s 等待），运行后没有残留的浏览器进程和 profile 目录。
- **发布包**：一条命令完成检查、构建、打包，压缩包解开后直接可用。—— 2026-12-08 实测：Windows `scripts\build.bat -Check -Dist`（fmt、clippy、全部测试、release 2 分 50 秒；`urlfinder-rs-0.5.0-windows-x86_64.zip` 5.9 MB，二进制 16.9 MB，条目名用 `/`）；Ubuntu 24.04 `make dist`（`urlfinder-rs-0.5.0-linux-x86_64.tar.gz` 5.8 MB，二进制 15.8 MB，`sha256sum -c` 通过，包内的 `config.yaml` 可被 `-i` 加载）。两种压缩包的内容相同：二进制、`README.md`、`LICENSE`、默认 `config.yaml`。GitHub Actions 工作流 `4bd40c3`（`.github/workflows/release.yml`）在 6 个目标上复用这两个脚本，未实测。
- **更新提示（opt-in）不干扰结果**：不带 `--check-update` 不发请求；带上后只多几行 stderr，stdout、`-o` 的文件和退出码与不带时相同。—— 2026-12-08 实测（`tests/cli.rs`，本地 mock 的更新接口）：不带时 0 次请求；带时先输出 `新版本可用: v999.0.0 (当前 0.5.0)` 和 `下载: <地址>`，stdout 与不带时逐字节相同；已是最新、HTTP 403 / 500、非版本号、非发布信息、连接失败、报告写不出的运行各提示一行，退出码不变；`-i` 写出配置和参数错误时不发请求；发给更新接口的请求带 `user-agent: urlfinder-rs/0.5.0`，不带目标的 Cookie 和 `-H`。真实的 GitHub API：仓库还没有 Release 时提示 `HTTP 404 (没有发布版本)`，首次发布 `v*` 标签后生效。四种配置（默认、`ast`、`browser`、`ast,browser`）的 fmt、clippy `-D warnings`、test、doc 都通过：lib 149 / 177 / 155 / 183，二进制 24、cli 17、fuzz 5、差分 2、doctest 2。

## 风险与对策

| 风险 | 对策 |
|---|---|
| 升级 reqwest / rustls 带来代理、Cookie 回归 | mock 服务 + 本地代理夹具覆盖 |
| oxc 体积大、API 变动 | feature-gated（默认构建不含）；版本精确锁定（`=x.y.z`），子节点表由脚本生成；解析前有栈深度估算，解析在独立线程上；启发式提取器作为兜底 |
| 高召回与误报的取舍 | 默认保持高召回；`--unique` 与 `-s` 过滤 |
| 并发对目标站点压力 | 每主机并发上限 `--host-concurrency` |
| 范围蔓延 | 以里程碑为准入，P5 不阻塞主线 |
