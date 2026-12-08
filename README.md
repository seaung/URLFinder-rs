# URLFinder-rs

[pingc0y/URLFinder](https://github.com/pingc0y/URLFinder) 的 Rust 实现：抓取页面与 JS，提取其中的链接、脚本、域名和敏感信息（手机号、邮箱、身份证、JWT、云密钥、硬编码凭据、内网地址等）。

命令行参数与 `config.yaml` 和上游保持兼容，可以直接替换；在此之上补齐了上游正则抓不到的内容（DOM 属性、ES 模块 / `fetch` / 模板字符串、source map），并把输出流、退出码和并发控制做扎实。

> 仅用于已获得授权的安全测试与信息收集。

## 功能特点

- **与上游兼容**：同样的 `-u / -f / -ff / -m / -s / -z / -d / -o ...` 参数（含 `-max`、`-time`、`-u=value` 等写法），同样的 `config.yaml` 键名；上游的规则逐条保留，扩展规则排在它们之后。
- **抓取**：`-m 1` 只看入口页；`-m 2` 沿链接与脚本递归（`urlSteps` / `jsSteps` 可配）；`-m 3` 在此基础上不请求 `delete` / `remove` 等危险路由。支持 `<base href>`、重定向后按最终 URL 解析、GBK 等字符集、响应体上限。
- **提取**：上游正则 + DOM 解析（未加引号的属性、HTML 实体、`iframe` / `form` / `srcset` / `meta refresh` / 内联 CSS）+ JS 启发式（`import` / `require` / `fetch` / `url:` 键 / 模板字符串）+ source map（`sourcesContent` 里的原始源码）；可选 feature `ast` 再加上 JS / TS 语法树提取（字符串拼接、模板字符串、常量）。
- **敏感信息规则包**：在上游 5 类之后追加规则——不带引号的手机号 / 邮箱 / JWT，以及新分类 `AccessKey`（AWS / 阿里云 / 腾讯云）、`ApiKey`（Google / GitHub / GitLab / Slack / Stripe / OpenAI ...）、`PrivateKey`（PEM 头）、`Credential`（`password: "admin123"`、`.env` 里的赋值、硬编码的 `Authorization`、带账号密码的连接串）、`PrivateIp`（`10.x` / `172.16-31.x` / `192.168.x` / `169.254.x`）。`--no-extra-rules` 一次性关掉全部扩展，结果集与上游一致（只少掉上游的无效链接，见「与上游的差异」）。
- **验证与 Fuzz**：`-s` 验证状态码、大小、标题和 302 跳转；`-z 1/2/3` 做目录递减 / 两级 / 三级组合 Fuzz；`jsFuzzPath` 探测脚本目录。
- **被动收集**：`--passive` 向 Wayback Machine（或 `--cdx` 指定的自建 CDX）查询目标存档过的 URL，去重后并入结果，和抓到的链接一起验证、导出。
- **无头浏览器渲染**：可选 feature `browser`，`--browser` 用本机安装的 Chrome / Edge / Chromium 渲染 SPA 页面——读脚本跑完后的 DOM，并记下页面发出的请求（XHR / fetch、动态加载的脚本）及其实际状态码。
- **端点去重**：`--unique` 把只有锚点、追踪参数或参数顺序不同的 URL 合并为一个端点，`-s` 验证也随之少发请求。
- **域名归类**：主组 / Other 按公共后缀列表取可注册域名判断（`www.example.com.cn` → `example.com.cn`，不再像上游那样截成 `com.cn`），报告的 Domain 段把同一域名下的子域名和端口归为一组。
- **输出**：控制台报告（按状态着色）、`--urls-only` 纯列表、`-o` 导出 JSON / CSV / HTML / TXT。结果走 stdout，banner / 状态 / 进度走 stderr，重定向和管道不受干扰。
- **网络**：rustls（不依赖系统 OpenSSL）、HTTP/2、gzip / br / deflate、`-x` 代理、`-H` 自定义请求头、`--retry` 重试、`--host-concurrency` 单主机限速、`--max-body` 体积上限。
- **体验**：Ctrl+C 优雅停止并输出已有结果（连按两次立即结束，退出码始终是 130）、`--check-update` 启动时提示新版本（默认不联网）、`--completion` 生成 shell 补全、Windows 控制台直接显示中文、明确的退出码、收尾干净（见「开发」）。

## 安装

### 从源码编译

需要 Rust 1.85 或更新版本：

```bash
git clone https://github.com/seaung/URLFinder-rs.git
cd URLFinder-rs
cargo build --release
./target/release/urlfinder-rs -h
```

### 可选功能

默认构建只有正则、DOM 和启发式提取；语法树提取与无头浏览器渲染是可选 feature，不影响默认构建：

```bash
cargo build --release --features ast
cargo build --release --features browser
cargo build --release --features ast,browser
```

`ast`：用 oxc 解析 JavaScript / TypeScript（`.js` / `.mjs` / `.cjs` / `.ts` / `.tsx` / `.jsx`，以及 HTML 页面里的内联 `<script>`），读出正则和启发式无法看到完整值的引用——字符串拼接 `"/api/" + "users"`、模板字符串 `` `/api/${base}/users` ``、`[...].join()`、常量与常量对象属性（`fetch(cfg.api.list)`）。解析前先无递归地估算语法树的栈深度，嵌套过深的文本不交给解析器；解析在独立的大栈线程上进行；解析器放弃的文本（如 Flow）留给其他提取方式。结果只多不少：`--no-extra-rules` 下同样关闭。

`browser`：用本机已安装的 Chrome / Edge / Chromium 渲染页面，见「无头浏览器渲染（`--browser`）」。不带 `fetcher`：程序不会在运行时下载浏览器，找不到时给出 `--browser-path` 的提示。

### 打包

`Makefile`（Linux、macOS，以及装了 make 的 Windows：Git Bash / MSYS2）和 `scripts\build.bat`（Windows，内部调用 `scripts\build.ps1`）做同一件事：检查、构建，再打成带版本号的压缩包。两者都带 `--locked`。

```bash
make                # 本机的 release 二进制，开启全部可选 feature
make check          # fmt --check、clippy -D warnings、全部测试
make dist           # dist/urlfinder-rs-<版本>-<os>-<arch>.tar.gz 和 dist/SHA256SUMS
make dist TARGET=aarch64-unknown-linux-musl   # 交叉编译（先 rustup target add <triple>）
make dist FEATURES=none                       # 默认构建，不带可选 feature
make install        # 装到 ~/.local/bin
```

```powershell
scripts\build.bat                 # 同 make
scripts\build.bat -Check -Dist    # 同 make check 加 make dist，产出 dist\<名称>.zip
scripts\build.bat -Dist -Targets aarch64-pc-windows-msvc,x86_64-pc-windows-gnu
scripts\build.bat -Dist -Features none
```

压缩包（`urlfinder-rs-0.5.0-windows-x86_64.zip`、`urlfinder-rs-0.5.0-linux-x86_64.tar.gz`……）里是二进制、`README.md`、`LICENSE` 和默认的 `config.yaml`，解压后 `-i config.yaml` 直接可用。交叉编译时本机的二进制也会一起构建：`config.yaml` 由它写出，为别的平台构建的二进制在本机跑不起来。`CARGO_TARGET_DIR` 照常生效。`dist/SHA256SUMS` 覆盖 `dist/` 下的全部压缩包，用 `sha256sum -c SHA256SUMS` 校验。

GitHub Actions（`.github/workflows/release.yml`）用的是同一套脚本：推送 `v*` 标签（须与 `Cargo.toml` 的 `version` 一致，如 `v0.6.0`）后，6 个目标各在一台对应架构的机器上执行 `make dist TARGET=<triple>` 或 `scripts\build.bat -Dist -Targets <triple>`——Linux x86_64 / aarch64 的 musl 静态版、macOS x86_64 / aarch64、Windows x86_64 / aarch64——再把 6 个压缩包和一份合成的 `SHA256SUMS` 挂到该标签的 Release 上，并标记为最新版本（`--check-update` 读的就是它）。在 Actions 页面手动触发（`workflow_dispatch`）只产出各平台的压缩包作为构建产物，不发布。

### Shell 补全

```bash
urlfinder-rs --completion bash > ~/.local/share/bash-completion/completions/urlfinder-rs
urlfinder-rs --completion zsh  > "${fpath[1]}/_urlfinder-rs"
urlfinder-rs --completion fish > ~/.config/fish/completions/urlfinder-rs.fish
```

```powershell
urlfinder-rs --completion powershell > urlfinder-rs.ps1; . .\urlfinder-rs.ps1
```

## 快速开始

```bash
urlfinder-rs -u https://example.com                    # 抓取并打印
urlfinder-rs -u example.com -s all -m 3                # 自动探测协议, 验证全部状态码, 安全深入模式
urlfinder-rs -u https://example.com -s all -z 1        # 对 404 链接做目录 Fuzz
urlfinder-rs -u https://example.com -m 2 --urls-only   # 只要 URL 列表
urlfinder-rs -f targets.txt -s 200 -o out/             # 批量: 只保留 200, 导出到 out/<站点>/
echo https://example.com | urlfinder-rs -f -           # 从标准输入读取目标
urlfinder-rs -ff targets.txt -o all.json               # 多个目标合并成一份结果
urlfinder-rs -u https://example.com --passive -s all   # 并入 Wayback Machine 存档过的 URL, 一起验证
urlfinder-rs -u https://example.com --browser -s all   # 无头浏览器渲染: SPA 页面里由 JS 生成的链接, 以及页面发出的请求 (需要 browser feature)
```

## 命令行参数

| 参数 | 说明 |
|---|---|
| `-u, --url <URL>` | 目标 URL（不带协议时自动探测 http / https） |
| `-f, --file <FILE>` | 批量抓取：目标文件，每行一个，各自输出一份结果（`-` 读取标准输入） |
| `--ff <FILE>` | 批量抓取，但全部目标视为同一个 URL 的结果（只输出一份结果） |
| `-a, --user-agent <UA>` | 自定义 User-Agent |
| `-b, --base-url <URL>` | 自定义 BaseURL：页面内相对路径的补全前缀 |
| `-c, --cookie <COOKIE>` | Cookie |
| `-d, --domain <REGEX>` | 指定获取的域名，支持正则表达式（只输出匹配的链接） |
| `-i, --config [<FILE>]` | 加载 yaml 配置文件（不带值时为 `config.yaml`；文件不存在则创建默认配置后退出） |
| `-m, --mode <MODE>` | 抓取模式：`1` normal（默认）/ `2` thorough / `3` security，见下文 |
| `--max <N>` | 最大抓取链接数（默认 99999；未指定时取配置文件的 `max`） |
| `-o, --output <PATH>` | 结果导出：目录（csv/json/html/txt 到 `<目录>/<站点>/`）或完整文件名（`.json` / `.csv` / `.html` / `.htm` / `.txt`，只导出一种）；`.` 为当前目录 |
| `-s, --status <CODES>` | 显示指定状态码，`all` 为显示全部（多个状态码用 `,` 隔开） |
| `-t, --threads <N>` | 线程数（默认 50；未指定时取配置文件的 `thread`） |
| `--timeout <SECS>` | 超时时间，单位秒（默认 5；未指定时取配置文件的 `timeout`）；别名 `--time` |
| `-x, --proxy <PROXY>` | 代理，格式 `http://username:password@127.0.0.1:8809` |
| `-z, --fuzz <FUZZ>` | 对 404 链接进行 fuzz（只对主域名下的链接生效，需要与 `-s` 一起使用）：`1` 目录递减 / `2` 两级目录组合 / `3` 三级目录组合 |
| `-H, --header <NAME: VALUE>` | 附加请求头，可重复（同名时覆盖 `-a` / `-c` 与配置文件） |
| `--retry <N>` | 请求失败（超时 / 连接错误）后的重试次数，默认 0。本机临时没有可用端口的连接失败（Windows 的 `os error 10048`）不受它限制，总会自动重试，见「开发」 |
| `--verify-tls` | 校验 TLS 证书（默认不校验，与上游一致） |
| `--host-concurrency <N>` | 单个主机的并发请求上限（默认与 `-t` 相同） |
| `-v, --verbose` | 输出详细信息：配置来源、各阶段的请求数。有请求失败时，不带 `-v` 也会在 `Spider OK` / `Validate OK` / `Fuzz OK` 后面标出失败数 |
| `--urls-only` | 只输出 URL 列表（每行一个），便于交给其他工具 |
| `--no-color` / `--no-banner` / `--no-progress` | 关闭颜色 / banner / 进度条 |
| `--no-extra-rules` | 只用上游的规则提取：关闭 DOM 解析、启发式匹配、source map 扫描、语法树提取、浏览器渲染和敏感信息规则包，结果集与上游一致（由差分测试保证，只少掉上游的无效链接） |
| `--map-sources` | 把 source map 的 `sources` 列为链接 |
| `--browser` | 用无头浏览器渲染页面（需要 `browser` feature，默认构建里没有这个参数）：脚本跑完后读取 DOM，并记下页面发出的请求及其状态码，见下文 |
| `--browser-path <PATH>` | 浏览器可执行文件（配合 `--browser`；默认自动查找，也读环境变量 `CHROME`） |
| `--browser-wait <MS>` | 页面 `load` 之后继续等待的毫秒数（配合 `--browser`，默认 2000）：给页面脚本随后发出的请求（轮询、懒加载）留出时间 |
| `--passive` | 被动收集：查询 Wayback Machine 存档过的目标 URL 并并入结果，见下文 |
| `--cdx <URL>` | `--passive` 用的 CDX 接口地址，默认 `https://web.archive.org/cdx/search/cdx`，可换成自建 pywb |
| `--unique` | 同一端点只保留一条链接：去掉 `#锚点`、`utm_*` / `fbclid` / `gclid` 等追踪参数并排序其余参数后相同的 URL 视为同一端点，见下文 |
| `--max-body <MB>` | 响应体读取上限，单位 MB，默认 10 |
| `--check-update` | 启动时向 GitHub 查询有没有新版本并提示（默认关闭；请求经 `-x` 代理，不影响结果与退出码），见下文 |
| `--completion <SHELL>` | 生成 shell 自动补全脚本并退出（bash / zsh / fish / powershell / elvish） |
| `-h, --help` / `-V, --version` | 帮助 / 版本 |

上游的单横线长参数（`-ff`、`-max`、`-time`）以及 `-u=value`、`-help` 的写法都照常可用。

## 抓取模式

| 模式 | 行为 |
|---|---|
| `-m 1`（默认） | 只抓取入口页面，提取其中的链接与脚本 |
| `-m 2` | 沿页面链接深入 `urlSteps` 层、沿脚本 import 深入 `jsSteps` 层并解析脚本内容 |
| `-m 3` | 与 `-m 2` 相同，但包含 `risks`（`delete`、`remove`、`logout` ...）的路由只记录、不请求 |

`urlSteps` / `jsSteps` / `risks` 可以在配置文件里改。`--max` 达到上限时结果会标注 `达到 -max 上限`。

## 被动收集（`--passive`）

抓取结束后，向 CDX 接口查询目标主机存档过的 URL（`fl=original&collapse=urlkey`，每个主机最多 20000 条），并入结果后再走 `-s` 验证和 `-z` fuzz：

- 存档的 URL 和页面上找到的链接一视同仁：以 `.js` 结尾的归入脚本，其余归入 URL；同样过 `jsFiler` / `urlFiler` 黑名单（按路径匹配，所以 `example\.com` 不会误伤目标自己的绝对 URL）、`-d` 和 `-max`；抓取已经拿到的不再重复。报告里 `Source` 一栏为 `Wayback`。
- 目标是 `example.com` 或 `www.example.com` 时，两个名字都会查（同一个站点可能以任一名字存档）；子域名、IP 只查自己。
- 只查存档索引，不会去抓存档页面，也不会向目标多发请求（`-s` 验证除外）。接口不通或返回非 200 时只在 stderr 提示 `Passive 失败 (<主机>): ...`，不影响退出码；CDX 请求有独立的 60 秒超时。`-ff` 时每个目标的主机各查一次。
- 返回条数达到上限时提示 `可能有更多`，可以换自建 CDX（`--cdx http://127.0.0.1:8080/cdx`，pywb 等）或用 `-d` 缩小范围。

## 无头浏览器渲染（`--browser`）

需要 `browser` feature（`cargo build --release --features browser`）。单页应用的链接由 JS 生成，服务端返回的只是空壳，正则、DOM 和语法树都读不到；`--browser` 在普通抓取之后把每个 HTML 页面再放进无头浏览器里跑一遍：

- **读渲染后的 DOM**：页面 `load` 之后再等 `--browser-wait`（默认 2000 ms），读取脚本跑完后的 DOM，用同样的规则提取；标题取脚本设置的那个。
- **记下页面发出的请求**：XHR / fetch、脚本、样式、图片等，连同它们实际拿到的状态码和正文长度一起记入结果，`Source` 为页面地址，`-s` 验证时不再重复请求；没有响应的（被 CORS 拦下、超时）留给 `-s` 验证。页面自己加载的脚本归入 JS 列表，在 `-m 2` / `-m 3` 下照常解析。
- **浏览器**：一次运行只启动一个，自动查找本机安装的 Chrome / Edge / Chromium（环境变量 `CHROME` 也生效），或用 `--browser-path` 指定。每个页面在独立的浏览器上下文里渲染（不共享 cookie、存储），最多同时渲染 4 个页面；运行结束（包括 Ctrl+C）时浏览器随之关闭，临时 profile 目录一并删除。`-a`、`-x`（不带账号密码的）、`--verify-tls` 同样作用于浏览器。
- **注意**：渲染会执行页面的脚本，脚本发出的请求（包括 `-m 3` 下本工具自己不会请求的 `risks` 路由）不受本工具控制；`-m 3` 下这类路由仍只记录、不标状态码。渲染属于扩展功能，与 `--no-extra-rules` 互斥；没有安装浏览器时启动即报错退出（退出码 1），不会悄悄退回普通抓取。

页面渲染失败不影响结果：该页面以普通抓取的结果为准。

## 端点去重（`--unique`）

页面里的 `/api?b=2&a=1`、`/api?a=1&b=2`、`/x?utm_source=news`、`/page#top` 往往和 `/api?a=1&b=2`、`/x`、`/page` 是同一个接口。`--unique` 在抓取（和 `--passive`）之后、`-s` 验证之前，把这样的链接合并成一条，因此验证和 fuzz 的请求也随之减少：

- 视为同一端点：去掉 `utm_*`、`fbclid`、`gclid`、`_ga` 等追踪参数后，其余查询参数（含值）相同（忽略顺序）；`#锚点` 不算端点身份，哈希路由（`#/login`、`#!/login`）算。
- 保持分开：参数值不同、参数名大小写不同、协议不同（`http` / `https`）、末尾斜杠不同。
- 保留哪条：写得最短的那条（没有追踪参数和锚点的），并列时取先找到的；列表顺序不变。stderr 的 `Unique OK (N -> M, 合并 K)` 给出合并数量。

## 更新提示（`--check-update`）

默认不联网。加上 `--check-update` 后，启动时向 GitHub 查询一次最新版本，结果输出到 stderr，然后照常抓取：

```text
新版本可用: v0.6.0 (当前 0.5.0)
下载: https://github.com/seaung/URLFinder-rs/releases/tag/v0.6.0
```

- 已是最新：`已是最新版本 (0.5.0)`；查询失败（离线、限流、超时）：`检查更新失败: <原因>`，扫描不受影响。
- 只发一个请求（`GET https://api.github.com/repos/seaung/URLFinder-rs/releases/latest`，整个请求限时 3 秒），经 `-x` 代理；不带目标的 Cookie、`-a` / `-H` 请求头，并校验证书——它问的是 GitHub，不是目标。
- 不改变 stdout、`-o` 写出的文件和退出码，可以和任何参数一起用；不抓取的运行（`-i` 写出配置、参数错误、`--completion`）不发请求。
- 环境变量 `URLFINDER_UPDATE_URL` 可把查询地址换成镜像或自建接口（返回同样的 JSON：`tag_name` 必填，`html_url` 可选）。GitHub 对未认证的 API 请求按 IP 限流（每小时 60 次），触发时提示 `HTTP 403`，稍后再查即可。

## 输出

- **stdout 只有结果**：控制台报告、`--urls-only` 的 URL 列表，或 `-o` 写出的每个文件的 `NJS + MURL --> 路径`。`Target URL:`、`Spider OK`、`Start N Validate...`、进度条和 banner 都在 stderr，`urlfinder-rs -u example.com > out.txt` 得到的是干净的结果。
- **`-o`**：给目录时导出四种格式到 `<目录>/<站点>/<站点>.{json,csv,html,txt}`；给文件名时只导出那一种。JSON 的键与上游一致：`domain` / `fuzz` / `info` / `js` / `jsOther` / `url` / `urlOther`（`-d` 时没有 `*Other`）。`--urls-only` 优先于 `-o`。
- **`-f`** 每个目标一份结果，之间用一行 `----------------------------------------` 分隔；**`-ff`** 把所有目标合并成一份。
- **Domain 段按子域名分组**：主机按公共后缀列表下的可注册域名归类。一个域名下有多个主机时，先给一行 `域名 (数量)`，主机缩进列在下面；只有一个主机的域名和上游一样单独成行。`N Domain` 的计数仍是主机数。控制台和 txt 报告如此，html 报告的 Domains 表分 `Domain` / `Host` 两列（每个主机一行，同一域名的主机归在同一个 Domain 单元格下）；csv / json 保持上游的平铺列表。

  ```text
  4 Domain
  example.com (3)
      www.example.com
      api.example.com:8443
      example.com
  cdn.other.net
  ```

- **HTML 报告**：单文件，不加载任何外部资源。标题栏带筛选框（按 `/` 聚焦，`Esc` 清空）：输入即隐藏不匹配的行，各段计数变成 `匹配 / 总数`；每行的值旁有「复制」，卡片的标题栏可以折叠、也能「复制全部」；跟随系统的深色模式。禁用 JavaScript 时就是原来的静态表格——页面上唯一的脚本是编译进程序的常量，站点内容永远不会写进去。

- 管道被关闭（如 `| head`）时静默结束，不会因写入失败报错。

## 配置文件

`-i config.yaml` 加载配置；键名与上游 `config.yaml` 完全兼容。不带值时 `-i` 等于 `-i config.yaml`，文件不存在则生成一份默认配置并退出。

```yaml
proxy: ''            # 代理地址, -x 优先
timeout: 5           # 超时秒数
thread: 50           # 并发数
urlSteps: 1          # -m 2/3 时页面链接深入的层数
jsSteps: 3           # 脚本深入的层数
max: 99999           # 最多记录的链接数
headers:             # Cookie / User-Agent / Accept
jsFind: [...]        # 脚本链接正则
urlFind: [...]       # URL 正则
jsFiler: [...]       # 丢弃匹配的脚本引用
urlFiler: [...]      # 丢弃匹配的 URL
risks: [...]         # -m 3 不请求的路由
jsFuzzPath: [...]    # -s 阶段探测的脚本文件名 (login.js, app.js, ...)
infoFind:            # 敏感信息规则, 分类名可以自定义
  Phone: [...]
  Email: [...]
  IDcard: [...]
  Jwt: [...]
  Other: [...]
  AccessKey: [...]   # ↓ 以下 5 类为 URLFinder-rs 追加, 不需要可整类删除
  ApiKey: [...]
  PrivateKey: [...]
  Credential: [...]
  PrivateIp: [...]
```

- 正则写在单引号里：反斜杠不需要转义，单引号本身写成两个单引号；规则需包含捕获组，结果取第一个非空捕获组。
- 某个列表设为空 `[]` 即关闭对应功能；未知的键会被忽略并在 stderr 提示；不兼容 `regex` 引擎的语法（前瞻 / 后顾）自动改用 `fancy-regex` 执行。
- **优先级：命令行 > 配置文件 > 内置默认**（上游是配置文件覆盖命令行）。
- 没有配置文件时使用内置的默认配置，与 `-i` 生成的文件内容一致。
- **敏感信息规则包**：内置默认的 `infoFind` = 上游 5 类（规则原样在前）+ 追加的规则。`Phone` / `Email` / `Jwt` 的追加规则排在各自类别末尾（`-i` 生成的文件里有注释标记），5 个新分类排在上游分类之后，报告也按这个顺序输出。与上游一样，写了自己的 `infoFind` 就整体替换，没有新增配置键。追加的规则只用 Go / RE2 也支持的语法，可以直接拷回上游的 `config.yaml`。
- `--no-extra-rules` 按规则内容去掉追加的那些，所以不带 `-i`、带 `-i` 生成的文件、或在该文件上改过别的键，效果都一样；你自己写在同一分类下的规则会保留。

## 与上游的差异

除了新增的参数（`-H`、`--retry`、`--verify-tls`、`--host-concurrency`、`-v`、`--urls-only`、`--no-*`、`--map-sources`、`--passive` / `--cdx`、`--unique`、`--max-body`、`--completion`、`--check-update`、`-f -` 标准输入，以及 `browser` feature 下的 `--browser` / `--browser-path` / `--browser-wait`）和扩展的提取规则，还有这些有意的不同：

| 行为 | 上游 | 本项目 |
|---|---|---|
| 参数与配置冲突 | 配置文件覆盖命令行 | 命令行优先 |
| 输出流 | 全部在 stdout | 结果在 stdout，其余在 stderr |
| 未指定目标 / 参数错误 | 退出码 0 | 退出码 1，提示 `参数错误: ...` |
| Ctrl+C | 直接终止 | 停止请求并输出已有结果，退出码 130 |
| 报告排序 | 选择排序，相同状态码的顺序会变 | 稳定排序 |
| 主域分组 | URL 包含主域字符串即算；主域固定取最后两段（`www.example.com.cn` → `com.cn`，于是 `*.com.cn` 的外站链接都进了主组） | 按公共后缀列表取可注册域名（`example.com.cn`）判断，子域名归主组，同后缀的其它站点归 Other |
| Domain 段 | 每个主机一行 | 同一可注册域名下的主机归组显示（见「输出」）；csv / json 仍是平铺列表 |
| 控制台 URL 列宽 | 平均 URL 长度 + 10 | 与最长 URL 对齐（上限 100 字符） |
| 控制台 URL | 百分号解码后输出（`+` 会变空格） | 按请求时的样子输出，可直接复制 |
| 空的信息分类 | 打印 | 不打印 |
| 默认敏感信息规则 | 5 类，值须带引号 | 上游 5 类 + 规则包（不带引号的值、云密钥、凭据、内网地址），`--no-extra-rules` 退回 |
| 默认模式多找到的链接 | 正则漏掉短脚本名（`/app.js`：`/` 与 `.js` 之间要求至少 5 个字符）及其整棵子树、`href` / `action` 以外的属性（`<iframe src=…>`）、`meta refresh`、JS 里的接口路径 | DOM 解析与启发式匹配补上（差分测试里 SPA 夹具 `-m 2`：上游 4 条，本项目 18 条） |
| `--no-extra-rules` 的结果集 | 列出无法打开的链接 | 与上游一致，只少掉这三类：端口写错的 `http://host:8080:1/x`、非 http 引用拼到页面上的 `…/dist/webpack://app/x.js`、在 HTML 实体的 `;` 处截断的 `…?x=1&amp`（默认模式还原为 `…?x=1&y=2`） |
| `-o 目录` | csv / json / html | 另加 txt（控制台报告的文本版） |
| TLS | Go 标准库，不校验证书 | rustls，默认不校验，`--verify-tls` 开启 |

## 作为库使用

```toml
[dependencies]
urlfinder_rs = { git = "https://github.com/seaung/URLFinder-rs" }   # 尚未发布到 crates.io
tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync"] }
anyhow = "1"
```

```rust
use std::sync::Arc;
use urlfinder_rs::config::Config;
use urlfinder_rs::crawler::{CrawlOptions, Crawler};
use urlfinder_rs::net::{self, ClientOptions};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    net::install_crypto_provider();
    let config = Config::builtin();
    let crawler = Crawler::new(
        net::Client::new(ClientOptions::default())?,
        Arc::new(config.rules),
        CrawlOptions { mode: 2, ..CrawlOptions::default() },
        true, // 扩展提取 + 敏感信息规则包; false = 上游的结果集
    )?;
    let (_keep, mut stop) = tokio::sync::watch::channel(false);
    let target = "https://example.com/".to_string();
    let result = crawler.crawl(&target, &[target.clone()], &mut stop).await;
    for link in &result.links {
        println!("{}", link.url);
    }
    Ok(())
}
```

模块划分：`config`（YAML 配置；追加的敏感信息规则在 `config::EXTRA_INFO_FIND`）→ `crawler`（调度与抓取）→ `verify`（`-s` 验证）→ `fuzz`（`-z`）→ `output`（报告）；`extract` 负责从文档中提取引用与信息，`net` 是 HTTP 客户端，`rules` 是规则编译。`Crawler::new` 的最后一个参数为 `false` 时关闭全部扩展，得到上游的结果集。

可选 feature 下还有：`browser`（`urlfinder_rs::browser`，`Browser::launch(BrowserOptions)` 启动一次、`Crawler::with_browser(browser)` 交给抓取器、`Browser::render(url)` 单独渲染一个页面得到 `Rendered { html, requests }`，用完 `close().await`）；`ast` 不需要调用方做任何事，`Extractor::extract` 自动多出语法树这一遍。

## 退出码

| 代码 | 含义 |
|---|---|
| 0 | 完成（包括 `-h`、`--version`、`--completion`、`-i` 生成默认配置） |
| 1 | 参数错误、目标文件 / 配置文件无法读取、目标无法连接、报告无法写入 |
| 2 | 命令行无法解析（未知参数、缺少值） |
| 130 | 被 Ctrl+C 中断，已输出中断前的结果 |

## 开发

```bash
cargo test            # 单元测试 + 对本地 mock 服务器的端到端测试 + 模糊测试
cargo clippy --all-targets
cargo fmt --all -- --check

# 与上游的差分测试：需要用 Go 装的上游二进制，没有设置时自动跳过
go install github.com/pingc0y/URLFinder@master
URLFINDER_UPSTREAM=<GOPATH>/bin/URLFinder cargo test --test upstream_diff -- --nocapture

# 与上游的基准：100 个本地 mock 站点，同样的目标文件喂给两个工具，只认 release 构建
URLFINDER_UPSTREAM=<GOPATH>/bin/URLFinder cargo test --release --test benchmark -- --ignored --nocapture
```

差分测试（`tests/upstream_diff.rs`）用两个本地 mock 服务器搭出 5 组离线夹具——相对路径、SPA、GBK、source map、带端口与协议相对的绝对链接——各跑 6 组参数（`-m 1/2/3`、`-s all`、`-z`、`-d`），逐条比较两边 JSON 里的链接：

- `--no-extra-rules`：不得多出上游没有的链接；不得遗漏，上游自身的缺陷（上表三类）除外；
- 默认模式：上游的真实链接 100% 出现在结果里，被截断的链接以完整形式出现；
- `-s` 验证：两边都列出的链接，状态码与大小相同。

多出来的链接只打印、不断言，那正是扩展的意义。设置 `URLFINDER_DIFF_OUT=<目录>` 可把两边每次运行的 JSON 报告保留下来对照。

可选 feature 的测试（`cargo test --features ast`、`cargo test --features browser`）：`ast` 的用例在 `extract` 模块内（拼接、模板字符串、常量、深度超限的文本不交给解析器）；`tests/browser.rs` 用本地 mock 搭一个单页应用，走库 API 渲染一遍、再走二进制 `--browser` 跑一遍，断言渲染后的 DOM、页面发出的每个请求及其状态码和正文长度，以及 `--browser` 与 `--no-extra-rules`、`--browser-path` 的互斥校验——本机没有安装浏览器时打印原因并跳过。

模糊测试（`tests/fuzz.rs`）不依赖外部框架：一个固定种子的生成器把随机拼出来的 URL、文档、规则和配置喂给纯函数部分——解析不出错、解析出的 URL 一定合法、站点内容在报告里只能是文本。默认每个用例 1000 个种子，`URLFINDER_FUZZ_ITERS=<n>` 加量，失败信息会给出种子，`URLFINDER_FUZZ_SEED=<n>` 可复现。

基准（`tests/benchmark.rs`）对三组配置（默认 `-m 1`、`-s all -m 2`、`--no-extra-rules`）各跑 `-f` 和 `-ff`，每个 5 次取最快的一次，断言耗时不超过上游的 1/3、峰值内存低于 500 MB，并要求两边都报告了链接、每次运行的链接数一致。结果见 [docs/ROADMAP.md](docs/ROADMAP.md) 的「验收标准」。

退出、收尾与连接：

- `-f` 的每个目标使用自己的连接池：目标结束后连接随之关闭，而不是留在整个运行共用的池里等到结束——上千个目标的运行不会同时挂着上万个套接字，结果输出之后的收尾也只剩最后一个目标的连接。
- 本机临时没有可用端口的连接失败会自动重试，与 `--retry` 无关。扫描器自己关闭的每条连接都要在 TIME_WAIT 里待两分钟，连续大量扫描（Windows 默认只有 16384 个动态端口）会把它们用完，`connect` 立刻返回 `os error 10048`；重试至少 6 次，等待逐次翻倍（150 ms 起、最长 2 s），只在真的没端口时付出这个代价，第一批 TIME_WAIT 到期后就好了。重试后仍失败的请求不再静默：`Spider OK (3 failed)`、`Validate OK (2 failed)`、`Fuzz OK (1 failed)` 不带 `-v` 也显示，一无所获的目标给出最后一个失败请求的原因。stdout 和退出码不变。
- `main` 先关掉 tokio 运行时（工作线程全部结束）再退出。带着还活着的网络线程直接 `process::exit`，在装有网络管控类软件的机器上可能在进程拆卸时崩溃（Windows 事件日志里的故障模块是它注入的 DLL）。运行时关闭期间仍持有一个 Ctrl+C 监听者：tokio 的处理器在没有监听者时会把按键交还给系统默认处理器，那会让退出码变成 `STATUS_CONTROL_C_EXIT` 而不是 130。

开发计划见 [docs/ROADMAP.md](docs/ROADMAP.md)。

## 许可

[MIT License](LICENSE)。默认规则、输出格式与命令行语义来自 [pingc0y/URLFinder](https://github.com/pingc0y/URLFinder)（同样以 MIT 许可发布），许可证文件保留了它的版权声明。
