# SQLMap CTF Runner

一个本地运行的 CTF SQL 注入工作台：在浏览器里粘贴题目实例 URL，后端调用本机 `sqlmap`，实时回传日志、自动提取注入信息与 flag 候选。

> A local, browser-based workbench for authorized CTF SQL injection challenges. It drives the installed `sqlmap`, streams logs, and extracts flag candidates. The UI and documentation are currently in Chinese.

> **仅用于 CTF、靶场或你已经明确获得授权的测试目标。** 默认只监听 `127.0.0.1`，默认只允许本机与私有网络。要访问公网 CTF 目标，请按下文添加 `local.env` 并启用 `ALLOW_PUBLIC_TARGETS=1`，或单独配置 `ALLOWED_HOSTS` 白名单。不要把本服务直接暴露到公网。

第一次使用请先看图文步骤更细的 [USER_GUIDE.md](USER_GUIDE.md)。

![SQLMap CTF Runner screenshot](docs/preview.png)

## 功能

- **URL → sqlmap**：输入题目实例地址，一键调用本机 sqlmap。
- **两种模式**：
  - `探测注入点`：执行 `--dbs`，先确认注入参数、类型和 DBMS。
  - `Dump 全部`：执行 `--dump-all --exclude-sysdbs`，尝试直接 dump 数据并提取 flag。
- **CTF 常用参数**：Cookie、POST 数据、自定义请求头、DBMS、注入技术、`level`、`risk`、线程数、单请求超时、重试、表单模式、随机 User-Agent、Dump 行数上限。
- **结果提取**：自动解析 DBMS、注入参数；日志中出现 `flag{...}`、`CTF{...}` 等格式时自动汇总，并支持自定义 Flag 正则。
- **体验**：实时日志、任务取消、超时保护、历史任务、结果持久化。
- **零第三方 Python 依赖**：后端只用 Python 标准库；sqlmap 是外部命令。
- **独立运行**：不依赖 DSH、桌面端或任何云服务，下载后可在本地或受控内网独立部署。
- **Windows 快捷方式**：可选脚本可创建桌面快捷方式和登录自启动，双击即可打开工作台。

## 快速开始

### 1. 准备环境

- Python 3.10+（已在 Python 3.11 / 3.12 测试）
- 本机可用的 [sqlmap](https://github.com/sqlmapproject/sqlmap)（需要 `sqlmap.py`）
- 一个现代浏览器

本项目不打包 sqlmap，请自行安装。项目会优先查找 `../tools/sqlmap-master/sqlmap.py` 和项目内的 `sqlmap/sqlmap.py`；如果 sqlmap 放在别处，用 `SQLMAP_PATH` 指定即可。

### 2. 启动服务

下载或克隆项目后，进入目录：

```powershell
cd ctf-sqlmap-web
python app.py
```

打开返回的地址，默认是 <http://127.0.0.1:8787>。

如果 sqlmap 不在默认位置：

```powershell
$env:SQLMAP_PATH = "D:\tools\sqlmap-master\sqlmap.py"
python app.py
```

### 3. 用内置演示靶场跑通

需要两个终端。第一个终端启动**故意存在 SQL 注入漏洞的本机靶场**：

```powershell
python demo_target.py
```

第二个终端启动工作台：

```powershell
python app.py
```

然后：

1. 打开 <http://127.0.0.1:8787>。
2. 目标 URL 填 `http://127.0.0.1:8099/?id=1`。
3. 先选「探测注入点」并勾选授权确认，点击「开始探测」。
4. 确认找到 `id (GET)` 后，切换到「Dump 全部」再运行一次。
5. 输出中应出现演示 flag：`flag{demo_sqlmap_ctf}`。

演示靶场只监听回环地址，但本身是故意不安全的。不要把它暴露到网络。

### 4. Windows 一键打开和登录自启动（可选）

Windows 用户可以用仓库里的脚本创建桌面快捷方式；加上 `-StartOnLogin` 还会配置登录 Windows 后自动启动本地工作台：

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1 -StartOnLogin
```

只创建桌面快捷方式、不设置登录自启动：

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1
```

移除桌面快捷方式和登录自启动：

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1 -Remove
```

说明：

- 不需要管理员权限。
- 脚本会优先使用 PATH 中的 `python`，找不到时尝试 `py -3`。
- 启动后的日志在 `%LOCALAPPDATA%\SQLMapCTFRunner\`。
- 快捷方式指向当前项目路径；移动项目目录后需要重新运行安装脚本。
- 演示靶场不会被设置为登录自启动，因为它是有意设计的漏洞服务。

## 配置

### 启用公网目标访问

**按配置文件方式使用时，添加 `local.env`、设置 `ALLOW_PUBLIC_TARGETS=1` 并重启服务后，才能访问公网网站。仅用于明确获得授权的 CTF 或靶场。**

仓库提供 [local.env.example](local.env.example)。模板不会自动加载，需要复制后使用。在项目目录打开 PowerShell，运行以下命令。

```powershell
$configDir = Join-Path $env:LOCALAPPDATA 'SQLMapCTFRunner'
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
$configFile = Join-Path $configDir 'local.env'
if (-not (Test-Path -LiteralPath $configFile)) {
    Copy-Item -LiteralPath .\local.env.example -Destination $configFile
}
notepad $configFile
```

确认文件里有下面这一行。

```dotenv
ALLOW_PUBLIC_TARGETS=1
```

Windows 配置位置为 `%LOCALAPPDATA%\SQLMapCTFRunner\local.env`。各用户的目录不同，无需使用作者的 Windows 用户名。

也可以把模板复制为项目根目录的 `local.env`，适用于 Windows、Linux 和 macOS。

```bash
# 仅在还没有 local.env 时执行，避免覆盖已有配置
cp local.env.example local.env
python app.py
```

添加或修改后，先停止原来的服务，再重新启动。桌面快捷方式打开后若服务已经运行，会复用旧进程，所以只刷新网页或再次双击快捷方式不会加载新配置。启动后页面应显示“公网目标已启用”。

`ALLOW_PUBLIC_TARGETS=1` 允许访问白名单之外的公网目标，仍然拦截链路本地、组播和保留地址，也不改变本机/内网策略及网页监听地址。它不能解决 DNS、代理或防火墙造成的网络问题。设为 `0` 并重启可关闭该开关，单独配置的 `ALLOWED_HOSTS` 仍然有效。

实际 `local.env` 已被 Git 忽略，不要提交你的私有路径、目标、Cookie 或密钥。开源仓库只提供配置模板。

### 配置项与优先级

支持 `KEY=VALUE` 格式、空行、整行 `#` 注释和成对的单/双引号，不执行命令，不展开变量，也不支持行尾注释。配置优先级由高到低为命令行参数、进程环境变量、Windows 用户目录的 `local.env`、项目目录的 `local.env`、默认值。环境变量的空值也会覆盖文件值。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | 监听地址。保持默认，除非你明确知道风险。 |
| `PORT` | `8787` | 监听端口。 |
| `SQLMAP_PATH` | 自动查找 | `sqlmap.py` 的绝对路径。 |
| `RUNS_DIR` | `./runs` | 任务日志、sqlmap 输出目录。 |
| `ALLOWED_HOSTS` | 空 | 公网主机白名单，逗号分隔。支持 `ctf.example.com`、`.example.com`、`*.example.com`。 |
| `ALLOW_PUBLIC_TARGETS` | `false` | 显式启用白名单之外的公网目标。`1` / `true` / `yes` / `on` 表示开启，其他值表示关闭。仅用于获授权目标。 |
| `UI_ALLOWED_HOSTS` | 空 | 允许访问网页界面的额外 `Host`，逗号分隔。只在通过自定义域名或局域网 IP 访问时设置。 |
| `ALLOW_PRIVATE_NETWORKS` | `true` | 是否允许 RFC1918 / IPv6 ULA 私有网络目标。 |
| `ALLOW_LOOPBACK` | `true` | 是否允许 `127.0.0.1` / `::1` 目标。 |
| `DETECT_TIMEOUT` | `300` | 「探测注入点」任务总超时（秒）。 |
| `DUMP_TIMEOUT` | `900` | 「Dump 全部」任务总超时（秒）。 |

公网 CTF 题目示例：

```powershell
$env:ALLOWED_HOSTS = "abc.ctf.example.com,*.lab.example.com"
python app.py
```

只配置少量固定题目时，可以保持 `ALLOW_PUBLIC_TARGETS=0` 并使用上述白名单。启用公网开关后，白名单不再限制公网主机。只测试你有权限测试的题目实例。

## 安全设计

- 默认只绑定 `127.0.0.1`，不对外网开放。
- 校验网页请求的 `Host`，默认只接受 `127.0.0.1`、`localhost`、`::1` 和绑定地址，降低 DNS rebinding 风险；通过自定义域名访问时需要配置 `UI_ALLOWED_HOSTS`。
- 默认目标范围只有本机回环和私有网络。公网目标需加入 `ALLOWED_HOSTS`，或由使用者显式启用 `ALLOW_PUBLIC_TARGETS`。
- 明确屏蔽链路本地、组播、保留地址和云元数据常见的 `169.254.169.254`。
- 每个 POST 请求校验同源 `Origin`，只接受 `application/json`，并限制请求体大小。
- 命令使用参数数组传给 `subprocess.Popen`，不经过 shell。
- 不开放任意 sqlmap 参数；不支持 `--os-shell`、`--sql-shell`、`--file-read` 等代码/文件能力。
- 每个任务使用独立的输出目录；Cookie、POST 数据、请求头不会写入 `job.json`。
- 同时只运行一个 sqlmap 任务，支持取消和超时终止。

这些措施用于降低误用和本地 SSRF 风险，**不是**把服务变成可以公开部署的多租户产品。当前没有登录、用户隔离和配额。如果需要共享，请放在受控内网，并额外加反向代理认证与网络策略。

另外，sqlmap 会直接访问目标，并可能跟随目标重定向访问其他地址。测试不受信任的题目时，建议把 sqlmap 和靶场放进隔离虚拟机或隔离的 Docker 网络中。

## 运行产物

每次任务保存在 `runs/<job-id>/`：

- `job.json`：状态、目标、提取结果、安全选项摘要
- `run.log`：页面显示的运行日志
- `sqlmap/`：sqlmap 自己的日志、session 和 dump 出来的 CSV 数据

这些目录可能包含题目数据和敏感的目标响应。测试完可以删除整个 `runs/` 目录。

## 测试

```powershell
python -m unittest discover -s tests -v
```

测试覆盖目标范围校验、公网白名单、云元数据拦截、参数校验、命令构造、flag 提取、任务生命周期、API 和本地任务流程（使用 fake sqlmap，不依赖外部网络）。

可选的浏览器级冒烟测试在 `tests/ui_smoke_test.js`。它会通过 CDP 连接带 `--remote-debugging-port=9333` 的 Edge，在真实页面上提交一次 Dump 任务并检查 flag 卡片；需要先启动工作台和演示靶场：

```powershell
node tests/ui_smoke_test.js ui-live.png
```

## 项目结构

```text
ctf-sqlmap-web/
  app.py               # HTTP 服务、API、静态文件路由、同源校验
  runner.py            # 范围校验、参数校验、sqlmap 任务队列、日志与持久化
  config.py            # 本地配置文件读取与环境变量合并
  local.env.example    # 公网目标访问的可选配置模板
  demo_target.py       # 仅回环的故意脆弱 SQLite 靶场
  README.md
  USER_GUIDE.md        # 面向使用者的详细操作手册
  LICENSE
  SECURITY.md
  CONTRIBUTING.md
  windows/
    install.ps1        # 创建/移除 Windows 桌面快捷方式与登录自启动
    open-runner.ps1    # 打开工作台；服务未运行时先启动
    start-server.ps1   # 登录时隐藏启动工作台
    app.ico
  docs/
    preview.png
  static/
    index.html         # 工作台页面
    app.css            # 界面样式
    app.js             # 提交任务、轮询、日志、历史、复制
    favicon.svg
  tests/
    fake_sqlmap.py
    slow_sqlmap.py
    test_runner.py
    test_app.py
    ui_smoke_test.js
  runs/                # 运行时生成，已在 .gitignore 中忽略
```

## API 摘要

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `GET` | `/api/health` | 服务状态、sqlmap 是否可用、当前允许范围 |
| `GET` | `/api/jobs` | 历史任务列表 |
| `POST` | `/api/jobs` | 创建任务 |
| `GET` | `/api/jobs/<id>?since=<seq>` | 查询任务和增量日志 |
| `POST` | `/api/jobs/<id>/cancel` | 取消排队中或运行中的任务 |

创建任务的典型请求体：

```json
{
  "target_url": "http://127.0.0.1:8099/?id=1",
  "authorized": true,
  "mode": "dump",
  "level": 2,
  "risk": 1,
  "threads": 2,
  "row_limit": 100
}
```

## 已知限制

- 「探测注入点」在 SQLite 上会执行 `--dbs`，sqlmap 会提示 SQLite 不能用这种方式枚举数据库；此时直接使用「Dump 全部」即可。后续可以改成按 DBMS 自动切换 `--tables` / `--dump-all`。
- 一次只运行一个 sqlmap 任务；其余任务排队。
- 不自动选择数据库、表、列，也不处理 WAF 绕过策略；这些需要手动填写选项，或在后续版本中加入任务流水线。
- Flag 汇总依赖正则（默认匹配 `xxx{...}` 格式）；其他格式需要填写自定义正则。
- sqlmap 无法处理完全在浏览器端、需要执行 JavaScript 才能触发的题目。
- 没有用户系统、配额和公网部署加固；当前定位是本地或受控内网的单用户工具。
- Windows 一键启动脚本目前只在 Windows 11 + PowerShell 5.1 环境验证；其他平台请手动运行 `python app.py`。

## 后续可以加的能力

- 探测 → 自动选库/表 → dump 的分步流水线
- 按 DBMS 自适应 `--tables` 与 dump 策略
- SSE/WebSocket 日志流
- Docker 每任务隔离与只允许靶场网络
- 数据库/表/列定向 dump 表单
- 多任务队列与更细的取消/重跑控制

## 贡献与安全

- 欢迎提交 issue 和 pull request；开发与测试约定见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 如发现安全问题，请不要直接公开 issue，按 [SECURITY.md](SECURITY.md) 私下报告。
- 本项目不隶属于 sqlmap、Adobe、DeepSeek 或 OpenAI。sqlmap 是其各自作者维护的独立开源项目。

## 许可

[MIT](LICENSE)
