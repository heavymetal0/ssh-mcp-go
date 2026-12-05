# 变更日志（Changelog）

本文件记录 **ssh-mcp-go** 的所有版本变更。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。每个版本均对应一个 Git Tag 与一条 GitHub Release，可在 [Releases 页面](https://github.com/heavymetal0/ssh-mcp-go/releases)查看。

变更类型：

- **Added** — 新增功能
- **Changed** — 行为变更
- **Fixed** — 缺陷修复
- **Security** — 安全加固

---

## [Unreleased]

> 暂无未发布变更。

---

## [v0.3.3] - 2026-12-05

本版本为补丁发布：根治“字符串字面量里的斜杠 / 系统目录文本被误判为路径”（日志清单 1–11 的残余根因），并封堵反斜杠转义绕过系统目录硬封锁。

### Security
- 封堵**反斜杠转义斜杠绕过系统目录硬封锁**：`cat \/etc\/shadow` 在非引号状态下保留反斜杠，绝对路径判定失效，而远端 shell 实际执行 `cat /etc/shadow`。分词器 `shellFields()` 现在按 shell 语义消费转义符（只写被转义字符）；20 种编码/拼接绕过手法（空引号拼接、`//`、glob、`..` 拼接、引号包裹的挂载 `-v "/etc:/c"`、解释器脚本内路径等）实测全部仍被拦。
- 引号字面量豁免引入三条例外，防止"加引号即绕过"：`cat '/etc/shadow'` 等以 `/` 开头的真实路径、`curl -d '@/etc/shadow'` 的 `@` 读文件、宿主机挂载参数仍走完整门禁；`sh`/`bash`/`python3 -c`/`ssh` 等解释器额外扫描脚本文字中独立词与内层引号里的系统目录路径。

### Fixed
- 修复**字符串字面量里的斜杠/系统目录文本被误判为路径**（日志清单 1-11 的残余根因）。改动：
  - 分词器由 `strings.Fields` 换成引号感知的 `shellFields()`，引号内空格不再被拆碎（`echo "hello world /etc/shadow"` 曾被拆出 `/etc/shadow"` 命中硬封锁）；
  - 新增 `quotedLiteralVerdict()`，按命令语义区分"文本/模式/脚本"与"真实路径参数"：`grep 'path=/etc/passwd'`、`curl -d 'file=/etc/shadow'`、`echo 'FOO=/usr/bin/env'`、`python3 -c "print('x=/etc/hosts')"`、`sed -i '/ddns-go/d' f`、UA `SynologyPhotos/2.4.2`、CIDR `10.8.0.0/24`、M3U `udp/`、content-type、base64 等**全部放行**，不再需要 `chr(47)` / hex / base64 绕过；
  - 解释器脚本内藏系统目录（`sh -c 'cat /etc/shadow'`、`python3 -c "open('/etc/shadow')"`）仍硬拦。
- 修复**绝对路径调用命令必须为每个安装路径重复登记**：`commandAllowed()` 新增 basename 匹配，`/sbin/ifconfig`、`/usr/bin/nc`、群晖 `/var/packages/.../docker` 等直接按命令名匹配白名单。
- `read_only` 补上 `python` 与压缩/解压类命令的写判定；新增 `iptables` 等不误伤只读查询（`-L`）。

### Added
- 默认命令白名单补入日志中实际出现过、此前缺失的命令：`nc` / `ncat` / `netcat`、`iptables` / `ip6tables`、`base64` / `xxd` / `printf`、`docker-compose`、`python`。**未加入** `for`/`do`/`done`（shell 语法，放行等于允许任意命令藏在循环体里绕过逐段校验）、`unzip` / `ipset`（目标 NAS 未安装、审计已移除，不凭"预期会用到"回加）。

### Changed
- `ValidateSftpPath` 对相对路径与 `~` 不再只回含糊的"越权"，改为明确提示"需远端绝对路径"并说明群晖 SFTP chroot 的路径映射排查步骤。
- README 补充「字符串字面量豁免的三条例外」「仍不支持的 shell 语法」「`download` 报 `file does not exist` 的排查顺序」；修正"内置 100 命令"等过时表述（白名单现为 110 条）；明确记录编码绕过无法靠字符串策略根治这一边界。

---

## [v0.3.2] - 2026-12-05

本版本为补丁发布，集中修复"正常路径参数被误判为穿越/越权"的一系列误拦问题，并把系统目录黑名单配置化。

### Added
- 新增 `[defaults].protected_dirs` 配置项：**系统目录硬封锁黑名单从程序硬编码移入 TOML 配置**。此前 13 个系统目录写死在 `policy.go`，无法在白名单中释放；现在由配置提供：省略字段＝用内置默认 13 个目录（向后兼容、开箱安全），显式 `[]`＝释放全部封锁（风险自负），显式列出＝用自定义列表。策略层所有判定（`ValidateCommand` / `ValidateSftpPath` → `confinePath` → `isProtected`）改为接收该列表参数，引号剥离、复合参数拆分等既有安全逻辑不变。README 与示例配置同步说明三种写法与风险提示。

### Fixed
- 修复**带 `sudo` 等前缀时用绝对路径调用命令被误拦**的问题。此前 `validateSegment` 的路径门禁遍历含前缀的原始 `fields[1:]`，命令本体路径（如群晖 `/var/packages/ContainerManager/target/usr/bin/docker`）会掉进"参数路径"范围，误命中 `/var` 系统目录硬封锁——导致同一条 docker 命令"不带 sudo 能跑、带 sudo 被拦"。现统一改为基于剥离前缀后的 `cmdFields[1:]`：写子命令判定与路径门禁都只看真实命令的参数；命令本体路径仅受 `allow_commands` 白名单约束（已由 `first` 校验），不被重复当作参数路径检查。
- 被剥离的前缀 token（`sudo` / `-S` / 环境变量赋值等）不是传给真实命令的文件参数，跳过其路径检查不会放宽越权判定；`/etc` 挂载、`rm /etc`、引号绕过、复合命令夹带等既有一切拦截保持不变。
- 修复**合法文件名带 `..` 被当成目录穿越误拦**：穿越判断由子串匹配 `strings.Contains(raw, "..")` 改为 `hasDotDot()` 按路径分量精确判断，`a..b`、`v1..2.tar.gz`、`Wan2.2..backup.tar.gz`、`find -name '*..*'` 等不再被拦；真正的 `..`、`/../x`、`a/../b` 仍全部硬拦截。
- 修复 **`docker --mount src=` 绕过 `roots`**：`hostSidePaths()` 现在同时识别 `-v host:container`、`--volume=/host:/c`、`--mount type=bind,src=/host,dst=/c`，对宿主机侧路径做 roots 校验，同时不误拦 `-e FOO=/opt/x` 等环境变量赋值。
- 修复**正常路径/参数被大面积误判越权**（本次回归 44 条正常写法中曾误拦 15 条）：
  - `confinePath` 旧实现对所有"非绝对路径"参数一律按越权拒绝，导致 `sed 's/a/b/'`、`date +%Y/%m/%d`、`docker logs --since 2024/01/01`、`grep "foo/bar"`、`python3 -c "print(1/2)"`、`jq '.a / .b'`、`tar ... .`、`ls ./data` 等被拦。现仅对绝对路径做 roots 判定；相对路径与"含 `/` 但并非路径"的文本放行，与既有 `cat file`（无斜杠相对路径）行为一致，`..` 穿越与系统目录硬封锁仍在前置步骤拦截。
  - `docker exec/run/create` 容器名之后的**容器内命令路径**（如 `docker exec -it c /bin/bash`）不再被宿主机 `protected_dirs` 误拦；容器名之前的宿主机挂载参数（`-v /etc:/c`、`--mount src=/etc`）仍严格校验，回归验证无绕过。
  - `jq`/`awk`/`bc` 等表达式型命令里作为除号的独立 `/` token 不再被当成根目录引用；`ls /`、`rm -rf /` 仍照常拦截。
- 修复 **`read_only` 漏放**：`docker exec c rm -rf /` / `docker run nginx rm -rf /` 的容器内写命令此前因 `hasWriteSubcommand` 只看 docker 子命令而未被识别，现纳入只读约束。

### Changed
- 文档与代码注释同步：README 新增「路径判定的已知边界」表格（相对路径、容器内路径、远程标识符的处理方式），并校正"相对路径越权一律拒绝""系统目录在任何模式下都封锁"两处与实现不符的描述；`config.DefaultProtectedDirs` 注释改为"目录权限启用时"生效。

---

## [v0.3.1] - 2026-11-16

### Security
- 封堵**带引号系统目录路径绕过硬封锁**漏洞（P0）。此前 `strings.Fields` 分词保留 shell 引号，而路径判定链路未剥离引号，`filepath.Clean("'/etc/shadow'")` 不再以 `/etc` 开头，导致 `cat '/etc/shadow'` 及 SFTP path `"/etc/shadow"` 可绕过系统目录硬封锁读取敏感文件。
- 新增 `unquote()` 去掉 token 中的单/双引号（含零散形式如 `/etc'/shadow'`），在 `ValidateSftpPath`、`confinePath` 的 `..` 检查、`withinRoots`、`pathSegments` 中统一调用，确保所有路径判定均在引号剥离后执行。

### Fixed
- 综合回归：正常命令、docker 挂载与命名卷、URL、合法引号路径（如 `grep "err" /volume/docker/log`）全部放行，无回归。

---

## [v0.3.0] - 2026-11-15

本版本为一次大规模审核加固，覆盖安全策略、并发可靠性、审批链路、配置热重载、协议层与 SSH 层。

### Security
- **复合命令逐段校验**：按 `;`、`&&`、`||`、`|`、换行拆段，逐段过白名单，杜绝 `ls ; rm -rf …` 夹带绕过。
- **命令替换硬拒绝**：`$()`、反引号、进程替换 `<( >(`、未闭合引号直接拒绝，且不进入审批流。
- **写子命令识别**：`docker rm/up/down`、`systemctl restart`、`synopkg start`、`curl -o`、`find -delete` 等纳入 `read_only` 约束。
- **复合参数拆分**：按 `: , =` 拆分，封堵 `docker -v /etc:/etc` 冒号绕过系统目录封锁。
- **端口转发强制 loopback**：本地监听固定 `127.0.0.1`，关闭时清理所有活动连接。
- **未知 `host_key_policy` fail-closed**：不再静默降级，直接拒绝连接。

### Changed
- 审批拒绝指纹纳入 `server` / `tool`，避免跨服务器、跨工具误共享拒绝记录。
- 连接池加入参数指纹与 `connAlive()` 探活，配置变更或死连接自动重连；新增 `Pool.Close()`。
- 配置读写与监听锁拆分（`mu` / `writeMu` / `watchMu`），热重载改为监听目录 + 去抖。
- 配置写入改为同目录临时文件 + `chmod 600` + 原子 rename。
- 服务器名找不到时不再静默回退到第一台，改为明确报错并提示核对 `list-servers`。

### Fixed
- `limitedBuffer` 加锁，修复 stdout/stderr 并发写 data race。
- keepalive 仅将 `err != nil` 计为失败，不再误杀约 45 秒后“不支持该扩展”的健康连接。
- 审批：硬拦截不进审批流（无 `AddCommand`/`AddRoot`）；pending 增加 10 分钟 TTL；重试保留原 `timeout`；`dir-sync` 上传方向按写兜底。
- 配置：省略 `allow_commands` 自动填充内置 100 命令默认白名单（此前手写 TOML 省略会导致白名单为空、所有命令被拦）；审批追加命令时自动补写缺失的数组行。
- 协议：JSON 解析失败返回 `-32700 parse error`；`server-status` 的 `uptime`/`df -h`/`free -m` 逐条过白名单，不再绕过。
- SSH：SFTP 操作增加超时；`SyncUploadDir` 逐个关闭 fd 避免耗尽；下载增加远程相对路径 `..` 逃逸防御；`RunCommand` 超时增加 2 秒兜底避免 goroutine 泄漏。
- `insertIntoArray` 修复注释行被补逗号写坏 TOML 的问题。

---

## [v0.2.0] - 2026-11-15

### Added
- 内置 **100 个安全常用命令白名单**（`config.DefaultAllowCommands`），作为配置向导与示例配置的唯一真相源。
- 完整重写 README 为配置手册：从头讲述程序实现、构建运行、配置文件详解、向导、工具参考、审批闭环、安全模型、Agent 自动配置指引与已知边界。

### Changed
- 加固 sudo/前缀剥离与写命令策略，统一白名单维护入口。

---

## [v0.1.1] - 2026-11-15

### Added
- 添加项目 README，介绍用途与基本使用。

---

## [v0.1.0] - 2026-11-15

首个可用版本：以 Go 全量重写 SSH MCP 服务，不再依赖原程序 + 中间件方案。

### Added
- **手写 MCP stdio 服务**（JSON-RPC 2.0）：`initialize`、`ping`、`tools/list`、`tools/call`、`notifications/initialized`，无需外部 MCP SDK。
- **12 个工具**：`execute-command`、`list-servers`、`server-status`、`list-remote`、`upload`、`download`、`dir-sync`、`port-forward`、`setup-wizard`、`approve_last`、`deny_last`、`pending_approval`。
- **简化 TOML 配置**：`[defaults]` 与 `[[server]]`，声明 `allow_commands`、`roots`、`dir_policy`、`read_only`、`approval_mode` 及各超时；复杂策略下沉到 Go 实现。
- **目录权限三模式**：`off`（不检查）、`strict`（读写均不可越界）、`read_beyond`（读可越界、写改不可越界；系统目录始终硬封锁）。
- **交互式审批闭环**：命令/路径不在白名单时默认询问是否添加，可用 `approval_mode = deny` 关闭并直接返回 `PermissionDenied`。
- **配置向导**：无配置文件时自动进入 `setup-wizard` 10 步问答，生成 `chmod 600` 的配置。
- **SSH/SFTP 能力**：连接池、`known_hosts` 主机密钥校验、keepalive、命令超时与输出截断、文件上传下载、目录同步、本地端口转发。
- **安全策略层**：命令首词白名单、目录白名单、目录穿越与系统目录封锁、只读模式。

---

[v0.3.3]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.3.3
[v0.3.2]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.3.2
[v0.3.1]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.3.1
[v0.3.0]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.3.0
[v0.2.0]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.2.0
[v0.1.1]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.1.1
[v0.1.0]: https://github.com/heavymetal0/ssh-mcp-go/releases/tag/v0.1.0
