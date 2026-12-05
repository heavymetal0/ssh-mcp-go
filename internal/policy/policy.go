// Package policy 实现 ssh-mcp 的全部安全策略判定。
//
// 设计原则：策略"语义"写在程序里，配置只声明意图（允许哪些命令、受保护根目录、
// 以及目录权限模式）。本包同时承担两件职责：
//  1. 真实放行判定（命令名是否在 allow_commands、路径是否落在 roots 内、
//     目录权限模式如何区分读/写越界）；
//  2. 被拦截时推断"最小且安全"的放宽建议（追加命令名 / 追加根目录）。
//
// 防穿越、写命令识别、系统目录封锁、读/写越界策略等复杂逻辑全部在此硬编码，
// 不依赖配置文件里的正则黑名单。
//
// 已知边界（见 README）：白名单放行的是"命令名"，不隔离命令内部行为。一旦
// allow_commands 里包含 bash/sh/python3/ssh 等解释器或远程执行器，它们照样能
// 运行任意子程序；命令替换 $()/反引号/进程替换被硬拒绝，其余属于意图级门禁。
package policy

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// writeCommands 是内建的"写/改"命令集合。read_only=true 时一律禁止，
// 目录权限为 strict/read_beyond 时其路径参数必须落在 roots 内。
var writeCommands = map[string]bool{
	"cp": true, "mv": true, "rm": true, "rmdir": true, "mkdir": true,
	"touch": true, "ln": true, "chmod": true, "chown": true, "chgrp": true,
	"rsync": true, "rclone": true, "tar": true, "dd": true, "tee": true,
	"install": true, "truncate": true, "shred": true, "patch": true,
	"vi": true, "vim": true, "nano": true, "sed": true,
	"kill": true, "pkill": true,
	"bash": true, "sh": true, "python3": true, "python": true,
	"pip3": true, "pip": true, "ssh": true,
	"unzip": true, "zip": true, "7z": true, "7za": true,
	"nohup": true, "setsid": true,
}

// writeSubcommands 列出"首词本身不是写命令、但特定子命令/选项会产生写副作用"的情况。
// 典型如 docker rm、systemctl restart、curl -o、find -delete。若不识别，
// read_only 与"写路径必须落在 roots 内"会被这些命令悄悄绕过。
var writeSubcommands = map[string]map[string]bool{
	"docker": {
		"run": true, "rm": true, "rmi": true, "start": true, "stop": true,
		"restart": true, "kill": true, "pull": true, "push": true,
		"build": true, "create": true, "cp": true, "exec": true,
		"pause": true, "unpause": true, "update": true, "rename": true,
		"commit": true, "import": true, "load": true, "save": true,
		"up": true, "down": true,
	},
	"docker-compose": {
		"up": true, "down": true, "start": true, "stop": true, "restart": true,
		"pull": true, "push": true, "build": true, "create": true, "rm": true,
		"run": true, "exec": true, "kill": true,
	},
	"systemctl": {
		"start": true, "stop": true, "restart": true, "reload": true,
		"enable": true, "disable": true, "mask": true, "unmask": true,
		"isolate": true, "daemon-reload": true, "set-default": true,
	},
	"synopkg": {
		"start": true, "stop": true, "restart": true, "update": true,
		"upgrade": true, "install": true, "uninstall": true,
	},
	"synoservice": {
		"--start": true, "--stop": true, "--restart": true,
		"--enable": true, "--disable": true,
	},
	"synoservicecfg": {
		"--start": true, "--stop": true, "--restart": true,
		"--enable": true, "--disable": true,
	},
	"curl": {"-o": true, "-O": true, "--output": true, "-T": true, "--upload-file": true},
	"wget": {"-O": true, "--output-document": true},
	"find": {"-delete": true, "-exec": true, "-execdir": true, "-ok": true, "-fprint": true},
}

// prefixCommands 是"前缀包装命令"：它们后面跟的才是真正要执行的命令。
// 校验时必须剥离，否则 "env FOO=1 <任意命令>" 会借 env 首词绕过白名单。
var prefixCommands = map[string]bool{
	"sudo": true, "env": true, "nohup": true, "setsid": true,
	"nice": true, "ionice": true, "command": true,
}

// 系统目录硬封锁黑名单由配置层提供（config.Defaults.ProtectedDirs），经函数参数
// 传入本包。省略时用内置默认 config.DefaultProtectedDirs；显式 [] 表示释放封锁。
// 只要目录权限启用（strict/read_beyond），命中该列表的路径一律拒绝，审批不可放宽。

const (
	DirOff        = "off"
	DirStrict     = "strict"
	DirReadBeyond = "read_beyond"
)

func normalizeDirPolicy(s string) string {
	switch s {
	case DirOff, DirStrict, DirReadBeyond:
		return s
	default:
		return DirStrict
	}
}

type CommandResult struct {
	Allowed    bool
	Blocked    bool
	Reason     string
	AddCommand string
	AddRoot    string
}

type shellSegment struct {
	text     string
	redirect bool // 含输出重定向（> / >>），视作写操作
}

// ValidateCommand 校验一条待执行命令。
//
// 关键点：命令最终是整条交给远端 shell 执行的，因此不能只校验"第一个词"。
// 本函数先按 ; && || | 换行 把复合命令拆成多个子命令，逐个子命令校验
// 首词白名单 / 写命令 / 路径门禁；任何一段不合法即整条拒绝。这样既保留
// "ps aux | grep"、"cmd1 && cmd2" 等正常运维写法，又堵住 "ls ; rm -rf /"
// 借首词白名单夹带未授权命令的漏洞。命令替换 $() / 反引号 / 进程替换 <(、
// 未闭合引号一律拒绝（无法静态判定其内容）。
func ValidateCommand(allowCommands, roots, protectedDirs []string, readOnly bool, dirPolicy string, cmd string) CommandResult {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return CommandResult{Blocked: true, Reason: "空命令"}
	}
	segments, ok := splitShellSegments(cmd)
	if !ok {
		return CommandResult{Blocked: true, Reason: "命令含命令替换 $()/反引号/进程替换或未闭合引号，无法安全校验，已拒绝"}
	}
	if len(segments) == 0 {
		return CommandResult{Blocked: true, Reason: "空命令"}
	}
	for _, seg := range segments {
		if r := validateSegment(allowCommands, roots, protectedDirs, readOnly, dirPolicy, seg); r.Blocked {
			return r
		}
	}
	return CommandResult{Allowed: true}
}

func validateSegment(allowCommands, roots, protectedDirs []string, readOnly bool, dirPolicy string, seg shellSegment) CommandResult {
	// 必须用引号感知分词：strings.Fields 会把 echo "hello world /etc/shadow"
	// 拆成三个 token，其中 /etc/shadow" 被误当路径命中系统目录硬封锁。
	fields := shellFields(seg.text)
	if len(fields) == 0 {
		return CommandResult{Allowed: true}
	}
	cmdFields := stripPrefixes(fields)
	first := cmdFields[0]
	if !commandAllowed(allowCommands, first) {
		return CommandResult{
			Blocked:    true,
			Reason:     fmt.Sprintf("命令 %q 不在 allow_commands 允许列表", first),
			AddCommand: first,
		}
	}
	// 写子命令与路径门禁都必须基于"剥离前缀后的真实命令参数" cmdFields[1:]，
	// 不能用含 sudo/env 前缀的原始 fields[1:]：否则 "sudo /var/packages/.../docker"
	// 会把命令本体路径当成参数去检查，误命中 /var 系统目录（命令本体路径只应受
	// 白名单约束，first 已校验过）。被剥离的前缀 token（sudo/-S/变量赋值）不是
	// 传给真实命令的文件参数，跳过其路径检查不会放宽真实命令的越权判定。
	args := cmdFields[1:]
	containerFrom := containerContextStart(first, args)
	isWrite := writeCommands[first] || seg.redirect || hasWriteSubcommand(first, args)
	// docker exec/run 的"容器内命令"本身若是写命令，read_only 也应拦截；
	// hasWriteSubcommand 只看 docker 的子命令（exec/run 不在写子命令表里）。
	if containerFrom >= 0 && containerFrom < len(args) && IsWriteCommand(args[containerFrom]) {
		isWrite = true
	}
	if readOnly && isWrite {
		return CommandResult{Blocked: true, Reason: fmt.Sprintf("当前为只读模式，禁止写命令/写操作 %q", first)}
	}
	dp := normalizeDirPolicy(dirPolicy)
	for i, f := range args {
		// 容器内命令及其参数属于容器文件系统，不是宿主机路径；宿主机侧挂载
		// 参数（-v/--volume/--mount）都出现在容器名之前，仍会正常校验。
		if containerFrom >= 0 && i >= containerFrom {
			continue
		}
		// jq '.a / .b' 经 strings.Fields 会把除号拆成独立的 "/" token，
		// 它不是根目录引用；仅对表达式型命令豁免，ls / 等仍按 roots 判定。
		if f == "/" && expressionCommands[first] {
			continue
		}
		// 成对引号包裹的参数：按命令语义区分"文本/模式/脚本"与"真实路径"。
		// 这是修复日志清单 1-11 的核心——旧版用朴素文本扫描，把引号里的
		// 斜杠、系统目录字样一律当路径，逼出 chr(47)/hex/base64 等绕过手法。
		if exempt, hit := quotedLiteralVerdict(f, protectedDirs, first); exempt {
			if hit != "" {
				return CommandResult{
					Blocked: true,
					Reason:  fmt.Sprintf("路径 %q 命中系统目录或目录穿越，已被拦截", hit),
				}
			}
			continue
		}
		if !looksLikePath(f) {
			continue
		}
		if ok, suggest := confinePath(roots, protectedDirs, dp, isWrite, f); !ok {
			if suggest == "" {
				return CommandResult{
					Blocked: true,
					Reason:  fmt.Sprintf("路径 %q 越权或命中系统目录，已被拦截", f),
				}
			}
			return CommandResult{
				Blocked: true,
				Reason:  fmt.Sprintf("路径 %q 不在 roots 内", f),
				AddRoot: suggest,
			}
		}
	}
	return CommandResult{Allowed: true}
}

type PathResult struct {
	Allowed bool
	Reason  string
	AddRoot string
}

func ValidateSftpPath(roots, protectedDirs []string, dirPolicy, op, p string) PathResult {
	if p == "" {
		return PathResult{Allowed: false, Reason: "空路径"}
	}
	dp := normalizeDirPolicy(dirPolicy)
	if dp == DirOff {
		return PathResult{Allowed: true}
	}
	if isProtected(protectedDirs, p) {
		return PathResult{Allowed: false, Reason: fmt.Sprintf("路径 %q 命中系统目录，已被拦截", p)}
	}
	if hasDotDot(p) {
		return PathResult{Allowed: false, Reason: fmt.Sprintf("路径 %q 含目录穿越，已被拦截", p)}
	}
	// SFTP 路径必须是远端绝对路径：相对路径与 ~ 依赖 SFTP 会话的 cwd，
	// 无法与 roots 比较。这里给出可操作提示，避免只回一句含糊的"越权"。
	if !filepath.IsAbs(unquote(p)) {
		return PathResult{Allowed: false, Reason: fmt.Sprintf(
			"路径 %q 不是绝对路径，SFTP 需要远端绝对路径。若 NAS 的 SFTP 启用了 chroot（常见于群晖），shell 里的 /volume2/docker/x 在 SFTP 侧可能应为 /docker/x；请先用 list-remote 探测实际可见目录，并把 roots 配成 SFTP 可见的绝对路径", p)}
	}
	isWrite := op == "write"
	if dp == DirReadBeyond && !isWrite {
		return PathResult{Allowed: true}
	}
	ok, suggest := withinRoots(roots, p)
	if ok {
		return PathResult{Allowed: true}
	}
	if suggest == "" {
		return PathResult{Allowed: false, Reason: fmt.Sprintf("路径 %q 越权，已被拦截", p)}
	}
	return PathResult{Allowed: false, Reason: fmt.Sprintf("路径 %q 不在 roots 内", p), AddRoot: suggest}
}

// confinePath 是命令路径门禁的核心。
//   - 把 "a:b"、"a,b"、"key=v" 之类的复合参数拆成片段，全部做系统目录硬封锁检查，
//     修复 "docker -v /etc:/etc" 之类用冒号绕过 isProtected 的问题；
//   - roots 判定取"第一个宿主机绝对路径片段"，避免把容器内路径 /app 误判越权；
//   - ".." 一律硬拦截；远程标识符 remote:path 不受本地 roots 约束。
func confinePath(roots, protectedDirs []string, dp string, isWrite bool, raw string) (bool, string) {
	if dp == DirOff {
		return true, ""
	}
	segs := pathSegments(raw)
	if len(segs) == 0 { // URL 等，不是本地路径
		return true, ""
	}
	if isProtected(protectedDirs, raw) {
		return false, ""
	}
	if hasDotDot(raw) {
		return false, ""
	}
	if dp == DirReadBeyond && !isWrite {
		return true, ""
	}
	if !strings.ContainsAny(raw, ":,=") {
		// 单一参数：只有"绝对路径"能与 roots / 系统目录做前缀比较。
		//
		// 相对路径以及"含 / 但并非路径"的文本——sed 表达式 s/a/b/、date 格式
		// %Y/%m/%d、docker --since 2024/01/01、grep 引号内的 foo/bar、
		// python -c "print(1/2)"、tar 的 "."、./data 等——依赖远端 shell 的 cwd，
		// 无法静态判定 roots。旧实现一律按越权拒绝，导致大量正常命令被误拦。
		// 目录穿越（hasDotDot）与系统目录（isProtected）已在上方硬拦截，
		// 这里放行，与既有 "cat shadow"（无斜杠的相对路径）行为保持一致。
		if !filepath.IsAbs(unquote(raw)) {
			return true, ""
		}
		return withinRoots(roots, raw)
	}
	// 复合参数（挂载 / 远程标识符 / key=value）：只对"宿主机侧路径"做 roots 校验。
	// 必须分别识别 -v host:container 与 --mount type=...,src=/host,dst=/c 两种写法，
	// 否则前者首段是宿主机路径、后者首段是 type=bind，按"第一段是否绝对路径"判断
	// 会让 --mount 的宿主机路径 src 完全逃过 roots 约束（-v 拦、--mount 放的绕过）。
	hosts := hostSidePaths(raw)
	if len(hosts) == 0 {
		return true, ""
	}
	for _, h := range hosts {
		if !strings.HasPrefix(h, "/") {
			continue // 命名卷 / 容器内相对路径，不受宿主机 roots 约束
		}
		if ok, suggest := withinRoots(roots, h); !ok {
			return false, suggest
		}
	}
	return true, ""
}

func withinRoots(roots []string, raw string) (bool, string) {
	p := unquote(raw)
	if i := strings.LastIndex(p, "="); i >= 0 {
		p = p[i+1:]
	}
	if !filepath.IsAbs(p) {
		return false, ""
	}
	clean := filepath.Clean(p)
	for _, root := range roots {
		rc := filepath.Clean(root)
		if clean == rc || strings.HasPrefix(clean, rc+"/") {
			return true, ""
		}
	}
	if root := suggestRoot(p, clean); root != "/" {
		return false, root
	}
	return false, ""
}

// isProtected 判断路径（或复合挂载参数的任一片段）是否命中系统目录硬封锁。
// protectedDirs 来自配置；空列表表示用户释放了全部系统目录封锁。
func isProtected(protectedDirs []string, raw string) bool {
	for _, seg := range pathSegments(raw) {
		clean := filepath.Clean(seg)
		for _, sys := range protectedDirs {
			if clean == sys || strings.HasPrefix(clean, sys+"/") {
				return true
			}
		}
	}
	return false
}

// hasDotDot 精确判断路径/复合参数中是否存在"目录穿越"分量。
// 必须按路径分量判断"是否等于 .."，而不能用子串匹配：否则 a..b、x..tar.gz、
// -name 'a..b' 这类合法文件名/正则会被误判成穿越而全部拦下。
func hasDotDot(raw string) bool {
	s := unquote(raw)
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ':' || r == ',' || r == '='
	}) {
		if part == ".." {
			return true
		}
	}
	return false
}

// hostSidePaths 从真正的挂载参数中提取"宿主机侧"路径候选：
//   - docker -v host:container[:opts]          → 第一个冒号前的 host 段；
//   - docker --volume=/host:/c                 → 剥离 --volume= 前缀后按 host:container；
//   - docker --mount type=bind,src=/host,dst=/c → 取 src/source 的值（dst/target 是容器侧）。
//
// 命名卷（myvol:/app、src=myvol）也会返回，由调用方按"是否以 / 开头"过滤。
//
// 只识别这几种挂载写法：不能把任意 key=value 都当宿主机路径，否则
// docker run -e FOO=/opt/x 这类环境变量赋值会被误判为越权而拦下。
func hostSidePaths(raw string) []string {
	work := raw
	// 剥离 --volume=/... 、--mount=... 这类"选项=值"前缀
	if strings.HasPrefix(work, "-") {
		if eq := strings.Index(work, "="); eq >= 0 {
			work = work[eq+1:]
		}
	}
	// --mount 风格：k=v,k=v,...（同时含逗号与等号）
	if strings.Contains(work, ",") && strings.Contains(work, "=") {
		var out []string
		for _, part := range strings.Split(work, ",") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			if k == "src" || k == "source" {
				if v := strings.TrimSpace(kv[1]); v != "" {
					out = append(out, unquote(v))
				}
			}
		}
		return out
	}
	// -v 风格 host:container[:opts]
	if i := strings.Index(work, ":"); i >= 0 {
		if h := unquote(strings.TrimSpace(work[:i])); h != "" {
			return []string{h}
		}
	}
	return nil
}

// pathSegments 把复合参数拆成候选路径片段。
// 处理：key=value、docker -v host:container、--mount a=x,b=y、rclone remote:path。
// URL（含 ://）不是本地路径，返回 nil。
func pathSegments(raw string) []string {
	if strings.Contains(raw, "://") {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ':' || r == ',' || r == '='
	})
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		// strings.Fields 不解析 shell 引号，路径片段可能带成对或散落的
		// ' / "。若不剥离，filepath.Clean("'/etc/shadow'") 不再以 /etc
		// 开头，可绕过 protectedDirs 硬封锁（如 cat '/etc/shadow'）。
		s = unquote(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// unquote 去掉 token 里的 shell 引号字符（单引号、双引号）。
// 命令行经 strings.Fields 分词后，引号会原样留在参数里；路径门禁必须
// 在引号剥离后再做 Clean/前缀匹配，否则 /etc 这类系统目录可被引号包住绕过。
// 这里刻意去掉所有引号（含零散的 /etc'/shadow'），比只处理成对引号更稳妥。
func unquote(s string) string {
	if !strings.ContainsAny(s, "'\"") {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\'' || r == '"' {
			return -1
		}
		return r
	}, s)
}

func looksLikePath(arg string) bool {
	if arg == "" || strings.Contains(arg, "://") {
		return false
	}
	return isPathLike(arg)
}

func isPathLike(s string) bool {
	if s == "." || s == ".." {
		return true
	}
	if strings.HasPrefix(s, "-") {
		// 普通选项（-rf、--verbose）不是路径；但 --volume=/host:/c、--mount=...src=/h
		// 这类"选项=值"里可能含宿主机路径，取其 = 之后部分判断。
		if eq := strings.Index(s, "="); eq >= 0 {
			return strings.Contains(s[eq+1:], "/")
		}
		return false
	}
	// 只按"含 /"认定为路径。旧实现还判断 strings.Contains(s,"..")，会把
	// a..b、x..tar.gz 这类合法文件名/grep 正则当成路径，进而误判穿越/越权。
	// 真正的穿越（..、../x、a/../b）已由 contains("/") 与 hasDotDot 覆盖。
	return strings.Contains(s, "/")
}

func suggestRoot(raw, clean string) string {
	if !filepath.IsAbs(clean) {
		return ""
	}
	if strings.HasSuffix(raw, "/") {
		return clean
	}
	base := filepath.Base(clean)
	if strings.Contains(base, ".") {
		return filepath.Dir(clean)
	}
	return clean
}

// splitShellSegments 把复合命令按 ; && || | 换行 拆成独立子命令。
// 引号内的分隔符不拆；命令替换 $()/反引号/进程替换 <( >( 与未闭合引号
// 判定为不安全（ok=false），因为它们能执行任意隐藏命令。
// 重定向 > < 与末尾单个 &（后台）保留语义但不引入新子命令。
func splitShellSegments(cmd string) ([]shellSegment, bool) {
	var segs []shellSegment
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	redirect := false
	end := len(strings.TrimRight(cmd, " \t\r\n"))
	flush := func() {
		t := strings.TrimSpace(cur.String())
		if t != "" {
			segs = append(segs, shellSegment{text: t, redirect: redirect})
		}
		cur.Reset()
		redirect = false
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '`' || (c == '$' && i+1 < len(cmd) && cmd[i+1] == '(') {
				return nil, false
			}
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			cur.WriteByte(c)
			escaped = true
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '`':
			return nil, false
		case '$':
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				return nil, false
			}
			cur.WriteByte(c)
		case '>', '<':
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				return nil, false // 进程替换
			}
			if c == '>' && !(i+1 < len(cmd) && cmd[i+1] == '&') {
				redirect = true // >&2 / 2>&1 是 fd 复制，不算写文件
			}
			cur.WriteByte(c)
		case ';', '\n', '\r', '|':
			flush()
		case '&':
			// 2>&1、>&2、&>file 中的 & 属于重定向；末尾单个 & 是后台执行
			prev := byte(' ')
			for k := i - 1; k >= 0; k-- {
				if cmd[k] != ' ' && cmd[k] != '\t' {
					prev = cmd[k]
					break
				}
			}
			if prev == '>' || (i+1 < len(cmd) && cmd[i+1] == '>') {
				cur.WriteByte(c)
				continue
			}
			if i == end-1 && (i == 0 || cmd[i-1] != '&') {
				continue // 末尾后台符，丢弃即可
			}
			flush() // && 或 cmd1 & cmd2：拆成独立子命令
		default:
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush()
	return segs, true
}

func hasWriteSubcommand(first string, args []string) bool {
	set, ok := writeSubcommands[first]
	if !ok {
		return false
	}
	for _, a := range args {
		if set[a] {
			return true
		}
	}
	return false
}

// stripPrefixes 剥离开头的 sudo/env/nohup/setsid 等包装命令及其选项/变量赋值，
// 返回真实命令字段。若剥离后为空则原样返回，交由白名单判定处理。
func stripPrefixes(fields []string) []string {
	i := 0
	for i < len(fields) && prefixCommands[fields[i]] {
		i++
		for i < len(fields) {
			t := fields[i]
			if t == "--" {
				i++
				break
			}
			if strings.HasPrefix(t, "-") {
				if (t == "-u" || t == "-g" || t == "--user" || t == "--group" || t == "-n" || t == "-c") && i+1 < len(fields) {
					i += 2
				} else {
					i++
				}
				continue
			}
			if strings.Contains(t, "=") { // 环境变量赋值
				i++
				continue
			}
			break
		}
	}
	if i >= len(fields) || i == 0 {
		return fields
	}
	return fields[i:]
}

// expressionCommands 的参数里，单独的 "/" 是运算符而非路径引用：
// strings.Fields 会把 jq '.a / .b' 中的除号拆成独立 token。
var expressionCommands = map[string]bool{
	"jq": true, "awk": true, "bc": true, "expr": true, "perl": true,
}

// dockerContainerCommands 是会"在容器内执行命令"的子命令。其后（容器名/镜像名
// 之后）的路径参数属于容器文件系统，不应按宿主机 roots / protected_dirs 判定；
// 而 -v/--volume/--mount 等宿主机挂载参数出现在容器名之前，仍会正常校验。
var dockerContainerCommands = map[string]bool{
	"exec": true, "run": true, "create": true,
}

// dockerOptionWithValue 是"带独立值"的选项：定位容器名时必须跳过其值，
// 否则 -v /host:/c 的 /host:/c 会被误当成容器名。不在此表的选项视为纯开关。
var dockerOptionWithValue = map[string]bool{
	"-e": true, "--env": true, "--env-file": true,
	"-v": true, "--volume": true, "--mount": true, "--volumes-from": true,
	"-p": true, "--publish": true,
	"-f": true, "--file": true, "--project-directory": true, "--profile": true,
	"--name": true, "--network": true, "--net": true, "--link": true,
	"-w": true, "--workdir": true, "-u": true, "--user": true,
	"--entrypoint": true, "--label": true, "-l": true, "--add-host": true,
	"--restart": true, "--cpus": true, "-m": true, "--memory": true,
	"--shm-size": true, "--health-cmd": true, "--log-opt": true,
	"--device": true, "--cap-add": true, "--cap-drop": true,
	"--security-opt": true, "--tmpfs": true, "--ipc": true, "--pid": true,
	"--uts": true, "--cgroup-parent": true, "--runtime": true,
	"-H": true, "--host": true, "--context": true,
}

// containerContextStart 返回"容器内命令参数"在 args 中的起始下标；
// 不是 docker exec/run/create 这类写法时返回 -1（全部参数照常校验）。
//
// 只做保守的形状解析：漏列某个带值选项最多让容器上下文判定提前/推迟一位，
// 宿主机挂载参数仍会被校验，不会把越权路径放进容器上下文。
func containerContextStart(first string, args []string) int {
	if first != "docker" && first != "docker-compose" {
		return -1
	}
	i := 0
	// 跳过 docker 自身的全局选项（如 -H tcp://...）
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if dockerOptionWithValue[args[i]] {
			i += 2
		} else {
			i++
		}
	}
	// docker compose <subcommand>：先跳过 compose 及其项目级选项
	if i < len(args) && args[i] == "compose" {
		i++
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if dockerOptionWithValue[args[i]] {
				i += 2
			} else {
				i++
			}
		}
	}
	if i >= len(args) || !dockerContainerCommands[args[i]] {
		return -1
	}
	i++
	// 跳过子命令选项（含带值选项），找到容器名 / 镜像名
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		if strings.Contains(a, "=") { // --name=xxx 形式，值在同一 token 内
			i++
			continue
		}
		if dockerOptionWithValue[a] {
			i += 2
		} else {
			i++
		}
	}
	if i >= len(args) {
		return -1
	}
	i++      // 跳过容器名 / 镜像名本身
	return i // 之后即容器内命令及其参数
}

// commandAllowed 判断命令首词是否在白名单内。
// 绝对路径调用（群晖 /var/packages/.../docker、/sbin/ifconfig、/usr/bin/nc 等）
// 按 basename 匹配，根治"同一命令的裸名与每个安装路径都要分别登记"导致的
// TOML 白名单膨胀。白名单放行的是"命令名"而非路径，这是既有意图级门禁边界
// （见 README 安全模型）；命令替换、未闭合引号等已在分段阶段硬拒。
func commandAllowed(allowCommands []string, first string) bool {
	name := unquote(first)
	if slices.Contains(allowCommands, name) {
		return true
	}
	if filepath.IsAbs(name) && slices.Contains(allowCommands, filepath.Base(name)) {
		return true
	}
	return false
}

// scriptRunners 是"会把引号内容当命令/脚本执行"的命令。对它们的引号字面量
// 额外做一次系统目录/穿越检查，防止 sh -c 'cat /etc/shadow'、
// python3 -c "open('/etc/shadow')" 借字符串豁免绕过硬封锁。
var scriptRunners = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"python": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "php": true, "ssh": true, "eval": true, "xargs": true,
}

// patternCommands 的引号参数是"模式 / 表达式 / 输出文本"，不是文件路径。
// sed -i '/ddns-go/d' f、grep 'path=/etc/passwd' f、awk '{print}' f、
// echo "hello world" 之类必须豁免；它们读的是引号里的文本，不是该路径的文件。
// 注意真正的路径参数（cat '...'、ls '...'）不在此列，仍走完整门禁。
var patternCommands = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "sed": true, "awk": true,
	"jq": true, "find": true, "cut": true, "tr": true, "sort": true,
	"uniq": true, "column": true, "paste": true, "diff": true, "strings": true,
	"echo": true, "printf": true, "date": true,
}

// quotedLiteralVerdict 判定成对引号包裹的参数：
//
//	exempt=true  → 只是文本/模式/表达式，跳过路径门禁；
//	hit != ""    → 命中系统目录或穿越，必须拦截；
//	(false, "")  → 是真实路径参数，继续走完整门禁。
//
// 判断顺序刻意把"挂载参数 / 穿越 / 脚本内路径"放在豁免之前，避免加引号绕过。
func quotedLiteralVerdict(raw string, protectedDirs []string, first string) (bool, string) {
	if !isQuotedToken(raw) {
		return false, ""
	}
	s := unquote(raw)
	// 1) 宿主机挂载参数（--mount src=/etc、-v /etc:/c）即便带引号也要校验。
	for _, h := range hostSidePaths(s) {
		if strings.HasPrefix(h, "/") {
			return false, ""
		}
	}
	// 2) 目录穿越一律拦。
	if hasDotDot(s) {
		return true, s
	}
	// 3) curl -d '@/etc/shadow' 之类：@ 前缀是"从文件读取"，按路径处理。
	if strings.HasPrefix(s, "@") {
		p := s[1:]
		if filepath.IsAbs(p) && (isProtected(protectedDirs, p) || hasDotDot(p)) {
			return true, p
		}
		return false, ""
	}
	// 4) 解释器：扫描脚本内容里独立词与内层引号路径，命中即拦。
	if scriptRunners[first] {
		return true, quotedSystemPath(raw, protectedDirs)
	}
	// 5) 模式/文本命令：引号参数一律豁免（路径参数以裸 token 传入，仍受门禁）。
	if patternCommands[first] {
		return true, ""
	}
	// 6) 以 / 开头的是真实路径参数（cat '/etc/shadow'），交给完整门禁。
	if strings.HasPrefix(s, "/") {
		return false, ""
	}
	// 7) 其余纯文本（curl -H 'Content-Type: ...'、curl -d 'file=...'）豁免。
	return true, ""
}

func isQuotedToken(raw string) bool {
	if len(raw) < 2 {
		return false
	}
	q := raw[0]
	return (q == '\'' || q == '"') && raw[len(raw)-1] == q
}

// quotedSystemPath 返回解释器脚本文字里"真正作为路径出现"的系统目录。
// 同时检查两类，避免只查一类被绕过：
//   - 独立词：sh -c 'cat /etc/shadow'、(cat /etc/shadow)；
//   - 内层引号路径：python3 -c "open('/etc/shadow')"、exec(open('/etc/passwd'))。
//
// print('x=/etc/hosts') 里内层引号内容是 x=/etc/hosts，不以 / 开头，
// 不会被误判——这正是"字符串文本"与"路径参数"的分界。
func quotedSystemPath(raw string, protectedDirs []string) string {
	check := func(w string) bool {
		w = strings.TrimSpace(w)
		return filepath.IsAbs(w) && (hasDotDot(w) || isProtected(protectedDirs, w))
	}
	words := strings.FieldsFunc(unquote(raw), func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == ';' || r == '|' || r == '&'
	})
	for _, w := range words {
		w = strings.Trim(w, "()<>\"'`,;")
		if check(w) {
			return w
		}
	}
	for _, inner := range quotedPairs(raw) {
		if check(inner) {
			return inner
		}
	}
	return ""
}

// quotedPairs 提取字符串里所有成对引号包裹的内容（含最外层与内层）。
// 全部交给调用方检查：外层如 open('/etc/shadow') 不以 / 开头自然不命中，
// 内层 /etc/shadow 才是真正需要拦的路径。
func quotedPairs(raw string) []string {
	var out []string
	// 单/双引号各自独立配对：Python 常写成 python3 -c "open('/etc/shadow')"，
	// 外层双引号里嵌单引号路径；若按 shell 语义把内层单引号当普通字符，
	// 就会漏掉真正的路径。这里只做"提取候选文本"，多提取不会造成误拦。
	inS, inD := false, false
	startS, startD := -1, -1
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\'':
			if !inS {
				inS, startS = true, i
			} else {
				inS = false
				out = append(out, raw[startS+1:i])
			}
		case '"':
			if !inD {
				inD, startD = true, i
			} else {
				inD = false
				out = append(out, raw[startD+1:i])
			}
		}
	}
	return out
}

// shellFields 按 shell 语义分词：引号内的空白不切分，引号字符保留在 token 中
// （供 unquote / isQuotedLiteral 判定）。splitShellSegments 已保证引号闭合、
// 且不含命令替换，这里只需处理引号与转义。
//
// 相比 strings.Fields，避免把 echo "hello world /etc/shadow" 拆成
// "hello / world / /etc/shadow" 三个 token，导致最后一段被当成路径命中
// 系统目录硬封锁（旧版误拦的主要来源之一）。
func shellFields(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	started := false
	flush := func() {
		if started {
			out = append(out, cur.String())
			cur.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			started = true
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			started = true
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			started = true
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			// 非引号状态下的反斜杠是 shell 转义符，必须消费掉（只写被转义的
			// 那个字符）。否则 cat \/etc\/shadow 会保留成 \/etc\/shadow，
			// 绝对路径判定失效，而远端 shell 实际执行的是 cat /etc/shadow，
			// 构成绕过系统目录硬封锁的漏洞。
			escaped = true
			started = true
		case '\'':
			cur.WriteByte(c)
			inSingle = true
			started = true
		case '"':
			cur.WriteByte(c)
			inDouble = true
			started = true
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	flush()
	return out
}

func IsWriteCommand(name string) bool { return writeCommands[name] }
