package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const defaultRepo = "Kazuho0v0/vgproxy"

var repoSlug = defaultRepo

func getRepoSlug() string {
	if v := strings.TrimSpace(os.Getenv("VGPROXY_REPO")); v != "" {
		return v
	}
	return repoSlug
}

func runCLI(workDir string, args []string) int {
	if len(args) == 0 {
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "请使用 root 权限运行 vgproxy")
			return 1
		}
		runInteractiveMenu(workDir)
		return 0
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "version", "-version", "--version":
		fmt.Println("vgproxy " + version)
		return 0
	case "help", "-h", "--help":
		printHelp()
		return 0
	case "status", "list":
		return cmdStatus(workDir)
	case "nodes":
		return cmdNodes(workDir, rest)
	case "add":
		return cmdAdd(workDir, rest)
	case "swap":
		return cmdSwap(workDir, rest)
	case "rm", "del", "stop":
		return cmdRemove(workDir, rest)
	case "test":
		return cmdTest(workDir, rest)
	case "config":
		return cmdConfig(workDir, rest)
	case "logs":
		return cmdLogs(workDir, rest)
	case "service":
		return cmdService(rest)
	case "update":
		return cmdUpdate()
	case "uninstall":
		return cmdUninstall(workDir)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", sub)
		printHelp()
		return 1
	}
}

func printHelp() {
	fmt.Print(`vgproxy - Linux CLI VPNGate -> SOCKS5 代理管理工具

用法:
  vgproxy                       进入交互式管理菜单 (需要 root)
  vgproxy status                查看所有出口隧道状态
  vgproxy nodes [选项]          查看/刷新可用 VPNGate 节点
    --refresh                   强制刷新节点列表
    --country <代码>            按国家代码筛选 (如 JP, KR, US)
    --all                       包含 VPNGate 自营机房节点
    --limit <N>                 显示条数 (默认 30)
  vgproxy add [选项]            新建 SOCKS5 出口
    --country <代码>            按国家自动选最快节点 (如 JP)
    --node <主机名或IP>         指定特定节点
    --port <端口>               本地 SOCKS5 端口 (默认自动从 1080 分配)
    --listen <IP>               监听地址 (默认使用全局设置 127.0.0.1)
    --user <用户名>             SOCKS5 认证用户名
    --pass <密码>               SOCKS5 认证密码
    --pin                       锁定该节点（断线时不自动换同区备用节点）
    --all                       允许从含机房节点中挑选
    --no-wait                   提交后不等待连接就绪
  vgproxy swap <编号> [选项]    为指定出口切换 VPNGate 节点（端口不变）
    --node <主机名或IP>         指定新节点（留空则自动换同区下一个）
    --country <代码>            指定新地区
  vgproxy rm <编号>             停止并删除指定出口
  vgproxy test <编号>           通过 SOCKS5 端口实测出口 IP 与延迟
  vgproxy config <编号> [选项]  修改出口监听地址、端口或认证凭据
    --listen <IP>               修改监听地址
    --port <端口>               修改端口
    --user <用户名> --pass <密码> 设置新凭据
    --regen-auth                重新生成随机用户名和密码
    --clear-auth                关闭认证（仅限 127.0.0.1）
  vgproxy logs [编号]           查看后台日志或指定出口的 OpenVPN 日志
  vgproxy service <start|stop|restart|status|enable|disable>
  vgproxy update                从 GitHub Releases 更新到最新版
  vgproxy uninstall             停止服务并卸载 vgproxy
  vgproxy version               显示版本号
`)
}

func cmdStatus(workDir string) int {
	c := NewIPCClient(workDir)
	var st StatusResp
	if err := c.doJSON("GET", "/v1/status", nil, &st); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	printStatus(&st)
	return 0
}

func printStatus(st *StatusResp) {
	fmt.Printf("\nvgproxy %s  |  母机 IP: %s  |  缓存节点: %d  |  仅家宽: %v  |  自动保活: %v\n",
		st.Version, emptyDash(st.HostIP), st.NodeCount, st.Settings.ResidentialOnly, st.Settings.AutoReconnect)
	if len(st.Tunnels) == 0 {
		fmt.Println("当前没有运行中的出口。")
		return
	}
	fmt.Printf("\n%-4s %-20s %-13s %-15s %-16s %-18s %s\n",
		"编号", "监听地址", "状态", "出口 IP", "地区", "节点", "认证")
	fmt.Println(strings.Repeat("-", 98))
	for _, t := range st.Tunnels {
		listen := fmt.Sprintf("%s:%d", t.ListenAddr, t.Port)
		authStr := "无"
		if t.Cred.Enabled() {
			authStr = t.Cred.User + ":" + t.Cred.Pass
		}
		region := countryLabel(t.Node.CountryCode, t.Node.Country)
		fmt.Printf("#%-3d %-20s %-13s %-15s %-16s %-18s %s\n",
			t.Slot, listen, t.Status, emptyDash(t.ExitIP), region, truncate(t.Node.HostName, 17), authStr)
		if t.Err != "" {
			fmt.Printf("     └─ 提示: %s\n", t.Err)
		}
	}
	fmt.Println()
}

func cmdNodes(workDir string, args []string) int {
	fs := flag.NewFlagSet("nodes", flag.ContinueOnError)
	refresh := fs.Bool("refresh", false, "")
	country := fs.String("country", "", "")
	all := fs.Bool("all", false, "")
	limit := fs.Int("limit", 30, "")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	c := NewIPCClient(workDir)
	q := url.Values{}
	if *refresh {
		q.Set("refresh", "1")
	}
	if *country != "" {
		q.Set("country", strings.ToUpper(*country))
	}
	if *all {
		q.Set("all", "1")
	}
	var nr NodesResp
	if err := c.doJSON("GET", "/v1/nodes?"+q.Encode(), nil, &nr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	printCountries(nr.Countries)
	printNodeTable(nr.Nodes, *limit)
	return 0
}

func printCountries(cs []CountrySummary) {
	if len(cs) == 0 {
		fmt.Println("暂无可用地区。")
		return
	}
	fmt.Println("\n地区可用节点统计:")
	for i, c := range cs {
		fmt.Printf("  %-4s %-16s (%d)", c.Code, c.Name, c.Count)
		if (i+1)%4 == 0 {
			fmt.Println()
		}
	}
	if len(cs)%4 != 0 {
		fmt.Println()
	}
}

func printNodeTable(nodes []Node, limit int) {
	if len(nodes) == 0 {
		fmt.Println("没有匹配的节点。")
		return
	}
	if limit > 0 && len(nodes) > limit {
		nodes = nodes[:limit]
	}
	fmt.Printf("\n%-4s %-22s %-16s %-6s %-9s %-7s %-6s %s\n",
		"序号", "节点名", "IP", "地区", "速度", "延迟", "在线", "类型")
	fmt.Println(strings.Repeat("-", 86))
	for i, n := range nodes {
		typ := "家宽"
		if !n.Residential {
			typ = "机房"
		}
		fmt.Printf("%-4d %-22s %-16s %-6s %6.1fMbps %5dms %5d  %s\n",
			i+1, truncate(n.HostName, 21), n.IP, n.CountryCode, n.SpeedMbps, n.Ping, n.Sessions, typ)
	}
	fmt.Println()
}

func cmdAdd(workDir string, args []string) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	country := fs.String("country", "", "")
	node := fs.String("node", "", "")
	port := fs.Int("port", 0, "")
	listen := fs.String("listen", "", "")
	user := fs.String("user", "", "")
	pass := fs.String("pass", "", "")
	pin := fs.Bool("pin", false, "")
	all := fs.Bool("all", false, "")
	noWait := fs.Bool("no-wait", false, "")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	req := AddTunnelReq{
		CountryCode: *country,
		Port:        *port,
		ListenAddr:  *listen,
		Cred:        SocksCred{User: *user, Pass: *pass},
		PinNode:     *pin,
		IncludeDC:   *all,
	}
	if *node != "" {
		if strings.Count(*node, ".") == 3 && !strings.Contains(*node, "vpn") {
			req.NodeIP = *node
		} else {
			req.NodeHost = *node
		}
	}

	c := NewIPCClient(workDir)
	var created TunnelDTO
	if err := c.doJSON("POST", "/v1/tunnels", req, &created); err != nil {
		fmt.Fprintln(os.Stderr, "创建出口失败:", err)
		return 1
	}
	fmt.Printf("已创建出口 #%d (监听 %s:%d, 初始节点 %s)\n",
		created.Slot, created.ListenAddr, created.Port, created.Node.HostName)
	if created.Cred.Enabled() {
		fmt.Printf("SOCKS5 认证凭据: 用户名=%s  密码=%s\n", created.Cred.User, created.Cred.Pass)
	}
	if *noWait {
		return 0
	}
	return waitTunnelUp(c, created.Slot, 60*time.Second)
}

func waitTunnelUp(c *IPCClient, slot int, maxWait time.Duration) int {
	fmt.Print("正在建立 OpenVPN 隧道")
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		var st StatusResp
		if err := c.doJSON("GET", "/v1/status", nil, &st); err == nil {
			for _, t := range st.Tunnels {
				if t.Slot != slot {
					continue
				}
				if t.Status == "up" {
					fmt.Printf("\n出口 #%d 已就绪！\n", t.Slot)
					fmt.Printf("  SOCKS5 地址: %s:%d\n", t.ListenAddr, t.Port)
					if t.Cred.Enabled() {
						fmt.Printf("  认证凭据   : %s:%s\n", t.Cred.User, t.Cred.Pass)
					} else {
						fmt.Printf("  认证凭据   : 无认证\n")
					}
					fmt.Printf("  出口 IP    : %s (%s / %s)\n", t.ExitIP, t.Node.HostName, countryLabel(t.Node.CountryCode, t.Node.Country))
					return 0
				}
				if t.Status == "failed" {
					fmt.Printf("\n出口 #%d 启动失败: %s\n", t.Slot, t.Err)
					return 1
				}
			}
		}
		fmt.Print(".")
		time.Sleep(2 * time.Second)
	}
	fmt.Println("\n等待就绪超时，后台仍在自动重连，可运行 'vgproxy status' 查看。")
	return 0
}

func cmdSwap(workDir string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: vgproxy swap <编号> [--node 主机名] [--country 代码]")
		return 1
	}
	slot, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "无效编号:", args[0])
		return 1
	}
	fs := flag.NewFlagSet("swap", flag.ContinueOnError)
	node := fs.String("node", "", "")
	country := fs.String("country", "", "")
	noWait := fs.Bool("no-wait", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}

	c := NewIPCClient(workDir)
	var updated TunnelDTO
	err = c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/swap", slot), map[string]string{
		"node_host":    *node,
		"country_code": *country,
	}, &updated)
	if err != nil {
		fmt.Fprintln(os.Stderr, "切换节点失败:", err)
		return 1
	}
	fmt.Printf("出口 #%d 正在切换至 %s（端口 %d 保持不变）\n", updated.Slot, updated.Node.HostName, updated.Port)
	if *noWait {
		return 0
	}
	return waitTunnelUp(c, updated.Slot, 60*time.Second)
}

func cmdRemove(workDir string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: vgproxy rm <编号>")
		return 1
	}
	slot, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "无效编号:", args[0])
		return 1
	}
	c := NewIPCClient(workDir)
	if err := c.doJSON("DELETE", fmt.Sprintf("/v1/tunnels/%d", slot), nil, nil); err != nil {
		fmt.Fprintln(os.Stderr, "删除失败:", err)
		return 1
	}
	fmt.Printf("已停止并删除出口 #%d\n", slot)
	return 0
}

func cmdTest(workDir string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: vgproxy test <编号>")
		return 1
	}
	slot, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "无效编号:", args[0])
		return 1
	}
	c := NewIPCClient(workDir)
	var tr TestResp
	if err := c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/test", slot), nil, &tr); err != nil {
		fmt.Fprintln(os.Stderr, "连通性测试失败:", err)
		return 1
	}
	fmt.Printf("出口 #%d 测试成功 -> 出口 IP: %s, 耗时: %d ms\n", slot, tr.ExitIP, tr.LatencyMs)
	return 0
}

func cmdConfig(workDir string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: vgproxy config <编号> [--listen IP] [--port 端口] [--user U --pass P] [--regen-auth] [--clear-auth]")
		return 1
	}
	slot, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "无效编号:", args[0])
		return 1
	}
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	listen := fs.String("listen", "", "")
	port := fs.Int("port", 0, "")
	user := fs.String("user", "", "")
	pass := fs.String("pass", "", "")
	regen := fs.Bool("regen-auth", false, "")
	clearAuth := fs.Bool("clear-auth", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}

	c := NewIPCClient(workDir)
	var t TunnelDTO
	err = c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/config", slot), UpdateConfigReq{
		ListenAddr: *listen,
		Port:       *port,
		User:       *user,
		Pass:       *pass,
		RegenAuth:  *regen,
		ClearAuth:  *clearAuth,
	}, &t)
	if err != nil {
		fmt.Fprintln(os.Stderr, "更新配置失败:", err)
		return 1
	}
	authStr := "无认证"
	if t.Cred.Enabled() {
		authStr = t.Cred.User + ":" + t.Cred.Pass
	}
	fmt.Printf("出口 #%d 配置已更新: %s:%d (%s)\n", t.Slot, t.ListenAddr, t.Port, authStr)
	return 0
}

func cmdLogs(workDir string, args []string) int {
	if len(args) > 0 {
		slot, err := strconv.Atoi(args[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "无效编号:", args[0])
			return 1
		}
		c := NewIPCClient(workDir)
		var lr LogsResp
		if err := c.doJSON("GET", fmt.Sprintf("/v1/logs/%d?lines=60", slot), nil, &lr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(lr.Content)
		return 0
	}
	if hasSystemd() {
		cmd := exec.Command("journalctl", "-u", "vgproxy", "-n", "60", "--no-pager")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return 1
		}
		return 0
	}
	out, err := os.ReadFile("/var/log/vgproxy.log")
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取日志失败:", err)
		return 1
	}
	fmt.Print(string(out))
	return 0
}

func hasSystemd() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func runServiceAction(action string) error {
	if hasSystemd() {
		cmd := exec.Command("systemctl", action, "vgproxy")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	switch action {
	case "enable":
		return exec.Command("rc-update", "add", "vgproxy", "default").Run()
	case "disable":
		return exec.Command("rc-update", "del", "vgproxy", "default").Run()
	default:
		cmd := exec.Command("rc-service", "vgproxy", action)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: vgproxy service <start|stop|restart|status|enable|disable>")
		return 1
	}
	switch args[0] {
	case "start", "stop", "restart", "status", "enable", "disable":
		if err := runServiceAction(args[0]); err != nil {
			fmt.Fprintln(os.Stderr, "执行失败:", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintln(os.Stderr, "不支持的操作:", args[0])
		return 1
	}
}

func cmdUpdate() int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "更新需要 root 权限")
		return 1
	}
	repo := getRepoSlug()
	arch := runtime.GOARCH
	urlStr := fmt.Sprintf("https://github.com/%s/releases/latest/download/vgproxy-linux-%s.tar.gz", repo, arch)
	fmt.Println("当前版本:", version)
	fmt.Println("正在下载:", urlStr)

	tmpDir, err := os.MkdirTemp("", "vgproxy-upd-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	tgz := tmpDir + "/vgproxy.tar.gz"
	if out, err := exec.Command("curl", "-fsSL", urlStr, "-o", tgz).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "下载失败: %v\n%s\n", err, string(out))
		return 1
	}
	if out, err := exec.Command("tar", "xzf", tgz, "-C", tmpDir).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "解压失败: %v\n%s\n", err, string(out))
		return 1
	}
	_ = runServiceAction("stop")
	if out, err := exec.Command("install", "-m", "755", tmpDir+"/vgproxy", "/usr/local/bin/vgproxy").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "安装失败: %v\n%s\n", err, string(out))
		return 1
	}
	if err := runServiceAction("start"); err != nil {
		fmt.Fprintln(os.Stderr, "重启服务失败:", err)
		return 1
	}
	fmt.Println("更新完成并已重启服务。")
	return 0
}

func cmdUninstall(workDir string) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "卸载需要 root 权限")
		return 1
	}
	fmt.Print("确认完全卸载 vgproxy 及所有出口配置？[y/N]: ")
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() || strings.ToLower(strings.TrimSpace(sc.Text())) != "y" {
		fmt.Println("已取消。")
		return 0
	}
	_ = runServiceAction("stop")
	_ = runServiceAction("disable")
	m := NewManager(workDir)
	m.CleanupStaleNetns()
	_ = os.Remove("/etc/systemd/system/vgproxy.service")
	_ = os.Remove("/etc/init.d/vgproxy")
	if hasSystemd() {
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
	_ = os.RemoveAll(workDir)
	_ = os.Remove("/usr/local/bin/vgproxy")
	fmt.Println("vgproxy 已卸载。")
	return 0
}

// ── Interactive CLI Menu ──────────────────────────────────────────────────────

func runInteractiveMenu(workDir string) {
	sc := bufio.NewScanner(os.Stdin)
	c := NewIPCClient(workDir)

	prompt := func(label string) string {
		fmt.Print(label)
		if !sc.Scan() {
			return ""
		}
		return strings.TrimSpace(sc.Text())
	}
	pause := func() {
		fmt.Print("\n按回车返回主菜单...")
		sc.Scan()
	}

	for {
		fmt.Print("\033[H\033[2J")
		fmt.Println("================================================================")
		fmt.Printf("  vgproxy (%s) - VPNGate SOCKS5 出口命令行管理器\n", version)
		fmt.Println("================================================================")

		var st StatusResp
		if err := c.doJSON("GET", "/v1/status", nil, &st); err != nil {
			fmt.Println("  [!] 后台服务未运行:", err)
		} else {
			printStatus(&st)
		}

		fmt.Println("  1) 浏览并自选 VPNGate 节点新建出口")
		fmt.Println("  2) 按国家快速新建出口（自动选最快节点）")
		fmt.Println("  3) 切换出口节点（保持端口不变）")
		fmt.Println("  4) 停止并删除出口")
		fmt.Println("  5) 刷新 VPNGate 节点列表")
		fmt.Println("  6) 出口连通性测试")
		fmt.Println("  7) 修改出口监听地址 / 端口 / 认证凭据")
		fmt.Println("  8) 全局设置（仅家宽 / 默认监听 / 自动保活 / 检查周期）")
		fmt.Println("  9) 查看运行日志")
		fmt.Println(" 10) 服务管理（启动 / 停止 / 重启 / 自启）")
		fmt.Println(" 11) 更新 / 卸载")
		fmt.Println("  0) 退出")
		fmt.Println("----------------------------------------------------------------")

		choice := prompt("请选择操作 [0-11]: ")
		switch choice {
		case "1":
			menuBrowseAndAdd(c, prompt)
			pause()
		case "2":
			menuQuickAdd(c, prompt)
			pause()
		case "3":
			menuSwap(c, prompt)
			pause()
		case "4":
			s := prompt("请输入要删除的出口编号: ")
			if slot, err := strconv.Atoi(s); err == nil {
				if err := c.doJSON("DELETE", fmt.Sprintf("/v1/tunnels/%d", slot), nil, nil); err != nil {
					fmt.Println("删除失败:", err)
				} else {
					fmt.Printf("已停止并删除出口 #%d\n", slot)
				}
			}
			pause()
		case "5":
			fmt.Println("正在刷新 VPNGate 节点列表...")
			var nr NodesResp
			if err := c.doJSON("GET", "/v1/nodes?refresh=1", nil, &nr); err != nil {
				fmt.Println("刷新失败:", err)
			} else {
				fmt.Printf("刷新成功，共获取 %d 个可用节点。\n", len(nr.Nodes))
				printCountries(nr.Countries)
			}
			pause()
		case "6":
			s := prompt("请输入要测试的出口编号: ")
			if slot, err := strconv.Atoi(s); err == nil {
				fmt.Println("正在通过 SOCKS5 端口发起实时探测...")
				var tr TestResp
				if err := c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/test", slot), nil, &tr); err != nil {
					fmt.Println("测试失败:", err)
				} else {
					fmt.Printf("测试成功！出口 IP: %s, 延迟: %d ms\n", tr.ExitIP, tr.LatencyMs)
				}
			}
			pause()
		case "7":
			menuConfigTunnel(c, prompt)
			pause()
		case "8":
			menuSettings(c, prompt)
			pause()
		case "9":
			s := prompt("输入出口编号查看 OpenVPN 日志（留空查看主服务日志）: ")
			if s == "" {
				_ = cmdLogs(workDir, nil)
			} else {
				_ = cmdLogs(workDir, []string{s})
			}
			pause()
		case "10":
			fmt.Println("  a) 启动  b) 停止  c) 重启  d) 开启自启  e) 关闭自启")
			act := strings.ToLower(prompt("选择: "))
			mapAct := map[string]string{"a": "start", "b": "stop", "c": "restart", "d": "enable", "e": "disable"}
			if realAct, ok := mapAct[act]; ok {
				if err := runServiceAction(realAct); err != nil {
					fmt.Println("执行失败:", err)
				} else {
					fmt.Println("操作成功。")
				}
			}
			pause()
		case "11":
			fmt.Println("  1) 在线更新到最新版本  2) 卸载 vgproxy")
			sub := prompt("选择: ")
			if sub == "1" {
				_ = cmdUpdate()
			} else if sub == "2" {
				if cmdUninstall(workDir) == 0 {
					return
				}
			}
			pause()
		case "0", "q", "exit":
			return
		}
	}
}

func pickNodeInteractive(c *IPCClient, prompt func(string) string) (Node, bool) {
	var nr NodesResp
	if err := c.doJSON("GET", "/v1/nodes", nil, &nr); err != nil {
		fmt.Println("获取节点失败:", err)
		return Node{}, false
	}
	printCountries(nr.Countries)
	cc := strings.ToUpper(prompt("\n输入国家代码筛选 (如 JP/KR/US，留空显示全部): "))
	includeDC := strings.ToLower(prompt("是否包含自营机房节点？[y/N]: ")) == "y"

	q := url.Values{}
	if cc != "" {
		q.Set("country", cc)
	}
	if includeDC {
		q.Set("all", "1")
	}
	if err := c.doJSON("GET", "/v1/nodes?"+q.Encode(), nil, &nr); err != nil {
		fmt.Println("获取节点失败:", err)
		return Node{}, false
	}
	if len(nr.Nodes) == 0 {
		fmt.Println("没有符合条件的节点。")
		return Node{}, false
	}

	const pageSize = 20
	page := 0
	for {
		start := page * pageSize
		end := start + pageSize
		if end > len(nr.Nodes) {
			end = len(nr.Nodes)
		}
		fmt.Printf("\n共 %d 个节点，当前显示 %d-%d:\n", len(nr.Nodes), start+1, end)
		fmt.Printf("%-4s %-22s %-16s %-6s %-9s %-7s %-6s %s\n",
			"序号", "节点名", "IP", "地区", "速度", "延迟", "在线", "类型")
		fmt.Println(strings.Repeat("-", 86))
		for i := start; i < end; i++ {
			n := nr.Nodes[i]
			typ := "家宽"
			if !n.Residential {
				typ = "机房"
			}
			fmt.Printf("%-4d %-22s %-16s %-6s %6.1fMbps %5dms %5d  %s\n",
				i+1, truncate(n.HostName, 21), n.IP, n.CountryCode, n.SpeedMbps, n.Ping, n.Sessions, typ)
		}
		sel := prompt("输入节点序号选择 (n 下一页, p 上一页, q 取消): ")
		switch strings.ToLower(sel) {
		case "n":
			if end < len(nr.Nodes) {
				page++
			}
		case "p":
			if page > 0 {
				page--
			}
		case "q", "":
			return Node{}, false
		default:
			idx, err := strconv.Atoi(sel)
			if err == nil && idx >= 1 && idx <= len(nr.Nodes) {
				return nr.Nodes[idx-1], true
			}
			fmt.Println("序号无效。")
		}
	}
}

func promptListenAndPort(prompt func(string) string) (listenAddr string, port int, cred SocksCred, ok bool) {
	pStr := prompt("SOCKS5 端口 (留空自动从 1080 分配): ")
	if pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			fmt.Println("端口无效。")
			return "", 0, SocksCred{}, false
		}
		port = p
	}
	listenAddr = prompt("监听地址 (留空使用默认 127.0.0.1，公网请填 0.0.0.0): ")
	if listenAddr != "" && !isLoopbackAddr(listenAddr) {
		fmt.Println("检测到非回环地址，将强制启用用户名/密码认证（留空则自动生成强随机凭据）。")
		u := prompt("认证用户名 (留空自动生成): ")
		if u != "" {
			pw := prompt("认证密码: ")
			cred = SocksCred{User: u, Pass: pw}
		}
	} else {
		u := prompt("是否设置认证用户名 (直接回车不启用认证): ")
		if u != "" {
			pw := prompt("认证密码: ")
			cred = SocksCred{User: u, Pass: pw}
		}
	}
	return listenAddr, port, cred, true
}

func menuBrowseAndAdd(c *IPCClient, prompt func(string) string) {
	node, ok := pickNodeInteractive(c, prompt)
	if !ok {
		return
	}
	listenAddr, port, cred, ok := promptListenAndPort(prompt)
	if !ok {
		return
	}
	pin := strings.ToLower(prompt("掉线时是否锁定此节点（n 允许自动切换同区备用节点）[y/N]: ")) == "y"

	var created TunnelDTO
	err := c.doJSON("POST", "/v1/tunnels", AddTunnelReq{
		NodeHost:   node.HostName,
		NodeIP:     node.IP,
		Port:       port,
		ListenAddr: listenAddr,
		Cred:       cred,
		PinNode:    pin,
	}, &created)
	if err != nil {
		fmt.Println("创建失败:", err)
		return
	}
	_ = waitTunnelUp(c, created.Slot, 60*time.Second)
}

func menuQuickAdd(c *IPCClient, prompt func(string) string) {
	var nr NodesResp
	if err := c.doJSON("GET", "/v1/nodes", nil, &nr); err == nil {
		printCountries(nr.Countries)
	}
	cc := strings.ToUpper(prompt("\n输入国家代码 (如 JP/KR/US，留空全局选最快): "))
	listenAddr, port, cred, ok := promptListenAndPort(prompt)
	if !ok {
		return
	}
	var created TunnelDTO
	err := c.doJSON("POST", "/v1/tunnels", AddTunnelReq{
		CountryCode: cc,
		Port:        port,
		ListenAddr:  listenAddr,
		Cred:        cred,
	}, &created)
	if err != nil {
		fmt.Println("创建失败:", err)
		return
	}
	_ = waitTunnelUp(c, created.Slot, 60*time.Second)
}

func menuSwap(c *IPCClient, prompt func(string) string) {
	s := prompt("请输入要切换节点的出口编号: ")
	slot, err := strconv.Atoi(s)
	if err != nil {
		return
	}
	mode := prompt("1) 自动换同地区下一个最快节点  2) 手动浏览列表挑选节点 [1/2]: ")
	var targetHost string
	if mode == "2" {
		node, ok := pickNodeInteractive(c, prompt)
		if !ok {
			return
		}
		targetHost = node.HostName
	}
	var updated TunnelDTO
	err = c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/swap", slot), map[string]string{
		"node_host": targetHost,
	}, &updated)
	if err != nil {
		fmt.Println("切换失败:", err)
		return
	}
	_ = waitTunnelUp(c, updated.Slot, 60*time.Second)
}

func menuConfigTunnel(c *IPCClient, prompt func(string) string) {
	s := prompt("请输入要修改的出口编号: ")
	slot, err := strconv.Atoi(s)
	if err != nil {
		return
	}
	listen := prompt("新监听地址 (如 127.0.0.1 或 0.0.0.0，留空不改): ")
	portStr := prompt("新端口 (留空不改): ")
	port, _ := strconv.Atoi(portStr)
	fmt.Println("认证操作: 1) 保持不变  2) 自动生成随机账密  3) 自定义账密  4) 关闭认证(仅127.0.0.1)")
	authAct := prompt("选择 [1-4]: ")
	req := UpdateConfigReq{ListenAddr: listen, Port: port}
	switch authAct {
	case "2":
		req.RegenAuth = true
	case "3":
		req.User = prompt("新用户名: ")
		req.Pass = prompt("新密码: ")
	case "4":
		req.ClearAuth = true
	}
	var t TunnelDTO
	if err := c.doJSON("POST", fmt.Sprintf("/v1/tunnels/%d/config", slot), req, &t); err != nil {
		fmt.Println("修改失败:", err)
		return
	}
	authStr := "无认证"
	if t.Cred.Enabled() {
		authStr = t.Cred.User + ":" + t.Cred.Pass
	}
	fmt.Printf("出口 #%d 已更新: %s:%d (%s)\n", t.Slot, t.ListenAddr, t.Port, authStr)
}

func menuSettings(c *IPCClient, prompt func(string) string) {
	var cur Settings
	if err := c.doJSON("GET", "/v1/settings", nil, &cur); err != nil {
		fmt.Println("读取设置失败:", err)
		return
	}
	fmt.Printf("\n当前全局设置:\n  1. 默认监听地址: %s\n  2. 仅使用家宽节点: %v\n  3. 断线自动保活重连: %v\n  4. 健康检查间隔(秒): %d\n",
		cur.DefaultListenAddr, cur.ResidentialOnly, cur.AutoReconnect, cur.HealthIntervalSec)

	if v := prompt("默认监听地址 (留空保持): "); v != "" {
		cur.DefaultListenAddr = v
	}
	if v := strings.ToLower(prompt("仅使用家宽节点 [y/n，留空保持]: ")); v == "y" || v == "n" {
		cur.ResidentialOnly = v == "y"
	}
	if v := strings.ToLower(prompt("断线自动保活重连 [y/n，留空保持]: ")); v == "y" || v == "n" {
		cur.AutoReconnect = v == "y"
	}
	if v := prompt("健康检查间隔秒数 (5-300，留空保持): "); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cur.HealthIntervalSec = n
		}
	}

	var updated Settings
	if err := c.doJSON("POST", "/v1/settings", cur, &updated); err != nil {
		fmt.Println("保存设置失败:", err)
		return
	}
	fmt.Printf("已保存设置: %+v\n", updated)
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
