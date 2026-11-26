package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

const defaultWorkDir = "/var/lib/vgproxy"

func main() {
	workDir := os.Getenv("VGPROXY_DIR")
	if workDir == "" {
		workDir = defaultWorkDir
	}

	if len(os.Args) > 1 && os.Args[1] == "daemon" {
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		dirFlag := fs.String("dir", workDir, "工作目录")
		_ = fs.Parse(os.Args[2:])
		runDaemon(*dirFlag)
		return
	}

	os.Exit(runCLI(workDir, os.Args[1:]))
}

func runDaemon(workDir string) {
	if os.Geteuid() != 0 {
		log.Fatal("vgproxy daemon 需要 root 权限")
	}
	if err := initMainNetns(); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0700); err != nil {
		log.Fatalf("创建工作目录 %s 失败: %v", workDir, err)
	}
	if err := prepareHost(); err != nil {
		log.Fatal(err)
	}

	m := NewManager(workDir)
	m.CleanupStaleNetns()

	ln, err := StartIPCServer(m)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	m.RestoreState()

	stopCh := make(chan struct{})
	go m.WatchHealth(stopCh)

	log.Printf("vgproxy %s daemon 已启动 (工作目录: %s)", version, workDir)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("收到退出信号，正在清理隧道...")
	close(stopCh)
	m.Shutdown()
	_ = os.Remove(socketPath(workDir))
}
