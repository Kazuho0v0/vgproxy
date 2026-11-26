package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"

	"golang.org/x/sys/unix"
)

// mainNetns holds the host's original network namespace fd opened at startup.
var mainNetns *os.File

// initMainNetns captures the process's initial network namespace before any tunnel exists.
func initMainNetns() error {
	f, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("记录母机网络命名空间失败: %w", err)
	}
	mainNetns = f
	return nil
}

// inMainNetns executes fn on a locked OS thread guaranteed to be in the host network namespace.
func inMainNetns(fn func() error) error {
	if mainNetns == nil {
		return fn()
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Setns(int(mainNetns.Fd()), unix.CLONE_NEWNET); err != nil {
			// Do not unlock OS thread if Setns fails so Go discards the tainted thread.
			errc <- fmt.Errorf("切回母机网络命名空间失败: %w", err)
			return
		}
		err := fn()
		runtime.UnlockOSThread()
		errc <- err
	}()
	return <-errc
}

func cmdRun(cmd *exec.Cmd) error {
	return inMainNetns(cmd.Run)
}

func cmdStart(cmd *exec.Cmd) error {
	return inMainNetns(cmd.Start)
}

func cmdOutput(cmd *exec.Cmd) ([]byte, error) {
	var out []byte
	err := inMainNetns(func() error {
		var e error
		out, e = cmd.Output()
		return e
	})
	return out, err
}

func cmdCombined(cmd *exec.Cmd) ([]byte, error) {
	var out []byte
	err := inMainNetns(func() error {
		var e error
		out, e = cmd.CombinedOutput()
		return e
	})
	return out, err
}

func listenInMainNetns(network, addr string) (net.Listener, error) {
	var ln net.Listener
	err := inMainNetns(func() error {
		var e error
		ln, e = net.Listen(network, addr)
		return e
	})
	return ln, err
}

func listenUDPInMainNetns(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	var conn *net.UDPConn
	err := inMainNetns(func() error {
		var e error
		conn, e = net.ListenUDP(network, laddr)
		return e
	})
	return conn, err
}
