package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/log"
)

// runEmbeddedMihomo 以内嵌子进程模式运行完整 Mihomo Meta 内核（支持 Mieru/Reality/AnyTLS/Hy2/TUIC 与 gVisor TUN fd 接管）。
func runEmbeddedMihomo(workDir, configPath string) int {
	initAndroidTLSAndEnv()
	installAndroidDefaultResolver()

	if workDir != "" {
		if abs, err := filepath.Abs(workDir); err == nil {
			workDir = abs
		}
		C.SetHomeDir(workDir)
	}
	if configPath != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs
		}
		C.SetConfig(configPath)
	} else {
		C.SetConfig(filepath.Join(C.Path.HomeDir(), C.Path.Config()))
	}

	if err := config.Init(C.Path.HomeDir()); err != nil {
		fmt.Fprintf(os.Stderr, "level=fatal msg=\"初始化内核工作目录失败: %v\"\n", err)
		return 1
	}

	if err := hub.Parse(nil); err != nil {
		fmt.Fprintf(os.Stderr, "level=fatal msg=\"加载运行时配置失败: %v\"\n", err)
		return 1
	}
	log.Infoln("ZSP embedded core started successfully")

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return 0
}
