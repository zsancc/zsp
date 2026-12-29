//go:build !windows

package clientcore

import (
	"os/exec"
	"path/filepath"
	"time"
)

func WaitForPIDExit(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	time.Sleep(200 * time.Millisecond)
}

func LaunchUpdatedExecutable(exePath string, args ...string) error {
	cmd := exec.Command(exePath, args...)
	cmd.Dir = filepath.Dir(exePath)
	return cmd.Start()
}
