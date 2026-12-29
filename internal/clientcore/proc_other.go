//go:build !windows

package clientcore

import "os/exec"

func hideSubprocessWindow(cmd *exec.Cmd) {}
