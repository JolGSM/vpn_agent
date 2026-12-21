package main

import (
	"os/exec"
	"strings"
	"syscall"
)

// 콘솔 창이 깜빡이지 않게 숨겨서 실행한다
const createNoWindow = 0x08000000

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runPowerShell(script string) (string, error) {
	return runCmd("powershell", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-Command", script)
}

func runNetsh(args ...string) (string, error) {
	return runCmd("netsh", args...)
}
