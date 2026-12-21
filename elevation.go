package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// isAdmin 은 현재 프로세스가 관리자 권한인지 확인한다.
// 53번 포트 바인딩과 netsh, 레지스트리 정책 모두 관리자 권한이 필요하다.
func isAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)

	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

// relaunchAsAdmin 은 UAC 승격 요청과 함께 자기 자신을 다시 실행한다.
// 매니페스트 없이도 동작하므로 별도 빌드 도구가 필요 없다.
func relaunchAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	cwd, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	if err != nil {
		return err
	}

	const swNormal = 1
	return windows.ShellExecute(0, verb, exePtr, args, cwd, swNormal)
}
