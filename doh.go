package main

import (
	"strings"
	"log"

	"golang.org/x/sys/windows/registry"
)

// 브라우저가 자체 DoH를 쓰면 OS DNS 설정을 통째로 무시하므로
// 로컬 DNS 서버를 거치지 않는다. 정책으로 DoH를 꺼야 차단이 실제로 먹는다.
type policyEntry struct {
	Path  string
	Name  string
	Kind  string // "string" | "dword"
	Value string // 적용할 값
	DWord uint32
}

var dohPolicies = []policyEntry{
	{Path: `SOFTWARE\Policies\Google\Chrome`, Name: "DnsOverHttpsMode", Kind: "string", Value: "off"},
	{Path: `SOFTWARE\Policies\Microsoft\Edge`, Name: "DnsOverHttpsMode", Kind: "string", Value: "off"},
	{Path: `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, Name: "Enabled", Kind: "dword", DWord: 0},
	{Path: `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, Name: "Locked", Kind: "dword", DWord: 1},
}

// policyBackup 은 정책을 건드리기 전 상태를 담는다. 차단 종료 시 그대로 되돌린다.
type policyBackup struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Existed    bool   `json:"existed"`
	PrevString string `json:"prev_string"`
	PrevDWord  uint32 `json:"prev_dword"`
	KeyCreated bool   `json:"key_created"`
}

func applyDoHPolicies() []policyBackup {
	return applyPolicies(dohPolicies, "DoH")
}

func applyPolicies(list []policyEntry, label string) []policyBackup {
	backups := make([]policyBackup, 0, len(list))

	for _, p := range list {
		b := policyBackup{Path: p.Path, Name: p.Name, Kind: p.Kind}

		k, openedExisting, err := openOrCreateKey(p.Path)
		if err != nil {
			log.Printf("경고: %s 정책 키 열기 실패 (%s): %v", label, p.Path, err)
			continue
		}
		b.KeyCreated = !openedExisting

		switch p.Kind {
		case "string":
			if v, _, err := k.GetStringValue(p.Name); err == nil {
				b.Existed, b.PrevString = true, v
			}
			if err := k.SetStringValue(p.Name, p.Value); err != nil {
				log.Printf("경고: %s 정책 적용 실패 (%s\\%s): %v", label, p.Path, p.Name, err)
				k.Close()
				continue
			}
		case "dword":
			if v, _, err := k.GetIntegerValue(p.Name); err == nil {
				b.Existed, b.PrevDWord = true, uint32(v)
			}
			if err := k.SetDWordValue(p.Name, p.DWord); err != nil {
				log.Printf("경고: %s 정책 적용 실패 (%s\\%s): %v", label, p.Path, p.Name, err)
				k.Close()
				continue
			}
		}
		k.Close()
		backups = append(backups, b)
	}

	if len(backups) > 0 {
		log.Printf("%s 정책 적용 완료 (%d개 항목)", label, len(backups))
	}
	return backups
}

func restoreDoHPolicies(backups []policyBackup) {
	// 뒤에서부터 되돌려야 우리가 만든 하위 키를 먼저 정리할 수 있다
	for i := len(backups) - 1; i >= 0; i-- {
		b := backups[i]

		k, err := registry.OpenKey(registry.LOCAL_MACHINE, b.Path,
			registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			continue
		}

		if b.Existed {
			switch b.Kind {
			case "string":
				_ = k.SetStringValue(b.Name, b.PrevString)
			case "dword":
				_ = k.SetDWordValue(b.Name, b.PrevDWord)
			}
		} else {
			_ = k.DeleteValue(b.Name)
		}
		k.Close()

		// 우리가 만든 키이고 비었으면 지운다. 단 Chrome/Edge 정책 키는 남겨 둔다:
		// 브라우저가 이 키를 감시하고 있어서, 키를 지우면 해제 변경을 못 알아챌 수 있다.
		if b.KeyCreated && !isBrowserPolicyKey(b.Path) {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, b.Path)
		}
	}
	if len(backups) > 0 {
		log.Printf("DoH 정책 원복 완료 (%d개 항목)", len(backups))
	}
}

func isBrowserPolicyKey(path string) bool {
	return strings.Contains(path, `Policies\Google\Chrome`) || strings.Contains(path, `Policies\Microsoft\Edge`)
}

// openOrCreateKey 는 키를 열고, 기존에 있던 키인지 여부를 함께 반환한다.
func openOrCreateKey(path string) (registry.Key, bool, error) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path,
		registry.SET_VALUE|registry.QUERY_VALUE); err == nil {
		return k, true, nil
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path,
		registry.SET_VALUE|registry.QUERY_VALUE)
	return k, false, err
}
