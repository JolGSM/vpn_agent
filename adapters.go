package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// adapter 는 어댑터 한 개와, 에이전트가 건드리기 "이전" 의 DNS 설정을 담는다.
// 원래 설정을 그대로 돌려놓기 위해 반드시 차단 시작 전에 채워야 한다.
type adapter struct {
	Name        string   `json:"name"`
	GUID        string   `json:"guid"`
	IPv4Static  bool     `json:"ipv4_static"`
	IPv4Servers []string `json:"ipv4_servers"`
	IPv6Static  bool     `json:"ipv6_static"`
	IPv6Servers []string `json:"ipv6_servers"`
}

type psAdapter struct {
	Name          string `json:"Name"`
	InterfaceGuid string `json:"InterfaceGuid"`
}

// listActiveAdapters 는 연결된 물리 어댑터를 찾는다.
// 가상 어댑터(WSL, VMware, Hyper-V)는 -Physical 로 걸러진다.
func listActiveAdapters() ([]adapter, error) {
	if len(adapterOverride) > 0 {
		out := make([]adapter, 0, len(adapterOverride))
		for _, name := range adapterOverride {
			a := adapter{Name: name, GUID: guidForAdapter(name)}
			out = append(out, a)
		}
		return out, nil
	}

	const script = `ConvertTo-Json -Compress -Depth 3 -InputObject @(` +
		`Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | ` +
		`Select-Object Name, InterfaceGuid)`

	out, err := runPowerShell(script)
	if err != nil {
		return nil, fmt.Errorf("어댑터 조회 실패: %w (%s)", err, out)
	}

	var parsed []psAdapter
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, fmt.Errorf("어댑터 목록 파싱 실패: %w (%s)", err, out)
	}

	adapters := make([]adapter, 0, len(parsed))
	for _, p := range parsed {
		if strings.TrimSpace(p.Name) == "" {
			continue
		}
		adapters = append(adapters, adapter{Name: p.Name, GUID: p.InterfaceGuid})
	}
	if len(adapters) == 0 {
		return nil, fmt.Errorf("연결된 물리 어댑터를 찾지 못했습니다")
	}
	return adapters, nil
}

func guidForAdapter(name string) string {
	script := fmt.Sprintf(`(Get-NetAdapter -Name '%s').InterfaceGuid`,
		strings.ReplaceAll(name, "'", "''"))
	out, err := runPowerShell(script)
	if err != nil {
		log.Printf("어댑터 GUID 조회 실패 (%s): %v", name, err)
		return ""
	}
	return strings.TrimSpace(out)
}

// snapshotDNS 는 현재 DNS 설정을 레지스트리에서 읽어 어댑터에 기록한다.
// netsh 출력 파싱은 Windows 표시 언어에 따라 달라지므로 레지스트리를 쓴다.
func snapshotDNS(adapters []adapter) []adapter {
	const (
		v4Base = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`
		v6Base = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\`
	)
	out := make([]adapter, 0, len(adapters))
	for _, a := range adapters {
		if a.GUID != "" {
			a.IPv4Static, a.IPv4Servers = readNameServer(v4Base + a.GUID)
			a.IPv6Static, a.IPv6Servers = readNameServer(v6Base + a.GUID)
		}
		log.Printf("DNS 원복 지점 기록: %s (IPv4 static=%v %v / IPv6 static=%v %v)",
			a.Name, a.IPv4Static, a.IPv4Servers, a.IPv6Static, a.IPv6Servers)
		out = append(out, a)
	}
	return out
}

// readNameServer 는 NameServer 값이 있으면 고정 DNS, 없으면 DHCP로 판단한다.
func readNameServer(path string) (bool, []string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return false, nil
	}
	defer k.Close()

	v, _, err := k.GetStringValue("NameServer")
	if err != nil || strings.TrimSpace(v) == "" {
		return false, nil
	}
	return true, splitServers(v)
}

func splitServers(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
