package main

import (
	"fmt"
	"log"
	"strings"
)

// applyAgentDNS 는 모든 대상 어댑터의 IPv4/IPv6 DNS를 로컬 에이전트로 돌린다.
// 하나라도 실패하면 이미 바꾼 것을 되돌리고 에러를 반환한다 (부분 적용 방지).
func applyAgentDNS(adapters []adapter) error {
	applied := make([]adapter, 0, len(adapters))

	for _, a := range adapters {
		if err := setFamilyStatic(a.Name, "ipv4", "127.0.0.1"); err != nil {
			restoreDNS(applied)
			return fmt.Errorf("%s IPv4 DNS 설정 실패: %w", a.Name, err)
		}
		// IPv6는 환경에 따라 비활성일 수 있으므로 실패해도 치명적으로 보지 않는다.
		if err := setFamilyStatic(a.Name, "ipv6", "::1"); err != nil {
			log.Printf("경고: %s IPv6 DNS 설정 실패 (IPv6 우회 가능성): %v", a.Name, err)
		}
		applied = append(applied, a)
		log.Printf("DNS 적용: %s -> 127.0.0.1 / ::1", a.Name)
	}
	return nil
}

// restoreDNS 는 snapshotDNS 로 기록해 둔 원래 값으로 정확히 되돌린다.
// 원래 고정 DNS를 쓰던 PC를 DHCP로 덮어쓰지 않는 것이 핵심이다.
func restoreDNS(adapters []adapter) {
	for _, a := range adapters {
		restoreFamily(a.Name, "ipv4", a.IPv4Static, a.IPv4Servers)
		restoreFamily(a.Name, "ipv6", a.IPv6Static, a.IPv6Servers)
		log.Printf("DNS 원복 완료: %s", a.Name)
	}
}

func restoreFamily(name, family string, static bool, servers []string) {
	if !static || len(servers) == 0 {
		if err := setFamilyDHCP(name, family); err != nil {
			log.Printf("경고: %s %s DHCP 원복 실패: %v", name, family, err)
		}
		return
	}

	if err := setFamilyStatic(name, family, servers[0]); err != nil {
		log.Printf("경고: %s %s 고정 DNS 원복 실패: %v", name, family, err)
		return
	}
	for i, s := range servers[1:] {
		if err := addFamilyServer(name, family, s, i+2); err != nil {
			log.Printf("경고: %s %s 보조 DNS(%s) 원복 실패: %v", name, family, s, err)
		}
	}
}

func setFamilyStatic(name, family, address string) error {
	out, err := runNetsh("interface", family, "set", "dnsservers",
		"name="+name, "source=static", "address="+address,
		"register=none", "validate=no")
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func setFamilyDHCP(name, family string) error {
	out, err := runNetsh("interface", family, "set", "dnsservers",
		"name="+name, "source=dhcp")
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func addFamilyServer(name, family, address string, index int) error {
	out, err := runNetsh("interface", family, "add", "dnsservers",
		"name="+name, "address="+address,
		fmt.Sprintf("index=%d", index), "validate=no")
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// flushDNSCache 는 OS 레벨 캐시만 지운다. 브라우저 자체 캐시는 지우지 못한다.
func flushDNSCache() {
	if out, err := runCmd("ipconfig", "/flushdns"); err != nil {
		log.Printf("경고: DNS 캐시 비우기 실패: %v (%s)", err, strings.TrimSpace(out))
	}
}
