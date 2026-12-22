package main

import (
	"log"
	"strconv"
	"strings"
)

// 지금 정책에 적용돼 있는 도메인 목록 (controlMu 로 보호)
var appliedURLDomains string

// DNS 차단만으로는 이미 열린 연결(QUIC/HTTP2 재사용)이나 프록시를 거치는 접속을 못 막는다.
// Chrome/Edge 는 URLBlocklist 정책을 실시간으로 반영하므로, 같은 규칙을 정책으로도 건다.
// 도메인 패턴(youtube.com)은 하위 도메인까지 모두 막는다.
var urlBlocklistKeys = []string{
	`SOFTWARE\Policies\Google\Chrome\URLBlocklist`,
	`SOFTWARE\Policies\Microsoft\Edge\URLBlocklist`,
}

func urlPolicyEntries(domains []string) []policyEntry {
	entries := make([]policyEntry, 0, len(domains)*len(urlBlocklistKeys))
	for _, path := range urlBlocklistKeys {
		for i, d := range domains {
			entries = append(entries, policyEntry{
				Path: path, Name: strconv.Itoa(i + 1), Kind: "string", Value: d,
			})
		}
	}
	return entries
}

// syncURLBlocklistLocked 는 현재 규칙으로 URL 차단 정책을 다시 쓴다. controlMu 를 잡고 호출해야 한다.
func syncURLBlocklistLocked() {
	domains := currentUserDomains()
	joined := strings.Join(domains, "\n")

	// 규칙이 그대로면 건드리지 않는다. 주기 신호(60초)마다 지웠다 다시 쓰면
	// 그 사이 Chrome 이 빈 목록을 읽어 차단이 풀린다.
	if len(current.URLBackups) > 0 && joined == appliedURLDomains {
		return
	}

	restoreDoHPolicies(current.URLBackups)
	current.URLBackups = nil
	appliedURLDomains = ""
	if len(domains) > 0 {
		current.URLBackups = applyPolicies(urlPolicyEntries(domains), "URL 차단")
		appliedURLDomains = joined
	}
	if err := saveState(current); err != nil {
		log.Printf("경고: 상태 저장 실패: %v", err)
	}
	refreshBrowserPolicies()
}

// refreshBrowserPolicies 는 브라우저가 정책 변경을 바로 읽도록 그룹 정책 갱신을 알린다(백그라운드).
func refreshBrowserPolicies() {
	go func() {
		if _, err := runCmd("gpupdate", "/target:computer", "/force"); err != nil {
			log.Printf("gpupdate 실패(무시): %v", err)
		}
	}()
}
