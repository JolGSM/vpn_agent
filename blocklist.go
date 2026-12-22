package main

import (
	"sort"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	blockListMu sync.RWMutex
	blockList   = map[string]bool{}

	blockingEnabled atomic.Bool

	// 사용자가 등록한 (통합된) 도메인. 브라우저 URL 차단 정책에 쓴다.
	userDomains []string
)

// Firefox 카나리 도메인: 이 도메인에 NXDOMAIN을 주면 Firefox가 DoH를 스스로 끈다.
const firefoxCanary = "use-application-dns.net."

// 브라우저/앱이 DoH 서버를 찾을 때 거치는 부트스트랩 호스트.
// 정책이 안 먹는 앱도 여기서 한 번 더 막힌다.
var dohBootstrapHosts = []string{
	"dns.google", "dns.google.com",
	"cloudflare-dns.com", "mozilla.cloudflare-dns.com",
	"chrome.cloudflare-dns.com", "security.cloudflare-dns.com",
	"family.cloudflare-dns.com", "one.one.one.one",
	"dns.quad9.net", "dns9.quad9.net", "dns11.quad9.net",
	"doh.opendns.com", "doh.familyshield.opendns.com",
	"doh.cleanbrowsing.org", "dns.nextdns.io",
	"doh.dns.sb", "dns.adguard.com", "dns-unfiltered.adguard.com",
	"dns.alidns.com", "doh.360.cn", "doh.ffmuc.net",
	"odvr.nic.cz", "doh-de.blahdns.com", "dns.twnic.tw",
}

// normalizeDomain 은 사용자가 넣은 값을 DNS 조회용 FQDN으로 바꾼다.
// "https://youtube.com/watch?v=1", "*.youtube.com", "YouTube.com:443"
// 같은 입력이 모두 "youtube.com." 이 된다.
func normalizeDomain(pattern string) (string, bool) {
	s := strings.TrimSpace(strings.ToLower(pattern))
	if s == "" {
		return "", false
	}

	// 스킴이 있으면 URL로 파싱해 호스트만 꺼낸다
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		} else {
			s = s[strings.Index(s, "://")+3:]
		}
	}

	// 와일드카드 접두사는 떼어낸다 (어차피 하위 도메인까지 매칭된다)
	s = strings.TrimPrefix(s, "*.")

	// 경로/쿼리/프래그먼트 제거
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	// 사용자 정보 제거
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	// 포트 제거 (IPv6 리터럴은 도메인 차단 대상이 아니므로 단순 처리)
	if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")]
	}

	s = strings.Trim(s, ".")
	// www. 는 떼어낸다: www.youtube.com 만 넣어도 youtube.com 전체(m. 등 포함)를 막는다
	if strings.HasPrefix(s, "www.") && strings.Contains(s[4:], ".") {
		s = s[4:]
	}
	if s == "" || !strings.Contains(s, ".") {
		// 점이 없는 값(localhost, 오타)은 차단 대상으로 보지 않는다
		return "", false
	}
	return s + ".", true
}

func setBlockList(patterns []string) int {
	next := make(map[string]bool, len(patterns)+len(dohBootstrapHosts))

	for _, p := range patterns {
		if d, ok := normalizeDomain(p); ok {
			next[d] = true
		}
	}
	// 상위 도메인이 이미 있으면 하위 도메인 규칙은 중복이므로 합친다
	for d := range next {
		for rest := d; ; {
			i := strings.Index(rest, ".")
			if i < 0 || i+1 >= len(rest) {
				break
			}
			rest = rest[i+1:]
			if rest != "." && next[rest] {
				delete(next, d)
				break
			}
		}
	}
	userCount := len(next)
	domains := make([]string, 0, userCount)
	for d := range next {
		domains = append(domains, strings.TrimSuffix(d, "."))
	}
	sort.Strings(domains)

	// DoH 부트스트랩 호스트를 항상 함께 막는다
	for _, h := range dohBootstrapHosts {
		next[h+"."] = true
	}

	blockListMu.Lock()
	blockList = next
	userDomains = domains
	blockListMu.Unlock()

	return userCount
}

// shouldBlock 은 라벨을 하나씩 벗겨가며 맵을 조회한다.
// 전체 목록을 훑던 기존 O(n) 방식과 달리 라벨 수만큼만 조회한다.
func shouldBlock(name string) bool {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}

	if name == firefoxCanary {
		return true
	}

	blockListMu.RLock()
	defer blockListMu.RUnlock()

	for len(name) > 1 {
		if blockList[name] {
			return true
		}
		i := strings.Index(name, ".")
		if i < 0 || i+1 >= len(name) {
			return false
		}
		name = name[i+1:]
	}
	return false
}

func blockListSize() int {
	blockListMu.RLock()
	defer blockListMu.RUnlock()
	return len(blockList)
}

func currentUserDomains() []string {
	blockListMu.RLock()
	defer blockListMu.RUnlock()
	return append([]string(nil), userDomains...)
}
