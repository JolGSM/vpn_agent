package main

import "testing"

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"youtube.com", "youtube.com.", true},
		{"YouTube.COM", "youtube.com.", true},
		{"  youtube.com  ", "youtube.com.", true},
		{"youtube.com.", "youtube.com.", true},
		{"https://youtube.com/", "youtube.com.", true},
		{"https://www.youtube.com/watch?v=abc#t=1", "youtube.com.", true},
		{"http://youtube.com:8080/path", "youtube.com.", true},
		{"*.youtube.com", "youtube.com.", true},
		{"youtube.com:443", "youtube.com.", true},
		{"user@youtube.com", "youtube.com.", true},
		// 차단 대상으로 볼 수 없는 입력
		{"", "", false},
		{"   ", "", false},
		{"localhost", "", false},
		{"오타", "", false},
	}

	for _, c := range cases {
		got, ok := normalizeDomain(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("normalizeDomain(%q) = (%q, %v), want (%q, %v)",
				c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestShouldBlockMatchesSubdomains(t *testing.T) {
	setBlockList([]string{"youtube.com", "https://www.instagram.com/"})
	blockingEnabled.Store(true)
	t.Cleanup(func() { blockingEnabled.Store(false); setBlockList(nil) })

	blocked := []string{
		"youtube.com.",
		"www.youtube.com.",
		"m.youtube.com.",
		"a.b.c.youtube.com.",
		"YOUTUBE.COM.",
		"youtube.com", // 끝 점이 없어도 매칭돼야 한다
		"www.instagram.com.",
		"instagram.com.", // www. 는 자동으로 떼어내므로 상위 도메인도 차단
	}
	for _, d := range blocked {
		if !shouldBlock(d) {
			t.Errorf("shouldBlock(%q) = false, 차단되어야 함", d)
		}
	}

	allowed := []string{
		"google.com.",
		"notyoutube.com.", // 접미사만 비슷한 도메인은 통과해야 한다
		"youtube.com.evil.com.",
	}
	for _, d := range allowed {
		if shouldBlock(d) {
			t.Errorf("shouldBlock(%q) = true, 통과되어야 함", d)
		}
	}
}

func TestShouldBlockDoHBootstrapAndCanary(t *testing.T) {
	setBlockList(nil)
	t.Cleanup(func() { setBlockList(nil) })

	// 사용자 규칙이 하나도 없어도 DoH 부트스트랩은 막혀야 한다
	for _, d := range []string{"dns.google.", "cloudflare-dns.com.", "mozilla.cloudflare-dns.com."} {
		if !shouldBlock(d) {
			t.Errorf("shouldBlock(%q) = false, DoH 호스트는 차단되어야 함", d)
		}
	}

	// Firefox 카나리: NXDOMAIN을 받아야 Firefox가 DoH를 끈다
	if !shouldBlock(firefoxCanary) {
		t.Errorf("Firefox 카나리 도메인이 차단되지 않음")
	}
}

func TestSetBlockListCountsOnlyUserRules(t *testing.T) {
	t.Cleanup(func() { setBlockList(nil) })

	n := setBlockList([]string{"youtube.com", "not a domain", "", "https://instagram.com"})
	if n != 2 {
		t.Errorf("사용자 규칙 수 = %d, want 2", n)
	}
	if blockListSize() <= n {
		t.Errorf("전체 항목 수(%d)가 사용자 규칙 수(%d)보다 커야 함 (DoH 호스트 포함)",
			blockListSize(), n)
	}
}

func TestSplitServers(t *testing.T) {
	got := splitServers("8.8.8.8,1.1.1.1 9.9.9.9;")
	want := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"}
	if len(got) != len(want) {
		t.Fatalf("splitServers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("splitServers[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSetBlockListConsolidates(t *testing.T) {
	t.Cleanup(func() { setBlockList(nil) })
	n := setBlockList([]string{"www.youtube.com", "youtube.com", "m.youtube.com", "https://www.instagram.com/"})
	if n != 2 {
		t.Fatalf("규칙 수 = %d, 2 기대", n)
	}
	for _, name := range []string{"youtube.com.", "www.youtube.com.", "m.youtube.com.", "instagram.com."} {
		if !shouldBlock(name) {
			t.Errorf("%s 가 차단되어야 함", name)
		}
	}
}
