package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// 웹에서 호출하는 로컬 에이전트 API
	apiAddr = "127.0.0.1:39281"

	// DNS 서버 바인딩 주소 (IPv6도 같이 열어야 IPv6 우회가 막힌다)
	dnsAddrV4 = "127.0.0.1:53"
	dnsAddrV6 = "[::1]:53"

	// 차단 중 주기적으로 규칙을 다시 받아오는 간격
	ruleRefreshInterval = 2 * time.Minute

	// 웹 화면이 보내는 신호(/start 재호출)가 이 시간 동안 없으면 차단을 스스로 푼다.
	// 탭을 닫거나 브라우저가 죽어서 해제 요청이 안 와도 차단이 영구히 남지 않게 하는 안전장치.
	heartbeatTimeout       = 3 * time.Minute
	heartbeatCheckInterval = 30 * time.Second

	backendTimeout = 5 * time.Second
	dnsTimeout     = 3 * time.Second
)

var (
	// 게이트웨이 경유 (block-service 직접 호출에서 전환)
	backendBaseURL = envOr("JOLGSM_BACKEND_URL", "https://jolgsm.https.gsmsv.site/backend")

	// 업스트림 DNS: 앞에서부터 순서대로 시도한다
	upstreamDNS = envList("JOLGSM_UPSTREAM_DNS", []string{
		"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53",
	})

	// 로컬 API 호출을 허용할 Origin (CORS * 대신 화이트리스트)
	allowedOrigins = envList("JOLGSM_ALLOWED_ORIGINS", []string{
		"http://localhost:3000", "http://127.0.0.1:3000",
		"http://localhost:5173", "http://127.0.0.1:5173",
		"https://jolgsm.https.gsmsv.site",
	})

	// 어댑터 수동 지정 (비우면 자동 탐지)
	adapterOverride = envList("JOLGSM_ADAPTERS", nil)

	// 질의 로그를 남길지 여부 (기본 꺼짐: 방문 도메인이 전부 기록되므로)
	debugLogging = strings.EqualFold(envOr("JOLGSM_DEBUG", ""), "1")
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envList(key string, def []string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return def
	}
	return out
}

func dataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "JolGsmAgent")
}

func statePath() string   { return filepath.Join(dataDir(), "state.json") }
func logFilePath() string { return filepath.Join(dataDir(), "agent.log") }
