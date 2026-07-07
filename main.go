package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"
	"github.com/miekg/dns"
)

//go:embed icon.ico
var iconData []byte

var (
	blockListMu sync.RWMutex
	blockList   = map[string]bool{}
)

func setBlockList(domains []string) {
	blockListMu.Lock()
	defer blockListMu.Unlock()
	blockList = make(map[string]bool)
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, ".")) + "."
		blockList[d] = true
	}
}

// 차단 기능이 켜져있는지 여부 (기본값: 꺼짐)
var blockingEnabled atomic.Bool

const networkAdapter = "Wi-Fi"                  // 본인 어댑터 이름 (Get-NetAdapter로 확인한 이름)
const backendBaseURL = "http://localhost:8006"  // block-service 직접 호출 (게이트웨이 붙으면 :8000으로 변경)

type blockRule struct {
	RuleID     int    `json:"rule_id"`
	UserID     int    `json:"user_id"`
	URLPattern string `json:"url_pattern"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
}

type blockRulesResponse struct {
	Success bool        `json:"success"`
	Data    []blockRule `json:"data"`
}

func fetchBlockRules(token string) ([]string, error) {
	req, err := http.NewRequest("GET", backendBaseURL+"/block-rules", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("백엔드 응답 실패: %d", resp.StatusCode)
	}

	var result blockRulesResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	domains := make([]string, 0, len(result.Data))
	for _, rule := range result.Data {
		if rule.IsActive {
			domains = append(domains, rule.URLPattern)
		}
	}
	return domains, nil
}

func isBlocked(domain string) bool {
	blockListMu.RLock()
	defer blockListMu.RUnlock()
	domain = strings.ToLower(domain)
	for blocked := range blockList {
		if domain == blocked || strings.HasSuffix(domain, "."+blocked) {
			return true
		}
	}
	return false
}

func handleDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)

	if len(r.Question) == 0 {
		w.WriteMsg(msg)
		return
	}

	question := r.Question[0]
	fmt.Println("요청 들어온 도메인:", question.Name)

	// 차단 기능이 꺼져있으면 무조건 통과
	if blockingEnabled.Load() && isBlocked(question.Name) {
		fmt.Println("  -> 차단됨")
		msg.Rcode = dns.RcodeNameError
		w.WriteMsg(msg)
		return
	}

	client := new(dns.Client)
	upstreamResp, _, err := client.Exchange(r, "8.8.8.8:53")
	if err != nil {
		fmt.Println("  -> 업스트림 조회 실패:", err)
		msg.Rcode = dns.RcodeServerFailure
		w.WriteMsg(msg)
		return
	}

	fmt.Println("  -> 통과")
	w.WriteMsg(upstreamResp)
}

// CORS 허용 + 실제 핸들러를 감싸는 함수
func withCORS(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*") // 개발 중엔 전체 허용, 나중에 실제 도메인으로 좁힐 예정
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		if r.Method == http.MethodOptions {
			return
		}
		handler(w, r)
	}
}

func enableSystemDNS() (string, error) {
	cmd := exec.Command("netsh", "interface", "ip", "set", "dns",
		fmt.Sprintf("name=%s", networkAdapter), "static", "127.0.0.1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func disableSystemDNS() (string, error) {
	cmd := exec.Command("netsh", "interface", "ip", "set", "dns",
		fmt.Sprintf("name=%s", networkAdapter), "dhcp")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Windows OS 레벨 DNS 캐시 비우기 (브라우저 자체 캐시는 여기서 못 지움)
func flushDNSCache() (string, error) {
	cmd := exec.Command("ipconfig", "/flushdns")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

type startRequest struct {
	Token string `json:"token"`
}

func handleStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "잘못된 요청", http.StatusBadRequest)
		return
	}

	domains, err := fetchBlockRules(req.Token)
	if err != nil {
		fmt.Println("차단 목록 가져오기 실패:", err)
		http.Error(w, "차단 목록 조회 실패", http.StatusBadGateway)
		return
	}
	setBlockList(domains)

	blockingEnabled.Store(true)
	if out, err := enableSystemDNS(); err != nil {
		fmt.Println("DNS 설정 실패:", err, "| 출력:", out)
	}
	if out, err := flushDNSCache(); err != nil {
		fmt.Println("DNS 캐시 비우기 실패:", err, "| 출력:", out)
	}
	fmt.Println("차단 시작됨, 목록:", domains)
	fmt.Fprintln(w, "started")
}

func handleStop(w http.ResponseWriter, r *http.Request) {
	blockingEnabled.Store(false)
	if out, err := disableSystemDNS(); err != nil {
		fmt.Println("DNS 복구 실패:", err, "| 출력:", out)
	}
	if out, err := flushDNSCache(); err != nil {
		fmt.Println("DNS 캐시 비우기 실패:", err, "| 출력:", out)
	}
	fmt.Println("차단 종료됨 (시스템 DNS -> 자동/DHCP, 캐시 비움)")
	fmt.Fprintln(w, "stopped")
}

func startDNSServer() {
	dns.HandleFunc(".", handleDNSRequest)
	server := &dns.Server{Addr: "127.0.0.1:53", Net: "udp"}
	fmt.Println("DNS 서버 시작: 127.0.0.1:53")
	if err := server.ListenAndServe(); err != nil {
		log.Fatal("DNS 서버 시작 실패:", err)
	}
}

func main() {
	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetIcon(iconData)
	systray.SetTitle("JolGsm Agent")
	systray.SetTooltip("JolGsm 웹 차단 에이전트")

	mStatus := systray.AddMenuItem("상태: 대기 중", "현재 차단 상태")
	mStatus.Disable()
	mQuit := systray.AddMenuItem("종료", "프로그램 종료")

	go startDNSServer()

	go func() {
		http.HandleFunc("/start", withCORS(handleStart))
		http.HandleFunc("/stop", withCORS(handleStop))
		fmt.Println("HTTP API 서버 시작: 127.0.0.1:39281")
		log.Fatal(http.ListenAndServe("127.0.0.1:39281", nil))
	}()

	go func() {
		<-mQuit.ClickedCh
		systray.Quit()
	}()
}

func onExit() {
	// 트레이 아이콘에서 "종료" 눌렀을 때 정리 작업 (지금은 비워둠)
}
