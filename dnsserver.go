package main

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

var (
	dnsServersMu sync.Mutex
	dnsServers   []*dns.Server

	// DNS 서버가 실제로 떠 있는지. 떠 있지 않은데 시스템 DNS를
	// 127.0.0.1 로 돌리면 이름 해석이 전부 실패해 인터넷이 끊긴다.
	dnsReady atomic.Bool
)

// startDNSServers 는 UDP/TCP 를 IPv4/IPv6 양쪽에 띄운다.
// TCP가 없으면 응답이 잘린 질의가 그냥 실패하고, IPv6가 없으면 우회된다.
func startDNSServers() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", handleDNSRequest)

	targets := []struct{ addr, network string }{
		{dnsAddrV4, "udp"},
		{dnsAddrV4, "tcp"},
		{dnsAddrV6, "udp"},
		{dnsAddrV6, "tcp"},
	}

	var v4Err error
	var started int

	for _, t := range targets {
		srv := &dns.Server{Addr: t.addr, Net: t.network, Handler: mux}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }

		errCh := make(chan error, 1)
		go func() { errCh <- srv.ListenAndServe() }()

		select {
		case <-ready:
			dnsServersMu.Lock()
			dnsServers = append(dnsServers, srv)
			dnsServersMu.Unlock()
			started++
			log.Printf("DNS 서버 시작: %s (%s)", t.addr, t.network)
		case err := <-errCh:
			log.Printf("DNS 서버 시작 실패: %s (%s): %v", t.addr, t.network, err)
			// IPv6는 비활성 환경이 흔하므로 IPv4 실패만 치명적으로 본다
			if t.addr == dnsAddrV4 && v4Err == nil {
				v4Err = err
			}
		}
	}

	if v4Err != nil {
		return fmt.Errorf("IPv4 DNS 서버를 띄우지 못했습니다 (53번 포트 사용 중이거나 관리자 권한 없음): %w", v4Err)
	}
	if started == 0 {
		return fmt.Errorf("DNS 서버를 하나도 띄우지 못했습니다")
	}

	dnsReady.Store(true)
	return nil
}

func shutdownDNSServers() {
	dnsServersMu.Lock()
	servers := dnsServers
	dnsServers = nil
	dnsServersMu.Unlock()

	dnsReady.Store(false)

	for _, srv := range servers {
		if err := srv.Shutdown(); err != nil {
			log.Printf("DNS 서버 종료 실패 (%s/%s): %v", srv.Addr, srv.Net, err)
		}
	}
}

func handleDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)
	msg.RecursionAvailable = true

	if len(r.Question) == 0 {
		msg.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(msg)
		return
	}

	name := strings.ToLower(r.Question[0].Name)

	if blockingEnabled.Load() && shouldBlock(name) {
		log.Printf("차단: %s", name)
		msg.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(msg)
		return
	}

	if debugLogging {
		log.Printf("통과: %s", name)
	}

	network := "udp"
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		network = "tcp"
	}

	resp, err := exchangeUpstream(r, network)
	if err != nil {
		log.Printf("업스트림 조회 실패 (%s): %v", name, err)
		msg.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(msg)
		return
	}

	resp.Id = r.Id
	_ = w.WriteMsg(resp)
}

// exchangeUpstream 은 업스트림을 순서대로 시도한다.
// 하나가 막힌 망에서도 다음 서버로 넘어간다.
func exchangeUpstream(r *dns.Msg, network string) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Timeout: dnsTimeout}

	var lastErr error
	for _, upstream := range upstreamDNS {
		resp, _, err := client.Exchange(r, upstream)
		if err != nil {
			lastErr = err
			continue
		}

		// UDP 응답이 잘렸으면 TCP로 다시 물어본다
		if resp.Truncated && network == "udp" {
			tcpClient := &dns.Client{Net: "tcp", Timeout: dnsTimeout}
			if tcpResp, _, tcpErr := tcpClient.Exchange(r, upstream); tcpErr == nil {
				return tcpResp, nil
			}
		}
		return resp, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("사용 가능한 업스트림 DNS가 없습니다")
	}
	return nil, lastErr
}
