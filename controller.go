package main

import (
	"fmt"
	"log"
	"sync"
	"time"
)

var (
	controlMu   sync.Mutex
	current     agentState
	refreshStop chan struct{}

	stateChangeMu sync.Mutex
	onStateChange func(blocking bool, ruleCount int)
)

func setStateChangeHandler(fn func(blocking bool, ruleCount int)) {
	stateChangeMu.Lock()
	defer stateChangeMu.Unlock()
	onStateChange = fn
}

// startBlocking 은 차단을 켠다.
// 중간에 실패하면 이미 바꾼 설정을 전부 되돌리고 에러를 반환한다.
func startBlocking(token string) error {
	controlMu.Lock()
	defer controlMu.Unlock()

	if blockingEnabled.Load() {
		return fmt.Errorf("이미 차단 중입니다")
	}

	// DNS 서버가 떠 있지 않으면 시스템 DNS를 돌리는 순간 인터넷이 끊긴다
	if !dnsReady.Load() {
		return fmt.Errorf("DNS 서버가 실행 중이 아닙니다 (53번 포트 사용 중이거나 관리자 권한 없음)")
	}

	userID, err := userIDFromToken(token)
	if err != nil {
		return err
	}

	// 백엔드가 200을 주면 토큰이 유효하다는 뜻이다
	domains, err := fetchBlockRules(token)
	if err != nil {
		return err
	}

	adapters, err := listActiveAdapters()
	if err != nil {
		return err
	}
	adapters = snapshotDNS(adapters)

	dohBackups := applyDoHPolicies()

	// DNS를 건드리기 '전에' 상태를 기록해야 중간에 죽어도 복구할 수 있다
	st := agentState{Blocking: true, Adapters: adapters, DoHBackups: dohBackups, UserID: userID}
	if err := saveState(st); err != nil {
		restoreDoHPolicies(dohBackups)
		return fmt.Errorf("상태 저장 실패: %w", err)
	}

	if err := applyAgentDNS(adapters); err != nil {
		// 롤백: 차단이 안 걸렸는데 걸린 것처럼 보이면 안 된다
		restoreDoHPolicies(dohBackups)
		clearState()
		return err
	}

	ruleCount := setBlockList(domains)
	blockingEnabled.Store(true)
	current = st
	flushDNSCache()
	startRuleRefresh(token)

	log.Printf("차단 시작 (user=%d, 사용자 규칙 %d개, 전체 항목 %d개)",
		userID, ruleCount, blockListSize())
	notifyStateChange(true, ruleCount)
	return nil
}

func stopBlocking() {
	controlMu.Lock()
	defer controlMu.Unlock()
	stopBlockingLocked()
}

func stopBlockingLocked() {
	if !blockingEnabled.Load() && len(current.Adapters) == 0 {
		return
	}

	stopRuleRefresh()
	blockingEnabled.Store(false)

	restoreDNS(current.Adapters)
	restoreDoHPolicies(current.DoHBackups)
	flushDNSCache()
	clearState()

	current = agentState{}
	setBlockList(nil)

	log.Printf("차단 종료 (시스템 DNS 원복, 캐시 비움)")
	notifyStateChange(false, 0)
}

func currentUserID() int {
	controlMu.Lock()
	defer controlMu.Unlock()
	return current.UserID
}

// startRuleRefresh 는 차단 중 주기적으로 규칙을 다시 받아온다.
// 공부 중에 규칙이 추가돼도 반영되게 하기 위한 것.
func startRuleRefresh(token string) {
	refreshStop = make(chan struct{})

	go func(stop <-chan struct{}) {
		ticker := time.NewTicker(ruleRefreshInterval)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				domains, err := fetchBlockRules(token)
				if err != nil {
					// 실패해도 기존 목록을 유지한다 (차단이 풀리면 안 되므로)
					log.Printf("규칙 갱신 실패, 기존 목록 유지: %v", err)
					continue
				}
				count := setBlockList(domains)
				log.Printf("규칙 갱신 완료 (사용자 규칙 %d개)", count)
				notifyStateChange(true, count)
			}
		}
	}(refreshStop)
}

func stopRuleRefresh() {
	if refreshStop != nil {
		close(refreshStop)
		refreshStop = nil
	}
}

func notifyStateChange(blocking bool, ruleCount int) {
	stateChangeMu.Lock()
	fn := onStateChange
	stateChangeMu.Unlock()

	if fn != nil {
		fn(blocking, ruleCount)
	}
}
