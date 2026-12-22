package main

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

var (
	controlMu   sync.Mutex
	current     agentState
	refreshStop chan struct{}

	// 웹 화면이 마지막으로 /start 를 보낸 시각(unix nano). 신호가 끊기면 차단을 푼다.
	lastBeat atomic.Int64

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
		// 같은 사용자의 중복 시작(새로고침, 화면 재진입, 주기 신호)은 성공으로 본다.
		// 규칙만 새로 받아오고 신호 시각을 갱신한다.
		userID, err := userIDFromToken(token)
		if err != nil {
			return err
		}
		if userID != current.UserID {
			return fmt.Errorf("다른 사용자가 이미 차단 중입니다")
		}
		domains, err := fetchBlockRules(token)
		if err != nil {
			return err
		}
		count := setBlockList(domains)
		syncURLBlocklistLocked()
		touchHeartbeat()
		notifyStateChange(true, count)
		return nil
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
	syncURLBlocklistLocked()
	flushDNSCache()
	touchHeartbeat()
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
	restoreDoHPolicies(current.URLBackups)
	restoreDoHPolicies(current.DoHBackups)
	refreshBrowserPolicies()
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
		beat := time.NewTicker(heartbeatCheckInterval)
		defer beat.Stop()

		for {
			select {
			case <-stop:
				return
			case <-beat.C:
				if heartbeatExpired(time.Now(), time.Unix(0, lastBeat.Load())) {
					log.Printf("웹 화면 신호가 %v 동안 없어 차단을 해제합니다", heartbeatTimeout)
					stopBlocking()
					return
				}
			case <-ticker.C:
				domains, err := fetchBlockRules(token)
				if err != nil {
					// 실패해도 기존 목록을 유지한다 (차단이 풀리면 안 되므로)
					log.Printf("규칙 갱신 실패, 기존 목록 유지: %v", err)
					continue
				}
				count := setBlockList(domains)
				controlMu.Lock()
				if blockingEnabled.Load() {
					syncURLBlocklistLocked()
				}
				controlMu.Unlock()
				log.Printf("규칙 갱신 완료 (사용자 규칙 %d개)", count)
				notifyStateChange(true, count)
			}
		}
	}(refreshStop)
}

func touchHeartbeat() {
	lastBeat.Store(time.Now().UnixNano())
}

// heartbeatExpired 는 마지막 신호 이후 허용 시간이 지났는지 본다.
func heartbeatExpired(now, last time.Time) bool {
	return now.Sub(last) > heartbeatTimeout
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
