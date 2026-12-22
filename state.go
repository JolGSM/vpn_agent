package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
)

// agentState 는 차단 중 상태를 디스크에 남긴다.
// 에이전트가 비정상 종료(패닉/강제종료/정전)해도 다음 실행 때
// 이 파일을 보고 DNS를 원복할 수 있다.
type agentState struct {
	Blocking   bool           `json:"blocking"`
	Adapters   []adapter      `json:"adapters"`
	DoHBackups []policyBackup `json:"doh_backups"`
	URLBackups []policyBackup `json:"url_backups"`
	UserID     int            `json:"user_id"`
}

func saveState(s agentState) error {
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	// 쓰다 말고 죽어도 깨진 파일이 남지 않게 임시 파일에 쓰고 교체한다
	tmp := filepath.Join(dataDir(), "state.json.tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

func loadState() (agentState, bool) {
	data, err := os.ReadFile(statePath())
	if err != nil {
		return agentState{}, false
	}
	var s agentState
	if err := json.Unmarshal(data, &s); err != nil {
		log.Printf("상태 파일 파싱 실패: %v", err)
		return agentState{}, false
	}
	return s, true
}

func clearState() {
	if err := os.Remove(statePath()); err != nil && !os.IsNotExist(err) {
		log.Printf("상태 파일 삭제 실패: %v", err)
	}
}

// recoverFromCrash 는 시작할 때 '차단 중' 으로 남아 있는 상태를 정리한다.
// 이게 없으면 비정상 종료 후 시스템 DNS가 127.0.0.1에 묶여 인터넷이 끊긴다.
func recoverFromCrash() {
	s, ok := loadState()
	if !ok || !s.Blocking {
		return
	}

	log.Printf("비정상 종료 감지: 이전 차단 상태를 원복합니다 (어댑터 %d개)", len(s.Adapters))
	restoreDNS(s.Adapters)
	restoreDoHPolicies(s.URLBackups)
	restoreDoHPolicies(s.DoHBackups)
	flushDNSCache()
	clearState()
	log.Printf("원복 완료")
}
