package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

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

// fetchBlockRules 는 게이트웨이를 통해 활성 차단 규칙을 받아온다.
// 성공하면 토큰이 유효하다는 뜻이므로 토큰 검증도 겸한다.
func fetchBlockRules(token string) ([]string, error) {
	req, err := http.NewRequest(http.MethodGet, backendBaseURL+"/block-rules", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: backendTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("백엔드 연결 실패: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("토큰이 유효하지 않습니다")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("백엔드 응답 실패: %d", resp.StatusCode)
	}

	var result blockRulesResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("응답 파싱 실패: %w", err)
	}

	domains := make([]string, 0, len(result.Data))
	for _, rule := range result.Data {
		if rule.IsActive {
			domains = append(domains, rule.URLPattern)
		}
	}
	return domains, nil
}

// userIDFromToken 은 JWT 페이로드에서 user_id를 읽는다.
// 서명 검증은 하지 않는다 — 에이전트는 서명 키를 갖고 있지 않으며,
// 유효성은 fetchBlockRules 의 백엔드 응답으로 확인한다.
func userIDFromToken(token string) (int, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, fmt.Errorf("JWT 형식이 아닙니다")
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, fmt.Errorf("JWT 페이로드 디코딩 실패: %w", err)
	}

	var payload struct {
		UserID int `json:"user_id"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0, fmt.Errorf("JWT 페이로드 파싱 실패: %w", err)
	}
	if payload.UserID == 0 {
		return 0, fmt.Errorf("JWT에 user_id가 없습니다")
	}
	return payload.UserID, nil
}
