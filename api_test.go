package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeToken(t *testing.T, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return "header." + enc + ".signature"
}

func TestUserIDFromToken(t *testing.T) {
	if id, err := userIDFromToken(makeToken(t, `{"user_id":42}`)); err != nil || id != 42 {
		t.Errorf("userIDFromToken = (%d, %v), want (42, nil)", id, err)
	}

	bad := []string{
		"",
		"notajwt",
		"only.two",
		makeToken(t, `{"sub":"nouserid"}`),
		makeToken(t, `not json`),
	}
	for _, tok := range bad {
		if _, err := userIDFromToken(tok); err == nil {
			t.Errorf("userIDFromToken(%q) 가 에러를 반환해야 함", tok)
		}
	}
}

// 임의의 웹페이지가 /stop 을 호출해 차단을 끄지 못하는지 확인한다.
func TestGuardRejectsUnknownOrigin(t *testing.T) {
	handler := withGuard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apiResponse{Success: true, Message: "reached"})
	})

	req := httptest.NewRequest(http.MethodPost, "/stop", strings.NewReader(`{"token":"x"}`))
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("상태 코드 = %d, want 403 (악성 Origin은 거부되어야 함)", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "reached") {
		t.Error("핸들러가 실행되면 안 됨")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("거부된 Origin에 CORS 허용 헤더를 주면 안 됨")
	}
}

func TestGuardAllowsConfiguredOrigin(t *testing.T) {
	origin := allowedOrigins[0]

	handler := withGuard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apiResponse{Success: true, Message: "reached"})
	})

	req := httptest.NewRequest(http.MethodPost, "/start", strings.NewReader(`{}`))
	req.Header.Set("Origin", origin)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("상태 코드 = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Errorf("Allow-Origin = %q, want %q (와일드카드가 아니라 해당 Origin이어야 함)", got, origin)
	}
}

func TestGuardRejectsWrongMethod(t *testing.T) {
	handler := withGuard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apiResponse{Success: true})
	})

	req := httptest.NewRequest(http.MethodGet, "/stop", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("상태 코드 = %d, want 405", rec.Code)
	}
}

func TestStartRequiresToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/start", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	handleStart(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("상태 코드 = %d, want 400", rec.Code)
	}

	var body apiResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("응답 파싱 실패: %v", err)
	}
	if body.Success {
		t.Error("token 없는 요청이 성공하면 안 됨")
	}
}

func TestHeartbeatExpired(t *testing.T) {
	now := time.Now()
	if heartbeatExpired(now, now.Add(-heartbeatTimeout+time.Second)) {
		t.Fatal("허용 시간 안에는 만료되면 안 된다")
	}
	if !heartbeatExpired(now, now.Add(-heartbeatTimeout-time.Second)) {
		t.Fatal("허용 시간이 지나면 만료여야 한다")
	}
}
