package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

type tokenRequest struct {
	Token string `json:"token"`
}

type apiResponse struct {
	Success   bool   `json:"success"`
	Message   string `json:"message,omitempty"`
	Blocking  bool   `json:"blocking"`
	RuleCount int    `json:"rule_count,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body apiResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// withGuard 는 Origin을 서버 쪽에서 검사한다.
// CORS 헤더만으로는 요청 전송 자체를 막지 못하므로 (브라우저는 응답 읽기만 가린다)
// 반드시 서버에서 거부해야 임의의 웹페이지가 호출하는 것을 막을 수 있다.
func withGuard(method string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		if origin != "" {
			if !isAllowedOrigin(origin) {
				log.Printf("허용되지 않은 Origin 차단: %s %s", origin, r.URL.Path)
				writeJSON(w, http.StatusForbidden, apiResponse{
					Message: "허용되지 않은 Origin입니다",
				})
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", method+", OPTIONS")
			w.Header().Set("Vary", "Origin")
			// HTTPS 사이트에서 로컬(127.0.0.1)로 보내는 요청은 Chrome 의 Private Network Access 사전 요청을 거친다
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", "true")
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != method {
			writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
				Message: "허용되지 않은 메서드입니다",
			})
			return
		}
		handler(w, r)
	}
}

func isAllowedOrigin(origin string) bool {
	for _, allowed := range allowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

func handleStart(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		writeJSON(w, http.StatusBadRequest, apiResponse{Message: "token이 필요합니다"})
		return
	}

	if err := startBlocking(req.Token); err != nil {
		log.Printf("차단 시작 실패: %v", err)
		writeJSON(w, http.StatusBadGateway, apiResponse{Message: err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, apiResponse{
		Success: true, Message: "started",
		Blocking: true, RuleCount: blockListSize(),
	})
}

// handleStop 은 차단을 시작한 본인만 끌 수 있게 한다.
// 토큰 없이 끌 수 있으면 아무 웹페이지나 fetch 한 줄로 차단을 해제할 수 있다.
func handleStop(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		writeJSON(w, http.StatusBadRequest, apiResponse{Message: "token이 필요합니다"})
		return
	}

	if !blockingEnabled.Load() {
		writeJSON(w, http.StatusOK, apiResponse{Success: true, Message: "stopped", Blocking: false})
		return
	}

	userID, err := userIDFromToken(req.Token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Message: err.Error()})
		return
	}
	if userID != currentUserID() {
		log.Printf("차단 해제 거부: 시작한 사용자와 다름 (요청 user=%d)", userID)
		writeJSON(w, http.StatusForbidden, apiResponse{Message: "차단을 시작한 사용자가 아닙니다"})
		return
	}

	// 서명 검증은 백엔드에 위임한다: 200이 오면 유효한 토큰이다
	if _, err := fetchBlockRules(req.Token); err != nil {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Message: "토큰 검증 실패: " + err.Error()})
		return
	}

	log.Printf("웹에서 차단 해제 요청 (origin=%s, referer=%s)", r.Header.Get("Origin"), r.Header.Get("Referer"))
	stopBlocking()
	writeJSON(w, http.StatusOK, apiResponse{Success: true, Message: "stopped", Blocking: false})
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, apiResponse{
		Success:   true,
		Blocking:  blockingEnabled.Load(),
		RuleCount: blockListSize(),
	})
}

func startAPIServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", withGuard(http.MethodPost, handleStart))
	mux.HandleFunc("/stop", withGuard(http.MethodPost, handleStop))
	mux.HandleFunc("/status", withGuard(http.MethodGet, handleStatus))

	srv := &http.Server{
		Addr:              apiAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("로컬 API 서버 시작: %s", apiAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("로컬 API 서버 오류: %v", err)
		}
	}()
	return srv
}
