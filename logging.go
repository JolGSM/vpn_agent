package main

import (
	"io"
	"log"
	"os"
)

const maxLogBytes = 5 << 20 // 5MB 넘으면 한 번 갈아엎는다

// 안전 writer: -H=windowsgui 로 빌드하면 stdout 핸들이 없어서
// 쓰기가 실패하는데, MultiWriter 특성상 그 실패가 파일 기록까지 막는다.
type ignoreErrWriter struct{ w io.Writer }

func (s ignoreErrWriter) Write(p []byte) (int, error) {
	if s.w != nil {
		_, _ = s.w.Write(p)
	}
	return len(p), nil
}

func initLogging() {
	log.SetFlags(log.LstdFlags)

	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		log.Printf("로그 디렉터리 생성 실패: %v", err)
		return
	}

	path := logFilePath()
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("로그 파일 열기 실패: %v", err)
		return
	}
	log.SetOutput(io.MultiWriter(f, ignoreErrWriter{os.Stdout}))
}
