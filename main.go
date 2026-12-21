package main

import (
	_ "embed"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/getlantern/systray"
)

//go:embed icon.ico
var iconData []byte

var (
	apiServer  *http.Server
	trayStatus *systray.MenuItem
)

func main() {
	initLogging()

	// 관리자 권한이 없으면 조용히 죽지 않고 승격을 요청한다
	if !isAdmin() {
		log.Printf("관리자 권한이 없어 권한 상승을 요청합니다")
		if err := relaunchAsAdmin(); err != nil {
			log.Printf("권한 상승 실패: %v", err)
			fmt.Fprintln(os.Stderr,
				"관리자 권한이 필요합니다. 프로그램을 우클릭해 '관리자 권한으로 실행'을 선택하세요.")
			os.Exit(1)
		}
		return
	}

	// 이전에 비정상 종료됐다면 DNS부터 되돌린다
	recoverFromCrash()

	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetIcon(iconData)
	systray.SetTitle("JolGsm Agent")
	systray.SetTooltip("JolGsm 웹 차단 에이전트")

	trayStatus = systray.AddMenuItem("상태: 대기 중", "현재 차단 상태")
	trayStatus.Disable()
	mUnblock := systray.AddMenuItem("차단 해제", "차단을 끄고 DNS를 원래대로 되돌립니다")
	mUnblock.Disable()
	systray.AddSeparator()
	mLog := systray.AddMenuItem("로그 폴더 열기", "로그와 상태 파일 위치를 엽니다")
	mQuit := systray.AddMenuItem("종료", "차단을 해제하고 종료합니다")

	// 차단 상태가 바뀌면 트레이 메뉴에 반영한다
	setStateChangeHandler(func(blocking bool, ruleCount int) {
		if blocking {
			trayStatus.SetTitle(fmt.Sprintf("상태: 차단 중 (규칙 %d개)", ruleCount))
			systray.SetTooltip(fmt.Sprintf("JolGsm — 차단 중 (규칙 %d개)", ruleCount))
			mUnblock.Enable()
			return
		}
		trayStatus.SetTitle("상태: 대기 중")
		systray.SetTooltip("JolGsm 웹 차단 에이전트 — 대기 중")
		mUnblock.Disable()
	})

	if err := startDNSServers(); err != nil {
		log.Printf("치명적: %v", err)
		trayStatus.SetTitle("상태: DNS 서버 시작 실패")
		systray.SetTooltip("JolGsm — DNS 서버를 시작하지 못했습니다")
	}

	apiServer = startAPIServer()

	go func() {
		for {
			select {
			case <-mUnblock.ClickedCh:
				log.Printf("트레이에서 차단 해제 요청")
				stopBlocking()
			case <-mLog.ClickedCh:
				if _, err := runCmd("explorer", dataDir()); err != nil {
					log.Printf("로그 폴더 열기 실패: %v", err)
				}
			case <-mQuit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()

	// Ctrl+C / 종료 시그널에도 DNS를 원복한다
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		log.Printf("종료 시그널 수신")
		systray.Quit()
	}()

	log.Printf("에이전트 준비 완료")
}

// onExit 는 트레이 '종료' 를 눌렀을 때 정리한다.
// 여기서 원복하지 않으면 시스템 DNS가 127.0.0.1에 묶여 인터넷이 끊긴다.
func onExit() {
	log.Printf("종료 처리 시작")

	stopBlocking()
	shutdownDNSServers()

	if apiServer != nil {
		if err := apiServer.Close(); err != nil {
			log.Printf("API 서버 종료 실패: %v", err)
		}
	}
	log.Printf("종료 완료")
}
