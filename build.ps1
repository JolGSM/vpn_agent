# JolGsm 웹 차단 에이전트 빌드 스크립트
# 사용법: powershell -ExecutionPolicy Bypass -File build.ps1

$ErrorActionPreference = 'Stop'

Write-Host '의존성 정리...' -ForegroundColor Cyan
go mod tidy

Write-Host '테스트 실행...' -ForegroundColor Cyan
go test ./...

Write-Host '빌드...' -ForegroundColor Cyan
# -H=windowsgui: 콘솔 창 없이 트레이 앱으로 실행 (로그는 %ProgramData%\JolGsmAgent\agent.log)
go build -ldflags "-H=windowsgui -s -w" -o jolgsm-agent.exe .

Write-Host "완료: $(Resolve-Path jolgsm-agent.exe)" -ForegroundColor Green
Write-Host '관리자 권한이 필요합니다. 실행하면 UAC 승격을 요청합니다.' -ForegroundColor Yellow
