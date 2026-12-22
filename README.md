<div align="center">

# 🛡️ JolGSM · 웹 차단 에이전트

**공부 세션 동안 방해되는 사이트를 막아주는 Windows 트레이 에이전트**

![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Windows](https://img.shields.io/badge/Windows_10+-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![DNS](https://img.shields.io/badge/Local_DNS-NXDOMAIN-6E40C9?style=for-the-badge)

[🚀 대시보드 바로가기](https://jolgsm.https.gsmsv.site/dashboard) · [🏠 JolGSM 조직](https://github.com/JolGSM) · [🎨 Front-end](https://github.com/JolGSM/front_end) · [⚙️ Back-end](https://github.com/JolGSM/back_end)

</div>

---

> 👉 세션 시작은 **[jolgsm.https.gsmsv.site/dashboard](https://jolgsm.https.gsmsv.site/dashboard)** 의 웹 앱에서 합니다. 웹 앱이 이 에이전트의 로컬 API를 호출해 차단을 시작하고 해제해요.

공부 세션 동안 지정한 사이트를 차단하는 Windows 트레이 에이전트.
로컬 DNS 서버를 띄우고 시스템 DNS를 거기로 돌려, 차단 목록에 있는 도메인에
`NXDOMAIN` 을 돌려주는 방식이다.

## 동작 구조

```
브라우저 → 시스템 DNS(127.0.0.1 / ::1) → 에이전트 DNS 서버
                                          ├─ 차단 목록에 있음 → NXDOMAIN
                                          └─ 없음 → 업스트림(1.1.1.1 등)으로 포워딩

웹 앱 → http://127.0.0.1:39281/start → 에이전트 → 게이트웨이 /block-rules (JWT)
```

## 요구 사항

- Windows 10 이상
- **관리자 권한** (53번 포트 바인딩, `netsh`, 레지스트리 정책에 필요).
  권한 없이 실행하면 UAC 승격을 자동으로 요청한다.
- Go 1.26 이상 (빌드 시)

## 빌드

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

## 설정 (환경 변수)

| 변수 | 기본값 | 설명 |
|---|---|---|
| `JOLGSM_BACKEND_URL` | `https://jolgsm.https.gsmsv.site/backend` | 게이트웨이 주소 |
| `JOLGSM_UPSTREAM_DNS` | `1.1.1.1:53,8.8.8.8:53,9.9.9.9:53` | 업스트림 DNS (앞에서부터 폴백) |
| `JOLGSM_ALLOWED_ORIGINS` | `http://localhost:3000` 외 | 로컬 API 호출 허용 Origin |
| `JOLGSM_ADAPTERS` | (자동 탐지) | 어댑터 수동 지정 |
| `JOLGSM_DEBUG` | (꺼짐) | `1` 이면 모든 DNS 질의를 로그에 남긴다 |

> `JOLGSM_DEBUG` 는 사용자가 방문한 모든 도메인을 로그 파일에 기록하므로
> 기본값은 꺼짐이다. 디버깅할 때만 켤 것.

## 로컬 API

| 엔드포인트 | 메서드 | 본문 | 설명 |
|---|---|---|---|
| `/start` | POST | `{"token": "<JWT>"}` | 규칙을 받아와 차단 시작 |
| `/stop` | POST | `{"token": "<JWT>"}` | 차단 해제 (시작한 본인만 가능) |
| `/status` | GET | — | 현재 차단 여부와 항목 수 |

Origin은 서버 쪽에서 화이트리스트로 검사한다. CORS 헤더만으로는 요청 전송
자체를 막지 못하기 때문에(브라우저는 응답 읽기만 가린다) 반드시 서버에서
거부해야 임의의 웹페이지가 `/stop` 을 호출하는 것을 막을 수 있다.

## 파일 위치

```
%ProgramData%\JolGsmAgent\
├── agent.log      로그 (5MB 넘으면 agent.log.1 로 회전)
└── state.json     차단 중 상태 — 비정상 종료 후 DNS 원복에 사용
```

## DoH (DNS over HTTPS) 처리

브라우저가 자체 DoH를 쓰면 OS DNS 설정을 무시하므로 로컬 DNS 서버를 거치지
않는다. 이 경우 차단이 조용히 실패하기 때문에 세 가지로 대응한다.

1. **정책으로 DoH 끄기** — Chrome/Edge `DnsOverHttpsMode=off`,
   Firefox `DNSOverHTTPS\Enabled=0`. 차단 종료 시 원래 값으로 되돌린다.
2. **부트스트랩 호스트 차단** — `dns.google`, `cloudflare-dns.com` 등
   DoH 서버 주소 자체를 막는다. 정책이 안 먹는 앱도 여기서 걸린다.
3. **Firefox 카나리** — `use-application-dns.net` 에 NXDOMAIN을 주면
   Firefox가 DoH를 스스로 끈다.

## 한계 (알려진 것)

- **우회를 완전히 막지는 못한다.** 트레이에서 종료하거나, 네트워크 설정에서
  DNS를 되돌리거나, 모바일 핫스팟·VPN을 쓰면 차단이 풀린다. 강제성이
  필요하면 Windows 서비스로 전환하고 종료 권한을 제한해야 한다.
- **IP 직접 접속은 막지 못한다.** DNS 기반이라 도메인을 거치지 않는 접근은
  통과한다.
- **브라우저 자체 DNS 캐시는 지우지 못한다.** `ipconfig /flushdns` 는 OS
  캐시만 비운다. 차단 직후 이미 열려 있던 탭은 새로고침이 필요할 수 있다.
