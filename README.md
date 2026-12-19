# korea-security-news

국내 및 해외 주요 보안 뉴스와 침해사고를 5분 주기로 수집해 SQLite에서 중복을 제거하고, `codex2api` 게이트웨이로 3줄 요약한 뒤 Telegram 채널에 발행하는 TypeScript 봇입니다.

## 요구 환경

- Node.js 24 이상
- pnpm
- 원격 VM 또는 로컬에서 실행 중인 `codex-gateway` (`codex2api`)

## 환경 변수 설정 (`.env`)

`.env.example`을 복사해 `.env` 파일을 만든 뒤 값을 채워 넣습니다.

```bash
cp .env.example .env
```

### Codex Gateway (원격 VM 연결)

| 변수명 | 필수 여부 | 기본값 | 설명 |
| :--- | :---: | :--- | :--- |
| `CODEX_GATEWAY_URL` | 선택 | `http://127.0.0.1:8080` | `codex-gateway` 서버 주소. 다른 VM에서 실행 중이면 `http://192.168.0.10:8080` 또는 사설망/Tailscale 주소를 입력합니다. |
| `CODEX_GATEWAY_API_KEY` | 필수 | 없음 | `codex-gateway`에서 발급한 `cg_` 접두사 API 키입니다. |
| `CODEX_MODEL` | 선택 | 자동 선택 | 사용할 모델 ID(예: `gpt-5.3-codex`). 비워두면 `GET /v1/models`에서 텍스트 모델을 자동 선택합니다. |
| `CODEX_REASONING_EFFORT` | 선택 | `low` | 추론 강도(`none`, `low`, `medium`, `high`). |
| `CODEX_REQUEST_TIMEOUT_MS` | 선택 | `45000` | 게이트웨이 요청 타임아웃(밀리초, 5000~180000). |

원격 VM의 `codex-gateway`에 직접 붙으려면 VM 측 `codex-gateway`의 수신 주소가 사설망 인터페이스(예: `0.0.0.0:8080` 또는 VM 사설 IP)로 열려 있거나 SSH 포트 포워딩(`ssh -L 8080:127.0.0.1:8080 user@vm`)이 연결되어 있어야 합니다.

### Telegram 발송

| 변수명 | 필수 여부 | 기본값 | 설명 |
| :--- | :---: | :--- | :--- |
| `TELEGRAM_BOT_TOKEN` | 필수 (`--dry-run` 제외) | 없음 | BotFather에서 발급한 Telegram 봇 토큰입니다. |
| `TELEGRAM_CHAT_ID` | 필수 (`--dry-run` 제외) | 없음 | 뉴스를 보낼 공개 Telegram 채널 ID(`@채널명` 또는 `-100...`). |
| `TELEGRAM_ADMIN_CHAT_ID` | 선택 | 비활성화 | 관리자 개인 Telegram Chat ID(숫자). 설정하면 관리자 전용 명령어, 개인화 에이전트 대화, 장애 경보가 이 채팅으로만 동작합니다. |
| `TELEGRAM_MAX_MESSAGES_PER_HOUR` | 선택 | `12` | 시간당 최대 발송 건수(1~60). |
| `TELEGRAM_QUIET_START_HOUR_KST` | 선택 | `23` | 심야 무음 시작 시각(KST 0~23). 종료 시각과 같으면 무음 모드를 끕니다. |
| `TELEGRAM_QUIET_END_HOUR_KST` | 선택 | `7` | 심야 무음 종료 시각(KST 0~23). 심야에도 심각도 9 이상은 알림음으로 발송합니다. |

### 크롤링 및 발행 기준

| 변수명 | 필수 여부 | 기본값 | 설명 |
| :--- | :---: | :--- | :--- |
| `POLL_INTERVAL_MINUTES` | 선택 | `5` | 크롤링 주기(분, 1~60). |
| `MAX_ANALYZE_PER_TICK` | 선택 | `10` | 한 번의 실행 틱에서 LLM으로 분석할 최대 기사 수(1~50). |
| `MAX_ARTICLE_AGE_HOURS` | 선택 | `24` | 최신 기사 허용 시간(시간, 1~168). 이 기준보다 오래된 기사·공지는 첫 실행에서도 요약·발송하지 않고 제외합니다. |
| `MIN_SEVERITY_KR` | 선택 | `5` | 국내 및 한국 연관 기사 즉시 발송 최소 심각도(1~10). |
| `MIN_SEVERITY_GLOBAL` | 선택 | `7` | 해외 일반 고파급 기사 즉시 발송 최소 심각도(1~10). |

### 저장소

| 변수명 | 필수 여부 | 기본값 | 설명 |
| :--- | :---: | :--- | :--- |
| `SQLITE_DB_PATH` | 선택 | `./data/news.db` | SQLite(WAL + FTS5) 데이터베이스 파일 경로. |

## 실행 명령

```bash
pnpm install
pnpm build
pnpm dry-run
pnpm once
pnpm start
```

- `pnpm dry-run`: Telegram으로 실제 발송하지 않고 1회 수집·중복제거·요약 결과만 터미널에 출력합니다.
- `pnpm once`: 1회만 실행하고 정상 종료합니다.
- `pnpm start`: 설정한 `POLL_INTERVAL_MINUTES` 주기로 계속 실행합니다.
- `pnpm test`: TypeScript 빌드 후 전체 단위·통합 테스트를 실행합니다.

## Dokploy Compose 배포

1. Dokploy에서 **Compose** 서비스를 새로 만들고 이 Git 저장소를 연결합니다.
2. **Compose Path**를 기본값인 `./docker-compose.yml`로 둡니다.
3. **Environment** 탭에 `.env.example` 내용을 붙여 넣고 실제 값으로 바꿉니다.
   - `CODEX_GATEWAY_URL`: 다른 VM에서 실행 중인 `codex-gateway` 주소(예: `http://192.168.0.10:8080` 또는 Tailscale IP). 같은 호스트에서 실행 중이면 `http://host.docker.internal:8080`을 사용할 수 있습니다.
   - `CODEX_GATEWAY_API_KEY`: `codex-gateway`에서 발급한 `cg_` 키
   - `CODEX_MODEL`: 사용할 모델 ID(비워두면 자동 선택)
   - `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`: 봇 토큰 및 대상 채널 ID
   - `SQLITE_DB_PATH`: Docker 볼륨 경로인 `/app/data/news.db` 유지
4. **Deploy**를 누르면 `Dockerfile`로 멀티스테이지 빌드 후 백그라운드 워커가 실행되며, SQLite DB와 개인화 메모리(`SOUL.md`, `USER.md`, `MEMORY.md`)는 `korea_security_news_data` 볼륨(`/app/data`)에 영구 보관되어 재배포 시에도 유지됩니다.

## 관리자 개인 에이전트 (Hermes 스타일 메모리 및 도구 호출)

`TELEGRAM_ADMIN_CHAT_ID`를 설정하면 허용된 관리자 개인 DM에서만 명령어와 자연어 에이전트 루프가 동작합니다. 다른 Chat ID에서 오는 메시지는 응답 없이 무시됩니다.

- **즉시 실행 명령어**: `/crawl` (전체 즉시 크롤링), `/crawl <sourceId>` (지정 출처 크롤링), `/status`, `/recent [개수]`, `/held` (미확인 다크웹 보류 목록), `/approve <사건ID>` (공개 채널 발행), `/sources`, `/memory`, `/new` (세션 초기화), `/help`
- **자연어 에이전트 도구**: 즉시 크롤링(`crawl_now`), FTS5 사건 검색(`search_incidents`), 원문 상세 브리핑(`get_incident_detail`), 출처 상태 점검(`list_sources`), 보류 사건 공개 발행(`publish_incident_to_channel`), 개인화 프로필 갱신(`update_user_profile`), 장기 운영 메모(`update_memory`)
- **지속 개인화 메모리**: `/app/data/memory/` 아래에 `SOUL.md`, `USER.md`, `MEMORY.md`가 생성되며, 관리자가 DM에서 관심 기업·기술 스택·우선순위를 알려주면 `USER.md`에 반영되어 이후 5분 주기 자동 뉴스 분류에도 그대로 적용됩니다.


