# IdP-SSO-Fullstack-kit

Spring Authorization Server로 만든 SSO 인증 서버와 React 로그인 화면입니다.
여러 서비스가 로그인 하나를 공유하고, 한 곳에서 로그아웃하면 나머지 서비스에도 알립니다.

## 동작 흐름

```mermaid
sequenceDiagram
    participant U as 브라우저
    participant RP as 서비스
    participant IdP as IdP-server (8443)
    participant UI as SSO-ui (8444)

    U->>IdP: GET /oauth2/authorize
    IdP-->>U: 로그인 화면으로 이동
    U->>UI: GET /login
    UI->>IdP: POST /login
    IdP-->>UI: 원래 요청했던 인가 주소
    U->>IdP: GET /oauth2/authorize
    IdP-->>U: 인가 코드와 함께 서비스로 이동
    U->>RP: 인가 코드
    RP->>IdP: POST /oauth2/token
    IdP-->>RP: Access / Refresh / ID Token
```

로그아웃은 `GET /connect/logout`으로 요청합니다. `id_token_hint`를 검증한 뒤 IdP 세션을 끝내고, Back-Channel Logout URI를 등록한 서비스마다 서명한 `logout_token`을 보냅니다.

## 구현한 것

- **클라이언트 설정을 DB로 관리**: 인증 방식, Redirect URI, 토큰 유효 기간, PKCE 필수 여부를 클라이언트마다 다르게 둘 수 있습니다. 조회한 설정은 `RegisteredClientService`가 검증하고 `RegisteredClient`로 바꿉니다.
- **클라이언트 인증**: `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt`
- **화면과 인증 서버 분리**: 로그인에 성공하면 리다이렉트 대신 JSON으로 다음 주소를 내려주고, 이동은 React가 합니다.
- **세션을 구분하는 `sid`**: ID Token에 세션 ID의 SHA-256 값을 넣어, 서비스가 로그아웃할 세션을 찾을 수 있게 합니다.
- **토큰 검사와 폐기**: `/oauth2/introspect`, `/oauth2/revoke`

## 구성

| 폴더 | 내용 |
|---|---|
| `IdP-server` | 인증 서버. Java 21, Spring Boot 3.3, JPA |
| `SSO-ui` | 로그인 화면. React 19, TypeScript, Vite |
| `database` | MySQL 테이블 생성, 테스트 데이터 |
| `Postman` | 로그인부터 로그아웃까지 API 모음 |

## 실행

Java 21, Node.js 22, MySQL 8이 필요합니다.

```bash
# DB
mysql -uroot -p -e "CREATE DATABASE idp DEFAULT CHARACTER SET utf8mb4"
mysql -uroot -p --default-character-set=utf8mb4 idp < database/create-table_V2.1.sql
mysql -uroot -p --default-character-set=utf8mb4 idp < database/insert-data_V2.1.sql

# 인증 서버 (http://localhost:8443)
cd IdP-server
export SPRING_DATASOURCE_URL="jdbc:mysql://localhost:3306/idp?useSSL=false&allowPublicKeyRetrieval=true"
export SPRING_DATASOURCE_USERNAME=root
export SPRING_DATASOURCE_PASSWORD=비밀번호
bash gradlew bootRun

# 로그인 화면 (http://localhost:8444), 새 터미널에서
cd SSO-ui
npm install
npm start
```

아래 주소를 열고 `admin` / `password`로 로그인하면 인가 코드가 발급됩니다.

```
http://localhost:8443/oauth2/authorize?response_type=code&client_id=web-app&scope=openid&redirect_uri=https://oauth.pstmn.io/v1/callback&state=test
```

계정과 클라이언트 비밀키는 로컬 테스트용입니다.

## 테스트

`SsoFlowTest`가 로그인, 토큰 발급, 로그아웃 알림까지 실제 MySQL로 확인합니다. DB를 준비하고 위의 환경 변수를 설정한 뒤 실행합니다.

```bash
cd IdP-server
bash gradlew test
```

## 남은 작업

- 서명 키를 시작할 때마다 새로 만들기 때문에, 서버를 재시작하면 이전 토큰을 검증할 수 없습니다. 고정 키와 교체 방식이 필요합니다.
- 로그인 세션이 서버 메모리에 있어 여러 대로 늘리려면 세션 저장소가 필요합니다.
- CSRF 보호가 꺼져 있습니다.
- Back-Channel Logout 전송에 타임아웃과 재시도가 없습니다.
