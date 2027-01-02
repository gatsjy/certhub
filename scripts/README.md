# 배포 스크립트

nginx, Apache, IIS 는 허브가 알고 있는 방법으로 배포하므로 스크립트가 필요 없다. 방식이 다른 **Linux 서버**(Tomcat 키스토어, 인증서와 키를 합친 파일 따위)에만 이 폴더의 스크립트를 쓴다. Windows 용(.ps1)은 아직 없다.

| 파일 | 하는 일 |
|---|---|
| `tomcat-keystore.sh` | PKCS12 키스토어를 새로 만들어 바꾸고 Tomcat 을 다시 시작한다 |
| `pem-bundle.sh` | 인증서와 개인키를 합친 파일을 바꾸고 HAProxy·lighttpd 를 다시 읽힌다 |

**이 폴더의 스크립트는 대상 서버에서 root 로 돈다.** 그래서 화면에서는 올리거나 고칠 수 없고, 허브 서버에서 이 폴더에 쓸 수 있는 사람만 넣고 고친다. 폴더와 파일은 관리자만 쓸 수 있게 둔다 (`chmod 755 scripts`, `chmod 644 scripts/*.sh`). 스크립트 안에 암호를 적지 않는다 (운영자는 화면에서 내용을 볼 수 있다).

## 넣고 고치기

1. 이 폴더에 `이름.sh` 를 넣거나, 있는 파일을 고쳐 저장한다. 파일 이름은 영문·숫자·`-`·`_` 만 쓴다. 64KB 까지.
2. 허브를 다시 켤 필요가 없다. 화면의 **배포 스크립트** 에 바로 보인다. 머리말이 틀렸으면 까닭이 함께 보인다.
3. 화면의 **배포 대상** 에서 유형을 `스크립트` 로 고르고 값을 넣는다.
4. 바꾼 뒤 첫 배포는 시험 서버 한 대만 골라서 한다.

스크립트마다의 사용 여부, 값의 기본값, 제한 시간, 새 인증서 대기 시간은 파일이 아니라 화면에서 정한다 (**배포 스크립트** 상세의 "설정 변경", 관리자만. [../hub/README.md](../hub/README.md) "스크립트 대상"). 값의 기본값은 화면에서 정한 것이 머리말의 `default=` 보다 먼저다.

고친 내용은 그다음에 시작하는 배포부터 쓴다. 이미 도는 배포는 시작할 때의 내용으로 끝까지 돈다. 승인을 기다리는 배포는 스크립트가 바뀌면 이어 갈 수 없다 (중단하고 새로 배포한다).

## 머리말

화면이 스크립트의 주석에서 제목과 넣을 값을 읽는다.

```bash
# certhub-title: Tomcat 키스토어 (PKCS12)
# certhub-param: KEYSTORE path dirs=/etc/tomcat/,/opt/tomcat/conf/ ext=.p12,.pfx | 키스토어 파일 | 도움말
# certhub-param: STORE_PASS secret | 키스토어 암호
# certhub-param: ALIAS text default=tomcat | 인증서 별칭
# certhub-param: SERVICE choice values=tomcat,tomcat9 default=tomcat | 다시 시작할 서비스
```

형식은 `이름 종류 [항목...] | 라벨 | 도움말` 이다. 이름은 영문 대문자·숫자·`_`. 라벨과 도움말은 비울 수 있다. 암호 `STORE` 가 있으면 다른 값의 이름으로 `STORE_FILE` 을 쓸 수 없다 (암호 파일의 경로가 `P_STORE_FILE` 이다).

| 종류 | 받는 값 | 항목 |
|---|---|---|
| `path` | `dirs` 폴더 안의 파일. `/etc/shadow` 같은 시스템 파일은 `dirs` 에 적어도 안 된다 | `dirs=` (꼭 있어야 하고, 두 단계 이상이며 `/` 로 끝난다), `ext=`, `optional` |
| `choice` | `values` 가운데 하나 | `values=` (꼭), `default=` |
| `text` | 영문·숫자와 `._@:/+-`, 200자까지 | `default=`, `optional` |
| `secret` | **접속 계정** 화면에 종류 `스크립트 암호` 로 넣어 둔 것의 이름 | `optional` |

운영자는 여기에 적은 범위 안에서만 값을 넣을 수 있다. `dirs` 와 `values` 는 필요한 것만 좁게 적는다.

## 스크립트가 지킬 것

허브는 대상 서버에 임시 폴더(root 만 읽는다)를 만들어 파일을 보내고 이렇게 부른다.

1. `bash script.sh deploy`
2. 허브가 대상에 TLS 로 접속해 새 인증서를 제공하는지 확인한다 (새 인증서가 나올 때까지 2분까지 기다린다. 화면의 "새 인증서 대기"로 바꾼다)
3. 1 이나 2 가 실패하면 `bash script.sh rollback`
4. 임시 폴더를 지운다

- 실패하면 0 이 아닌 값으로 끝낸다 (`set -euo pipefail` 을 쓴다). 출력은 배포 기록에 남는다.
- `deploy` 는 바꾸기 전 파일을 `$CERTHUB_STATE` 에 두고, `rollback` 은 그것으로 되돌린다. `deploy` 가 아무것도 바꾸지 않고 실패했을 때도 `rollback` 이 불리므로, 되돌릴 것이 없으면 그냥 0 으로 끝낸다. 되돌릴 사본은 다른 이름으로 복사한 뒤 `mv` 로 이름을 바꾼다: 디스크가 차서 복사가 도중에 실패해도 `rollback` 이 잘린 사본으로 멀쩡한 파일을 덮어쓰지 않는다 (예시의 `prev.part`).
- 임시 폴더는 끝나면 지운다. 나중에 손으로 되돌릴 수 있게 원래 파일 옆에도 사본을 남기는 것이 좋다 (예시의 `.prev`).
- 값은 늘 큰따옴표로 감싼다 (`"$P_KEYSTORE"`).

| 환경 변수 | 내용 |
|---|---|
| `CERTHUB_FULLCHAIN` | 새 인증서와 중간 인증서 PEM 파일. 서버 인증서만 필요하면 `openssl x509 -in "$CERTHUB_FULLCHAIN"` |
| `CERTHUB_KEY` | 새 개인키 PEM 파일 (암호 없음) |
| `CERTHUB_STATE` | `deploy` 와 `rollback` 이 함께 쓰는 폴더 |
| `CERTHUB_NAME`, `CERTHUB_PORT` | 대상의 이름과 HTTPS 포트 |
| `P_이름` | 화면에서 넣은 값 |
| `P_이름_FILE` | `secret` 의 암호가 든 파일의 경로. 비웠으면 빈 파일이다 |

도중에 SSH 접속이 끊기거나, 허브 서버 전원이 꺼지거나, 제한 시간을 넘기면 `rollback` 이 불리지 않고, 대상의 `/tmp/certhub-*` 폴더에 개인키와 암호 파일, 바꾸기 전 파일이 남을 수 있다. 서버를 확인한 뒤 지운다.
