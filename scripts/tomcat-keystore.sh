#!/bin/bash
# certhub-title: Tomcat 키스토어 (PKCS12)
# certhub-param: KEYSTORE path dirs=/etc/tomcat/,/etc/tomcat9/,/etc/tomcat10/,/etc/tomcat11/,/opt/tomcat/conf/ ext=.p12,.pfx,.keystore,.jks | 키스토어 파일 | server.xml 의 certificateKeystoreFile 이 가리키는 파일. 이미 있어야 합니다
# certhub-param: STORE_PASS secret | 키스토어 암호 | server.xml 에 적힌 암호와 같아야 합니다
# certhub-param: ALIAS text default=tomcat | 인증서 별칭 | server.xml 에 certificateKeyAlias 가 있으면 그 값
# certhub-param: SERVICE choice values=tomcat,tomcat9,tomcat10,tomcat11 default=tomcat | 다시 시작할 서비스 | 배포할 때 다시 시작하므로 잠깐 끊깁니다
# certhub-param: OLD_JAVA choice values=no,yes default=no | 옛 Java (8u301, 11.0.12 보다 옛 버전) | Java 9 와 10 도 yes. yes 면 옛 암호화 방식으로 만듭니다
#
# 지금 쓰는 키스토어를 새 인증서와 개인키가 든 PKCS12 로 바꾸고 Tomcat 을 다시 시작한다. 바꾸기 전 파일은 옆에
# <파일>.prev 로 남는다. 폴더나 서비스 이름이 다르면 위의 dirs=, values= 를 고친다. 약속은 README.md 에 있다.
set -euo pipefail
umask 077

stop() { echo "$*" >&2; exit 1; }

# 원래 자리로 옮긴다. mv 는 그 자리의 심볼릭 링크를 따라가지 않는다 (폴더 주인이 서비스 계정이어도 안전하게)
place() {
  mv -fT -- "$1" "$2"
  if command -v restorecon >/dev/null; then restorecon -- "$2" || true; fi
}

restart() {
  systemctl restart "$P_SERVICE"
  sleep 2
  systemctl is-active --quiet "$P_SERVICE" || stop "$P_SERVICE 가 떠 있지 않다. journalctl -u $P_SERVICE 를 볼 것"
}

deploy() {
  command -v openssl >/dev/null || stop "openssl 이 없다"
  [ -f "$P_KEYSTORE" ] && [ ! -L "$P_KEYSTORE" ] || stop "$P_KEYSTORE 가 없거나 링크다. 지금 쓰는 키스토어 파일을 적을 것"
  if [ "$(head -c 4 -- "$P_KEYSTORE" | od -An -tx1 | tr -d ' ')" = feedfeed ]; then
    stop "$P_KEYSTORE 는 JKS 형식이다. keytool -importkeystore 로 PKCS12 로 바꾸고 server.xml 의 형식도 PKCS12 로 고친 뒤 다시 할 것"
  fi
  # 암호가 다르면 새 키스토어를 Tomcat 이 열지 못한다. 바꾸기 전에 확인한다
  local seen
  seen=$(openssl pkcs12 -in "$P_KEYSTORE" -nokeys -passin "file:$P_STORE_PASS_FILE" 2>&1 >/dev/null || true)
  if grep -qi 'mac verify\|invalid password' <<<"$seen"; then
    stop "키스토어 암호가 지금 키스토어와 다르다"
  fi

  local old=()
  if [ "$P_OLD_JAVA" = yes ]; then old=(-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1); fi
  openssl pkcs12 -export -inkey "$CERTHUB_KEY" -in "$CERTHUB_FULLCHAIN" -name "$P_ALIAS" ${old[@]+"${old[@]}"} \
    -passout "file:$P_STORE_PASS_FILE" -out "$CERTHUB_STATE/new"
  chown --reference="$P_KEYSTORE" -- "$CERTHUB_STATE/new"
  chmod --reference="$P_KEYSTORE" -- "$CERTHUB_STATE/new"

  cp -p -- "$P_KEYSTORE" "$CERTHUB_STATE/keep"
  place "$CERTHUB_STATE/keep" "$P_KEYSTORE.prev"
  # prev 는 다 복사된 뒤에만 생기게 한다. 복사하다 실패하면 rollback 이 잘린 사본으로 멀쩡한 파일을 덮어쓴다
  cp -p -- "$P_KEYSTORE" "$CERTHUB_STATE/prev.part"
  mv -T -- "$CERTHUB_STATE/prev.part" "$CERTHUB_STATE/prev"
  place "$CERTHUB_STATE/new" "$P_KEYSTORE"
  restart
  echo "$P_KEYSTORE 를 바꾸고 $P_SERVICE 를 다시 시작했다"
}

rollback() {
  # prev 가 없으면 아직 아무것도 바꾸지 않은 것이다
  if [ -f "$CERTHUB_STATE/prev" ]; then
    cp -p -- "$CERTHUB_STATE/prev" "$CERTHUB_STATE/back"
    place "$CERTHUB_STATE/back" "$P_KEYSTORE"
    restart
    echo "이전 키스토어로 되돌렸다"
  fi
}

case "${1:-}" in
  deploy) deploy ;;
  rollback) rollback ;;
  *) stop "deploy 또는 rollback" ;;
esac
