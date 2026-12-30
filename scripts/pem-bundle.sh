#!/bin/bash
# certhub-title: 인증서와 키를 합친 파일 (HAProxy, lighttpd)
# certhub-param: PEM_FILE path dirs=/etc/haproxy/,/etc/lighttpd/ ext=.pem | 합친 파일 | 인증서, 중간 인증서, 개인키가 한 파일에 있는 PEM. 이미 있어야 합니다
# certhub-param: SERVICE choice values=haproxy,lighttpd default=haproxy | 다시 읽힐 서비스
#
# 지금 쓰는 합친 파일을 새 인증서(fullchain)와 개인키를 이어 붙인 것으로 바꾸고, 설정을 검사한 뒤 서비스를 다시 읽힌다.
# 바꾸기 전 파일은 옆에 .<파일>.prev 로 남는다. 다른 서비스에 쓰려면 위의 dirs=, values= 와 아래 check() 를 고친다.
# 약속은 README.md 에 있다.
set -euo pipefail
umask 077

stop() { echo "$*" >&2; exit 1; }

# 원래 자리로 옮긴다. mv 는 그 자리의 심볼릭 링크를 따라가지 않는다 (폴더 주인이 서비스 계정이어도 안전하게)
place() {
  mv -fT -- "$1" "$2"
  if command -v restorecon >/dev/null; then restorecon -- "$2" || true; fi
}

check() {
  case "$P_SERVICE" in
    haproxy)
      # RHEL 9 의 haproxy.service 는 conf.d 폴더도 함께 읽는다. 하나만 검사하면 나눠 적은 설정을 틀렸다고 한다
      local files=(-f /etc/haproxy/haproxy.cfg)
      if grep -qF /etc/haproxy/conf.d <<<"$(systemctl cat haproxy 2>/dev/null || true)"; then files+=(-f /etc/haproxy/conf.d); fi
      haproxy -c "${files[@]}"
      ;;
    lighttpd) lighttpd -tt -f /etc/lighttpd/lighttpd.conf ;;
    *) stop "$P_SERVICE 의 설정 검사 방법이 없다. 스크립트의 check() 에 적을 것" ;;
  esac
}

deploy() {
  [ -f "$P_PEM_FILE" ] && [ ! -L "$P_PEM_FILE" ] || stop "$P_PEM_FILE 이 없거나 링크다. 지금 쓰는 파일을 적을 것"
  # CA 파일 따위를 잘못 적어 덮어쓰지 않게 한다
  grep -q 'PRIVATE KEY-----' -- "$P_PEM_FILE" || stop "$P_PEM_FILE 에 개인키가 없다. 인증서와 키를 합친 파일이 아니다"

  # 옛 파일에 DH PARAMETERS 를 붙여 두었으면 그대로 옮긴다
  {
    cat -- "$CERTHUB_FULLCHAIN"; echo; cat -- "$CERTHUB_KEY"; echo
    sed -n '/-----BEGIN DH PARAMETERS-----/,/-----END DH PARAMETERS-----/p' -- "$P_PEM_FILE"
  } > "$CERTHUB_STATE/new"
  chown --reference="$P_PEM_FILE" -- "$CERTHUB_STATE/new"
  chmod --reference="$P_PEM_FILE" -- "$CERTHUB_STATE/new"

  # HAProxy 는 crt 에 폴더를 적으면 그 안의 파일을 모두 읽고 점으로 시작하는 이름만 건너뛴다
  cp -p -- "$P_PEM_FILE" "$CERTHUB_STATE/keep"
  place "$CERTHUB_STATE/keep" "$(dirname -- "$P_PEM_FILE")/.$(basename -- "$P_PEM_FILE").prev"
  # prev 는 다 복사된 뒤에만 생기게 한다. 복사하다 실패하면 rollback 이 잘린 사본으로 멀쩡한 파일을 덮어쓴다
  cp -p -- "$P_PEM_FILE" "$CERTHUB_STATE/prev.part"
  mv -T -- "$CERTHUB_STATE/prev.part" "$CERTHUB_STATE/prev"
  place "$CERTHUB_STATE/new" "$P_PEM_FILE"
  check
  systemctl reload-or-restart "$P_SERVICE"
  echo "$P_PEM_FILE 을 바꾸고 $P_SERVICE 를 다시 읽혔다"
}

rollback() {
  # prev 가 없으면 아직 아무것도 바꾸지 않은 것이다
  if [ -f "$CERTHUB_STATE/prev" ]; then
    cp -p -- "$CERTHUB_STATE/prev" "$CERTHUB_STATE/back"
    place "$CERTHUB_STATE/back" "$P_PEM_FILE"
    check
    systemctl reload-or-restart "$P_SERVICE"
    echo "이전 파일로 되돌렸다"
  fi
}

case "${1:-}" in
  deploy) deploy ;;
  rollback) rollback ;;
  *) stop "deploy 또는 rollback" ;;
esac
