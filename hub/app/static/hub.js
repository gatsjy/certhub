// 인증서 배포 허브 화면 동작. 화면 안에 스크립트를 두지 않는다 (Content-Security-Policy: script-src 'self').
// 모든 기능은 이 스크립트 없이도 된다 (확인 창과 편의 동작만 한다).
// - data-confirm: 양식을 보내기 전에 확인 창을 띄운다. 값은 글자로만 보여 주고 실행하지 않는다.
//   양식에 고른 배포 범위(name="scope")가 있고 data-confirm-<범위> 가 있으면 그 문구를 쓴다. {n} 은 고른 서버 수다.
// - 버전 화면에서 서버(name="target")를 고르면 범위를 '고른 서버만'(value="selected")으로 바꾼다.
// - data-back: 누르면 이전 화면으로 간다.
"use strict";

function confirmText(form) {
  var message = form.getAttribute("data-confirm");
  var scope = form.querySelector ? form.querySelector('input[name="scope"]:checked') : null;
  if (message && scope) {
    var specific = form.getAttribute("data-confirm-" + scope.value);
    if (specific) {
      var picked = form.querySelectorAll('input[name="target"]:checked').length;
      message = specific.split("{n}").join(String(picked));
    }
  }
  return message;
}

document.addEventListener("submit", function (event) {
  var form = event.target;
  var message = form && form.getAttribute ? confirmText(form) : null;
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

document.addEventListener("change", function (event) {
  var box = event.target;
  if (box && box.name === "target" && box.type === "checkbox" && box.checked && box.form) {
    var selected = box.form.querySelector('input[name="scope"][value="selected"]');
    if (selected) {
      selected.checked = true;
    }
  }
});

document.addEventListener("click", function (event) {
  var target = event.target;
  var back = target && target.closest ? target.closest("[data-back]") : null;
  if (back) {
    event.preventDefault();
    window.history.back();
  }
});

// 로그인 뒤 보려던 콘솔 화면으로 간다 (console.js 가 읽고 지운다)
if (location.pathname === "/login" && location.hash.length > 1) {
  try { sessionStorage.setItem("certhub:back", location.hash); } catch (e) { /* 저장소를 막아 둔 브라우저 */ }
}
