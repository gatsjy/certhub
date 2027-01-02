/* certhub.knuh 관리 콘솔: 인증서.
   목록, 등록, 인증서 한 건, 배포 준비. 배포 준비에서 배포를 시작하면 그 뒤는 배포 화면(console-deploy.js)이 맡는다.
   문구: 상태와 사실은 이름씨로 짧게. 문장은 되돌릴 수 없는 일과 입력 오류에만 쓴다. */
import {
  ACT, CHANGE, DEP, DO, INPUT, KIND, SOON, SUBMIT, asking, askBox, askButton, base, can, call, cap, care, certLink, certOf, closed, copyButton, covers, data, days, dot, empty, errorOf, errorText, esc, expiry, formError,
  fpHTML, fpShort, go, gone, gone404, hl, holdBlock, holdOf, hub, icon, isBase, isSending, kind, left, leftText, live, load, lower, meta, names, no, note, now, numberIn, once, once4state, orderHTML, plan, polite, pool, queryHref, render,
  riskCell, scanButton, scopeText, send, serves, setQuery, short, spoken, stages, stale, state, submit, suffix, sum, target, time, toast, took, uniq, version, view, waiting, want, working, $, $$,
} from "./console-core.js";

const url = id => `/api/versions/${id}`;
const sansOf = v => v.sans.length ? v.sans : [v.cn];                      // SAN 이 없는 옛 인증서는 CN 이 이름이다
const host = s => esc(s).replace(/\./g, ".<wbr>");
const mute = x => `<span class="mute">${x}</span>`, mono = x => `<span class="mono">${x}</span>`;
const on = v => once4state(`certs:on:${v.id}`, () => pool().filter(t => serves(t, v)));   // 이 인증서를 사용하는 서버 (배포 대상만)
const onOut = v => once4state(`certs:out:${v.id}`, () => hub.s.targets.filter(t => !t.enabled && serves(t, v)));
const late = v => Date.parse(v.not_after) - now() < 864e5;              // 만료됐거나 24시간 안에 만료된다. deploy.yml 이 서버에 손대기 전에 거부한다
const near = v => !gone(v.not_after) && left(v.not_after) <= SOON;
const serverName = t => `<a class="mono" href="#targets/${t.id}">${esc(short(t.name))}</a>`;
const serverList = (list, max = list.length) => `${list.slice(0, max).map(serverName).join(", ")}${list.length > max ? ` 외 ${list.length - max}대` : ""}`;
const some = (list, max = 6) => mono(list.slice(0, max).map(host).join(", ")) + (list.length > max ? ` 외 ${list.length - max}개` : "");
// 도메인이 많으면 앞의 몇 개만 보이고 나머지는 펼친다
function nameList(list, max, k) {
  const row = s => `<li class="mono">${host(s)}</li>`, rest = list.slice(max);
  return `<ul>${list.slice(0, max).map(row).join("")}</ul>${rest.length ? `<details data-k="more:${k}"><summary data-k="more-s:${k}">${rest.length}개 더 보기</summary><ul>${rest.map(row).join("")}</ul></details>` : ""}`;
}

const dday = v => gone(v.not_after) ? "만료" : days(v.not_after) ? leftText(v.not_after) : "오늘"; // "만료"라는 말 옆에 적는 남은 날
// 머리의 만료. 사용하지 않는 인증서의 만료는 빨강으로 적지 않는다
const ends = (v, loud) => gone(v.not_after) ? `<span class="nb${loud ? " bad" : ""}">${dot(v.not_after)} 만료</span>` : `<span class="nb">${dot(v.not_after)} 만료 <span class="${near(v) ? "near" : ""}">${dday(v)}</span></span>`;

/* ---------- 두 인증서 비교 ---------- */
// 이 인증서가 이어받은 것: 도메인이 하나라도 겹치는, 바로 앞에 등록한 인증서. 전혀 다르면 비교할 것이 없다
const before = v => hub.s.versions.find(x => x.id < v.id && sansOf(x).some(s => sansOf(v).includes(s))) ?? null;
const nameDiff = (a, b) => ({ add: sansOf(b).filter(s => !sansOf(a).includes(s)), cut: sansOf(a).filter(s => !sansOf(b).includes(s)) });
function diffTable(a, b, label) {
  const { add, cut } = nameDiff(a, b), moved = add.length || cut.length, at = v => time(v.not_after, "day"), day = v => `<span class="nb ${gone(v.not_after) ? "bad" : near(v) ? "near" : "mute"}">${dday(v)}</span>`;
  const rows = [
    ["만료", `${at(a)} ${day(a)}`, `${at(b)} ${day(b)}`, a.not_after === b.not_after],
    ["키", esc(a.key), esc(b.key), a.key === b.key],
    ["도메인", `${sansOf(a).length}개`, `${sansOf(b).length}개${cut.length ? `<p class="cut">제외 ${some(cut, 4)}</p>` : ""}${add.length ? `<p>추가 ${some(add, 4)}</p>` : ""}`, !moved],
    ["발급 기관", esc(a.issuer), esc(b.issuer), a.issuer === b.issuer],
  ];
  return `<table class="diff" aria-label="${label}"><thead><tr><th scope="col"><span class="sr">항목</span></th><th scope="col" class="mono">#${a.id}</th><th scope="col" class="mono">#${b.id}</th></tr></thead><tbody>${rows.map(([k, x, y, same]) => `<tr><th scope="row">${k}</th><td>${x}</td><td>${same ? mute("동일") : y}</td></tr>`).join("")}</tbody></table>`;
}

// 배포하면 달라지는 것만. 같은 것은 적지 않는다
function changes(a, b) {
  const { add, cut } = nameDiff(a, b), to = (x, y) => `${x} <span class="mute"><span aria-hidden="true">→</span><span class="sr">에서</span></span> <span class="nb">${y}</span>`;
  const rows = [["만료", a.not_after !== b.not_after && to(time(a.not_after, "day"), time(b.not_after, "day"))], ["키", a.key !== b.key && to(esc(a.key), esc(b.key))], ["도메인", (add.length || cut.length) && [cut.length ? `<p>제외 ${some(cut, 4)}</p>` : "", add.length ? `<p>추가 ${some(add, 4)}</p>` : ""].join("")], ["발급 기관", a.issuer !== b.issuer && to(esc(a.issuer), esc(b.issuer))]].filter(x => x[1]);
  return rows.length ? `<dl class="facts">${rows.map(([k, x]) => `<dt>${k}</dt><dd>${x}</dd>`).join("")}</dl>` : '<p class="none">없음</p>';
}

/* ---------- 배포 결과 한마디 ---------- */
// 실패는 아직 남은 서버가 있을 때만 눈에 띄게 한다. 그 뒤 다른 배포로 해결됐으면 지난 일이다
const failing = v => !!v.last && ["failed", "interrupted"].includes(v.last.status) && (isBase(v) || hub.s.deployments[0]?.id === v.last.id) && stale(v).length > 0;
const depWord = (s, loud = true) => { const text = s === "interrupted" ? "허브 종료" : DEP[s]?.[0] ?? esc(s); return loud && ["failed", "interrupted"].includes(s) ? `<span class="bad">${text}</span>` : loud && s === "held" ? `<span class="near">${text}</span>` : text; };
function lastDeploy(v) {
  if (!v.last) return mute("없음");
  const d = v.last, tested = d.status === "success" && hub.s.hub.simulate && !v.serving;
  return `<a class="mono" href="#deployments/${d.id}" data-k="dep:${v.id}"><span class="sr">배포 </span>#${d.id}</a><span class="gap"></span>${tested ? "시험 성공" : depWord(d.status, working(d) || d.status === "held" || failing(v))}`;
}

/* ========== 목록 ========== */
const flat = h => lower(h).replace(/[:\s]/g, "");
const FILTER = { all: ["전체", () => true], used: ["사용 중", v => v.serving > 0], soon: [`${SOON}일 이내 만료`, v => (v.serving > 0 || isBase(v)) && near(v)], failed: ["배포 실패", failing] };
// [견줄 값, 처음 눌렀을 때의 방향]
const SORT = { id: [v => v.id, -1], exp: [v => Date.parse(v.not_after), 1], on: [v => on(v).length, -1] };
function listed(r) {
  const q = lower(r.q("q").trim()), hex = flat(q), [, pick] = (Object.hasOwn(FILTER, r.q("state")) ? FILTER[r.q("state")] : FILTER.all);
  const by = r.q("sort").replace("-", ""), key = Object.hasOwn(SORT, by) ? by : "id", dir = Object.hasOwn(SORT, by) ? (r.q("sort")[0] === "-" ? -1 : 1) : -1, get = SORT[key][0];
  const hit = v => !q || [v.cn, ...v.sans, v.issuer, v.key, `#${v.id}`, v.uploaded_by].some(x => lower(x).includes(q)) || hex.length >= 4 && (flat(v.serial).includes(hex) || flat(v.fp).includes(hex));
  return { q, key, dir, rows: hub.s.versions.filter(v => pick(v) && hit(v)).sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : a.id - b.id) * dir; }) };
}
ACT["certs-sort"] = el => setQuery({ sort: el.dataset.v });
// 줄에 보이지 않는 것에서 찾았으면 무엇이 맞았는지 적는다
function hitLine(v, q) {
  if (!q || [v.cn, `#${v.id}`, v.uploaded_by].some(x => lower(x).includes(q))) return "";
  const san = v.sans.find(s => lower(s).includes(q)), [k, text] = san ? ["도메인", hl(san, q)] : lower(v.issuer).includes(q) ? ["발급 기관", hl(v.issuer, q)] : lower(v.key).includes(q) ? ["키", hl(v.key, q)] : flat(v.fp).includes(flat(q)) ? ["SHA-256 지문", "일치"] : ["시리얼", "일치"];
  return `<small class="hit">${k} ${text}</small>`;
}
function certRow(v, q) {
  const mine = on(v), out = onOut(v).length, quiet = !mine.length && !isBase(v), dead = gone(v.not_after); // 사용하지 않는 인증서는 만료돼도 할 일이 없다
  return `<tr data-k="v:${v.id}" data-href="#certs/${v.id}"${quiet ? ' class="idle"' : ""}>
    <th scope="row"><a class="mono" data-row href="#certs/${v.id}" data-k="open:${v.id}"><span class="id">${q === `#${v.id}` ? `<mark>#${v.id}</mark>` : `#${v.id}`}</span> ${q ? hl(v.cn, q) : esc(v.cn)}</a>${hitLine(v, q)}</th>
    <td>${dead ? `<span class="${quiet ? "" : "bad"}">만료</span>` : isBase(v) ? "최신" : mute("이전")}</td>
    <td class="exp"><span class="d${quiet ? "" : dead ? " bad" : near(v) ? " near" : ""}">${dead ? `D+${-days(v.not_after)}` : dday(v)}</span> ${mute(time(v.not_after, "day"))}</td>
    <td>${mine.length ? `${mine.length}대` : out ? "" : mute("없음")}${out ? mute(`${mine.length ? ", " : ""}제외 ${out}대`) : ""}</td>
    <td>${lastDeploy(v)}</td>
    <td class="by">${mute(time(v.uploaded_at, "day"))}<span class="gap"></span>${q ? hl(v.uploaded_by, q) : esc(v.uploaded_by)}</td>
    ${can() ? `<td class="go">${dead ? "" : `<a class="more" href="#certs/${v.id}/deploy" data-k="prep:${v.id}"><span class="sr">인증서 #${v.id} </span>배포 준비</a>`}</td>` : ""}</tr>`;
}
view("certs", {
  nav: "certs", title: () => "인증서",
  html: r => {
    const s = hub.s, { q, key, dir, rows } = listed(r);
    const th = (k, text) => { const on = k === key, next = on ? -dir : SORT[k][1]; return `<th scope="col"${on ? ` aria-sort="${dir > 0 ? "ascending" : "descending"}"` : ""}><button type="button" class="sort" data-act="certs-sort" data-v="${next < 0 ? "-" : ""}${k}" data-k="sort:${k}">${text}${on ? icon(dir > 0 ? "up" : "down") : ""}</button></th>`; };
    const plain = (text, cls = "") => `<th scope="col"${cls ? ` class="${cls}"` : ""}>${text}</th>`, first = !s.versions.length;
    const lead = `<header class="lead"><h1>인증서</h1>${can() ? `<p class="acts${first ? " first" : ""}"><a class="btn${first ? " main" : ""}" href="#certs/new" data-k="new">인증서 등록</a></p>` : ""}</header>`;
    if (first) return `<div class="certs">${lead}${empty("등록된 인증서 없음", can() ? "PEM 또는 PFX 파일로 등록. 등록만으로는 서버에 배포되지 않음" : "관리자나 운영자가 등록")}</div>`;
    return `<div class="certs">${lead}
      <div class="tools"><input type="search" data-q="q" data-k="q" aria-label="인증서 검색" placeholder="도메인, 발급 기관, 지문" value="${esc(r.q("q"))}">
        <nav class="picks" aria-label="인증서 거르기">${Object.entries(FILTER).map(([k, [text, f]]) => `<a href="${queryHref({ state: k === "all" ? "" : k })}" data-replace data-k="f:${k}"${(Object.hasOwn(FILTER, r.q("state")) ? r.q("state") : "all") === k ? ' aria-current="true"' : ""}>${text} <span>${s.versions.filter(f).length}</span></a>`).join("")}</nav>
        <p class="cnt${q ? "" : " sr"}" data-count>${rows.length === s.versions.length ? `인증서 ${rows.length}개` : `${s.versions.length}개 중 ${rows.length}개`}</p></div>
      ${rows.length ? `<table class="tbl" aria-label="인증서"><thead><tr>${th("id", "인증서")}${plain("상태")}${th("exp", "만료")}${th("on", "사용 서버")}${plain("최근 배포")}${plain("등록", "by")}${can() ? plain('<span class="sr">배포 준비</span>', "go") : ""}</tr></thead>
        <tbody>${rows.map(v => certRow(v, q)).join("")}</tbody></table>`
    : empty("조건에 맞는 인증서 없음", "", `<a class="btn" href="#certs" data-replace data-k="reset">조건 지우기</a>`)}
      ${s.versions_total > s.versions.length ? `<p class="under">최근 ${s.versions.length}개만 표시. <a href="/certs">전체 ${s.versions_total}개 (기존 화면)</a></p>` : ""}</div>`;
  },
});

/* ========== 등록 ========== */
// 지금 등록하면 더 진행할 수 없게 되는 배포. 허브는 배포를 시작한 뒤에 등록한 인증서가 있으면 승인을 거부한다 (holdBlock)
function uploadStops() {
  const d = live(); if (!d) return "";
  const open = `<a class="link" href="#deployments/${d.id}" data-k="live">배포 #${d.id} 보기</a>`, h = holdOf(d.id);
  if (h) {
    // 남은 대수는 허브의 hold.left 로 적지 않는다: 그사이 제외하거나 지운 서버도 들어 있다
    const rows = data(`/api/deployments/${d.id}`)?.results, rest = rows?.filter(r => { const t = target(r.target_id); return r.status === "pending" && t?.enabled && t.name === r.name; }).length;
    return holdBlock(h) ? "" : note("wait", `등록하면 배포 ${no(d.id, "은", "는")} 더 승인할 수 없고, ${rest ? `남은 ${rest}대에` : "남은 서버에"} ${no(h.version_id, "이", "가")} 배포되지 않습니다.`, open);
  }
  return d.stage_approval ? note("warn", `등록하면 배포 ${no(d.id, "은", "는")} 지금 단계까지만 진행되고, 다음 단계는 승인할 수 없습니다.`, open) : "";
}
const optional = '<span class="soft">(선택)</span>';
const fileField = (name, text, help = "", accept = "") => `<div class="field"><label for="up-${name}">${text}</label><input type="file" id="up-${name}" name="${name}" data-change="cert-file"${accept ? ` accept="${accept}"` : ""}${help ? ` aria-describedby="up-${name}-h"` : ""}>${help ? `<p class="help" id="up-${name}-h">${help}</p>` : ""}</div>`;
const megabytes = n => `${Number((n / 1048576).toFixed(1))}MB`, LONE = "cert-lone";
view("certs/new", {
  nav: "certs", roles: ["admin", "operator"], title: () => "인증서 등록", needs: () => [live() && `/api/deployments/${live().id}`],
  html: () => {
    const b = base(), off = closed(), busy = isSending("cert-upload"), lone = asking(LONE) && !busy;
    return `<div class="cert-new"><header class="lead"><p class="crumb"><a href="#certs">인증서</a></p><h1>인증서 등록</h1><p>${meta("검증 후 보관", "배포는 별도 시작")}</p></header>
      <div class="warns" data-k="stops">${uploadStops()}</div>
      <div class="split"><div class="body"><form id="cert-upload" class="form" data-keep="cert-upload" novalidate autocomplete="off">
        <fieldset class="field"><legend class="lab">파일 형식</legend><div class="kinds"><label class="check"><input type="radio" name="how" value="pem" data-change="cert-how" checked><span>PEM</span></label><label class="check"><input type="radio" name="how" value="pfx" data-change="cert-how"><span>PFX (.pfx, .p12)</span></label></div></fieldset>
        <div class="form" data-how="pem">${fileField("cert", "인증서", "fullchain 파일이면 중간 인증서 생략")}${fileField("key", "개인키", "RSA 2048비트 이상 또는 ECDSA")}${fileField("chain", `중간 인증서 ${optional}`)}</div>
        <div class="form" data-how="pfx" hidden>${fileField("pfx", "PFX 파일", "", ".pfx,.p12")}</div>
        <div class="field"><label for="up-password"><span data-how="pem">개인키 암호</span><span data-how="pfx" hidden>PFX 암호</span> ${optional}</label><input type="password" id="up-password" name="password" autocomplete="new-password"></div>
        <div class="form-err" id="cert-upload-err" role="alert"></div>
      </form>
      ${lone ? askBox({ key: LONE, cls: "main", title: "중간 인증서 없이 등록", body: "이대로 배포하면 일부 기기에서 인증서 오류가 납니다.", yes: "그대로 등록" }) : ""}
      <p class="acts send"${lone ? " hidden" : ""}><button type="submit" form="cert-upload" class="btn main" data-k="ask:${LONE}"${off ? ' aria-disabled="true" aria-describedby="up-off"' : busy ? ' aria-disabled="true"' : ""}>${busy ? "등록 중" : "등록"}</button><a class="btn" href="#certs" data-k="cancel">취소</a>${off ? `<span class="mute" id="up-off">${off}</span>` : ""}</p></div>
      ${b ? `<aside aria-label="최신 인증서"><section aria-labelledby="latest-h">${cap("latest-h", "최신 인증서", 0, `#certs/${b.id}`, `#${b.id} 보기`)}
        <dl class="facts"><dt>도메인</dt><dd>${nameList(sansOf(b), 8, "base")}</dd><dt>만료</dt><dd>${expiry(b.not_after)}</dd><dt>키</dt><dd>${esc(b.key)}</dd><dt>발급 기관</dt><dd>${esc(b.issuer)}</dd><dt>사용 서버</dt><dd>${on(b).length}${mute(`/${pool().length}대`)}</dd></dl>
        <p class="under">새 인증서에 없는 도메인의 서버는 배포 불가</p></section></aside>` : ""}</div></div>`;
  },
});
// 틀린 칸에 오류 글을 잇는다 (aria-describedby). 도움말이 있으면 그 뒤에 읽힌다
function wrong(form, text, ...fields) {
  formError(form, text, ...fields); const id = $(".form-err", form).id;
  for (const e of form.elements) if (e.name) {
    const ids = (e.getAttribute("aria-describedby") ?? "").split(" ").filter(x => x && x !== id); if (text && fields.includes(e.name)) ids.push(id);
    if (ids.length) e.setAttribute("aria-describedby", ids.join(" ")); else e.removeAttribute("aria-describedby");
  }
}
CHANGE["cert-how"] = el => { const form = el.form; for (const b of $$("[data-how]", form)) b.hidden = b.dataset.how !== el.value; wrong(form, ""); dropLone(); };
const dropLone = () => { if (asking(LONE) && !isSending(LONE)) { state.ask = null; render(); } }; // 파일을 다시 고르면 물은 것이 지난 일이 된다
// 크기는 고르자마자 본다. 1MB 가 넘는 파일을 다 보낸 뒤에 거절당하지 않게 한다
const tooBig = f => f?.size > hub.s.hub.max_file ? `${f.name}: ${megabytes(hub.s.hub.max_file)} 이하만 등록할 수 있습니다 (선택한 파일 ${megabytes(f.size)})` : "";
CHANGE["cert-file"] = el => { const big = tooBig(el.files[0]); if (big) wrong(el.form, big, el.name); else if (el.getAttribute("aria-invalid")) wrong(el.form, ""); dropLone(); };
// 서버 인증서 하나만 든 파일인가. DER 에는 인증서가 하나만 들어간다
async function single(file) {
  const text = await file.text(); if (text.includes("-----BEGIN")) return text.split("-----BEGIN CERTIFICATE-----").length === 2;
  return new Uint8Array(await file.slice(0, 1).arrayBuffer())[0] === 0x30;
}
// 허브가 거부한 까닭이 어느 칸의 일인지
function blame(text, pfx) {
  if (pfx) return /암호/.test(text) ? ["pfx", "password"] : ["pfx"];
  return /개인키와 짝이/.test(text) ? ["key", "cert"] : /개인키 암호/.test(text) ? ["password"] : /개인키를|개인키 파일|RSA 키|키 종류|파일 구조/.test(text) ? ["key"] : /체인/.test(text) ? ["chain"] : ["cert"];
}
SUBMIT["cert-upload"] = form => upload(form, false);
DO[LONE] = () => upload($("#cert-upload"), true);
async function upload(form, sure) {
  if (asking(LONE) && !sure) return;
  const f = new FormData(form), pfx = f.get("how") === "pfx", files = pfx ? ["pfx"] : ["cert", "key", "chain"], fields = [["password", f.get("password")]];
  for (const n of files) { const file = f.get(n), big = tooBig(file); if (big) return wrong(form, big, n); if (file?.name) fields.push([n, file]); }
  const miss = pfx ? (f.get("pfx").name ? null : ["pfx", "PFX 파일을 선택하세요"]) : !f.get("cert").name ? ["cert", "인증서 파일을 선택하세요"] : !f.get("key").name ? ["key", "개인키 파일을 선택하세요"] : null;
  if (miss) return wrong(form, miss[1], miss[0]);
  wrong(form, "");
  if (!sure && !pfx && !f.get("chain").name && await single(f.get("cert"))) { if (form.isConnected) ACT.ask({ dataset: { v: LONE, token: "" } }); return; }
  await submit(form, "/certs/upload", fields, { files: true, done: (out, here) => {
    const id = numberIn(out.location), n = version(id) ? warned(version(id)).length : 0;
    toast(`인증서 #${id} 등록${n ? `. 경고 ${n}건` : ""}`, { kind: n ? "warn" : "ok", link: here ? null : [`#certs/${id}`, `인증서 #${id} 보기`] });
    if (here) go(`#certs/${id}`);
  } });
  const box = form.isConnected && $(".form-err .note > div", form); if (!box) return;
  const said = box.textContent, id = said.match(/이미 등록된 인증서입니다 \(인증서 #(\d+)\)/)?.[1];
  if (id) { box.innerHTML = `이미 등록된 인증서입니다. ${certLink(id)}`; return; }
  // 뒤에 붙는 영문 오류는 고치는 데 쓸모가 없다
  if (said.startsWith("업로드 거부: ")) { const text = said.slice(8).replace(/^(인증서 PEM을 읽을 수 없습니다|개인키 암호가 맞지 않습니다|인증서의 확장을 읽을 수 없습니다): .*$/s, "$1"); wrong(form, text, ...blame(text, pfx)); }
}

/* ========== 인증서 한 건 ========== */
const missing = (id, h1) => errorOf(url(id)) && hub.data.get(url(id)).status === 404 ? gone404(`인증서 #${id} 없음`, "#certs", "인증서 목록") : `<header class="lead"><p class="crumb"><a href="#certs">인증서</a></p><h1>${h1}</h1></header>${waiting(url(id))}`;
// "이전 인증서와 도메인 목록이 다르다. 추가: a, b / 빠짐: c" 는 길 수 있다. 앞의 몇 개만 적는다
const shorten = s => s.replace(/((?:추가|빠짐): )([^/]+)/g, (_, k, list) => { const a = list.trim().split(", "); return k + a.slice(0, 3).join(", ") + (a.length > 3 ? ` 외 ${a.length - 3}개` : "") + (list.endsWith(" ") ? " " : ""); });
// 등록할 때 허브가 남긴 경고. 비교 표와 머리의 만료에 지금 값이 있는 것은 뺀다
const warned = v => v.warnings.filter(w => !(/^만료까지 \d+일/.test(w) || before(v) && /SAN이 다릅니다|도메인 목록이 다르/.test(w)));
function warnings(v, d) {
  const un = (d?.uncovered ?? []).map(target).filter(Boolean), out = [];
  if (gone(v.not_after) && on(v).length) out.push(note("fail", `만료된 인증서 사용 중 ${on(v).length}대. 접속하면 보안 경고가 나옵니다.`));
  if (un.length) out.push(note("warn", un.length === pool().length ? "도메인 불일치로 배포 가능한 서버 없음" : `도메인 불일치로 배포할 수 없는 서버 ${un.length}대: ${serverList(un, 8)}`));
  for (const w of warned(v)) out.push(note("warn", host(shorten(polite(w)))));
  return out.join("");
}

/* ---------- 단계별 사용 현황 ---------- */
const fits = (v, d) => pool().filter(t => serves(t, v) || (d ? !d.uncovered.includes(t.id) : covers(v, t.name))); // 이 인증서를 쓸 수 있는 서버
const usedBy = list => `<ul class="hosts">${list.map(t => `<li>${serverName(t)}</li>`).join("")}</ul>`;
// 확인 필요한 서버는 늘 보이고, 나머지 이름은 줄을 펼쳐야 보인다
function stageUse(n, list, v, worry) {
  const here = list.filter(t => t.stage === n), mine = here.filter(t => serves(t, v)), bad = worry.filter(x => x.t.stage === n), odd = new Set(bad.map(x => x.t)), rest = here.filter(t => !serves(t, v) && !odd.has(t));
  const of = t => t.error ? KIND.down[0] : certOf(t.fp) ? `인증서 #${certOf(t.fp).id}` : t.fp ? KIND.other[0] : KIND.none[0], groups = [...(mine.length ? [["사용", mine]] : []), ...uniq(rest.map(of)).sort().map(k => [k, rest.filter(t => of(t) === k)])];
  const dl = rows => `<div class="detail"><dl>${rows.map(([k, x]) => `<div><dt>${k}</dt><dd>${x}</dd></div>`).join("")}</dl></div>`, pct = here.length ? mine.length / here.length * 100 : 0;
  const row = `<span class="name">${n}단계</span><span class="track" aria-hidden="true">${pct ? `<i data-w="${pct.toFixed(1)}"></i>` : ""}</span><span class="num"><b>${mine.length}</b><span class="mute">/${here.length}</span><span class="sr">대 사용</span></span><span class="state">${bad.length ? `확인 필요 ${bad.length}` : mine.length === here.length ? "전체 사용" : mine.length ? "일부 사용" : "미사용"}</span>`;
  return `<li class="stage" data-k="s:${n}">${groups.length ? `<details data-k="use:${n}"><summary class="row" data-k="use-s:${n}">${row}<span class="when mute">${icon("down")}</span></summary>${dl(groups.map(([k, l]) => [`${k} ${l.length}대`, usedBy(l)]))}</details>` : `<div class="row">${row}</div>`}${bad.length ? dl(uniq(bad.map(x => x.why)).map(w => [w === "expired" ? "만료" : KIND[w][0], serverList(bad.filter(x => x.why === w).map(x => x.t), 8)])) : ""}</li>`;
}
function usage(v, d) {
  // 이 인증서를 써야 하거나 마지막으로 쓰던 서버 가운데 확인이 필요한 것
  const list = fits(v, d), worry = care().filter(({ t }) => !serves(t, v) && (want(t) === v || t.fp === v.fp)), out = onOut(v), idle = !on(v).length && !worry.length && !isBase(v) || !list.length;
  return `<section class="stages" aria-labelledby="use-h" data-k="use">${cap("use-h", "단계별 사용 현황")}${idle ? `<p class="none">${hub.s.hub.simulate && v.last ? "사용 서버 없음. 시험 모드에서는 서버의 인증서가 바뀌지 않음" : "사용 서버 없음"}</p>` : `<ol>${stages(list).map(n => stageUse(n, list, v, worry)).join("")}</ol>`}${out.length ? `<p class="under">배포 제외 서버 ${out.length}대 사용: ${serverList(out, 8)}</p>` : ""}</section>`;
}
const total = t => sum(Object.values(t).filter(Number.isFinite));
function history(d) {
  if (!d.deployments.length) return '<p class="none">배포 기록 없음</p>';
  return `<table class="tbl runs" aria-labelledby="runs-h"><thead><tr><th scope="col">배포</th><th scope="col">상태</th><th scope="col">범위</th><th scope="col">성공</th><th scope="col">실행자</th><th scope="col">시작</th><th scope="col">소요 시간</th></tr></thead><tbody>${d.deployments.map(x => `<tr data-k="d:${x.id}" data-href="#deployments/${x.id}"><th scope="row"><a class="mono" data-row data-k="d-go:${x.id}" href="#deployments/${x.id}">#${x.id}</a></th><td>${depWord(x.status)}</td><td>${esc(scopeText(x))}</td><td>${x.tally.success ?? 0}${mute(`/${total(x.tally)}${x.tally.failed ? `, 실패 ${x.tally.failed}` : ""}`)}</td><td>${esc(x.started_by)}</td><td>${mute(time(x.started_at))}</td><td>${x.finished_at ? mute(took(x.started_at, x.finished_at)) : ""}</td></tr>`).join("")}</tbody></table>`;
}
// 서버에서 접속하는 PC 쪽으로 이어지는 차례. 없는 것은 지어내지 않고 이름과 뜻만 적는다
function chain(d) {
  if (!d.chain.length) return '<p class="none">보관한 인증서를 읽을 수 없음</p>';
  const top = d.chain.at(-1), one = d.chain.length === 1, row = (k, name, ...lines) => `<li data-k="c:${k}"><p${k === 0 ? ' class="mono"' : ""}>${host(name)}</p>${lines.map(x => `<p class="mute">${x}</p>`).join("")}</li>`;
  return `<ol class="chain">${d.chain.map((c, i) => i === 0 ? row(i, c.name, "서버 인증서") : row(i, c.name, `${c.root ? "루트" : "중간"} 인증서, ${esc(c.key)}`, `${time(c.not_after, "day")} 만료, ${fpShort(c.fp)}`)).join("")}${top.root ? "" : row("top", top.issuer, one ? "발급 기관, 파일에 없음" : "루트 인증서, 파일에 없음")}</ol>`;
}
ACT["cert-pem"] = el => once("cert-pem", async () => {
  const r = await call(`/certs/${el.dataset.v}/fullchain.pem`), name = r.headers.get("content-disposition")?.match(/filename="([^"]+)"/)?.[1] ?? "fullchain.pem", href = URL.createObjectURL(await r.blob());
  Object.assign(document.createElement("a"), { href, download: name }).click(); setTimeout(() => URL.revokeObjectURL(href), 4000);
  toast(`${name} 다운로드`, { kind: "ok" });
});
const plainDN = (dn, cn) => { const m = dn?.match(/^CN=([^,]+)$/); return esc(m ? m[1] : dn ?? cn); }; // 이름 하나뿐이면 CN= 을 떼고 적는다
function certFacts(v, d) {
  const leaf = d?.chain[0], own = leaf && leaf.subject !== `CN=${v.cn}`, hex = (k, name, x) => `<dt>${k}</dt><dd>${fpHTML(x)} ${copyButton(name, x)}</dd>`;
  return `<dl class="facts"><dt>도메인</dt><dd>${v.sans.length ? nameList(v.sans, 12, "sans") : "SAN 없음"}${copyButton("도메인", sansOf(v).join("\n"), sansOf(v).length > 1 ? "모두 복사" : "복사")}</dd>${own ? `<dt>주체</dt><dd>${host(leaf.subject)}</dd>` : ""}
    <dt>발급 기관</dt><dd>${plainDN(leaf?.issuer_dn, v.issuer)}</dd><dt>유효기간</dt><dd>${time(v.not_before, "day")} ~ ${time(v.not_after, "day")}</dd><dt>키</dt><dd>${esc(v.key)}${leaf ? `<br>${mute(esc(leaf.signature))}` : ""}</dd>
    ${v.serial ? hex("시리얼", "시리얼 번호", v.serial) : ""}${hex("SHA-256", "SHA-256 지문", v.fp)}${d?.thumb_sha1 ? hex("SHA-1", "SHA-1 지문", d.thumb_sha1) : ""}</dl>`;
}
view("certs/:id", {
  nav: "certs", title: r => `인증서 #${r.params.id}${version(r.params.id) ? ` ${version(r.params.id).cn}` : ""}`, needs: r => [url(r.params.id)],
  html: r => {
    const id = r.params.id, d = data(url(id)), v = version(id) ?? d;
    if (!v) return missing(id, `인증서 #${id}`);
    const b = base(), old = before(v), run = live(), mine = run?.version_id === v.id, n = pool().length, hold = mine && holdOf(run.id);
    const todo = !run && !late(v) && pool().some(t => want(t) === v && kind(t) === "old"); // 배포하면 풀리는 서버가 있을 때만 파랑
    const act = mine ? `<a class="btn${hold && can() ? " main" : ""}" href="#deployments/${run.id}" data-k="prepare">배포 #${run.id} ${hold && can() && !holdBlock(hold) ? "승인 검토" : hold && can() ? "확인" : "보기"}</a>` : can() ? `<a class="btn${todo ? " main" : ""}" href="#certs/${v.id}/deploy" data-k="prepare">배포 준비</a>` : "";
    return `<div class="cert-one"><header class="lead"><p class="crumb"><a href="#certs">인증서</a></p><h1>인증서 #${v.id}</h1><p>${meta(isBase(v) ? "최신" : b ? `이전 인증서, 최신은 ${certLink(b.id)}` : "", mono(host(v.cn)), ends(v, on(v).length || isBase(v)), n ? `사용 ${on(v).length}/${n}대` : "", `<span class="nb">${esc(v.uploaded_by)} ${dot(v.uploaded_at)} 등록</span>`)}</p>
        <p class="acts">${act}<button type="button" class="btn" data-act="cert-pem" data-v="${v.id}" data-k="pem"${isSending("cert-pem") ? ' aria-disabled="true"' : ""}>fullchain.pem 다운로드</button></p></header>
      <div data-k="warn" class="warns">${warnings(v, d)}</div>
      <div class="split"><div class="body">${usage(v, d)}
        ${old ? `<section class="sec" data-k="diff" aria-labelledby="diff-h">${cap("diff-h", `인증서 #${old.id}과 비교`.replace(/#(\d+)과/, (_, x) => no(x, "과", "와")), 0, `#certs/${old.id}`, `#${old.id} 보기`)}${diffTable(old, v, `인증서 #${old.id}, #${v.id} 비교`)}</section>` : ""}
        <section class="sec" data-k="history" aria-labelledby="runs-h">${cap("runs-h", "배포 기록")}${d ? history(d) : waiting(url(id))}</section></div>
      <aside aria-label="인증서 정보"><section aria-labelledby="info-h">${cap("info-h", "인증서 정보")}${certFacts(v, d)}</section>
        <section aria-labelledby="chain-h">${cap("chain-h", "체인")}${d ? chain(d) : waiting(url(id))}</section></aside></div></div>`;
  },
});

/* ========== 배포 준비 ==========
   운영 서버가 바뀌기 전의 마지막 화면. 몇 대가 어떤 차례로 바뀌고 어디서 승인을 기다리는지를 그대로 그린다.
   범위와 승인은 주소에 둔다 (새로 고쳐도 남는다). 선택한 서버와 검색 글자는 state.ui.prep[인증서 번호] 에 둔다. */
const SCOPES = ["all", "stale", "selected"];
const mem = id => (state.ui.prep ??= {})[id] ??= { picked: new Map(), find: "", said: "", at: null, scope: null }; // picked: {번호: 이름}. 지운 번호를 다른 서버가 받으면 선택한 것이 아니다
function prepare(v, r) {
  const F = mem(v.id), all = pool(), rest = stale(v), d = data(url(v.id)), s = hub.s;
  // 범위를 고르지 않고 들어왔을 때의 기본: 한 대라도 사용하기 시작했으면 남은 서버만. 보는 사이에는 바꾸지 않는다
  if (F.at !== r) { F.at = r; F.scope = SCOPES.includes(r.q("scope")) ? r.q("scope") : on(v).length && rest.length ? "stale" : "all"; }
  const scope = F.scope, approval = r.q("approval") ? r.q("approval") === "1" : s.hub.approval;
  const list = scope === "all" ? all : scope === "stale" ? rest : all.filter(t => F.picked.get(t.id) === t.name);
  const order = plan(list), first = !list.length ? [] : approval ? order[0].groups.flat() : list, un = new Set(d?.uncovered ?? []);
  const P = { v, d, F, r, all, rest, scope, approval, list, order, first, un, bare: list.filter(t => un.has(t.id)), broken: list.filter(t => t.problems.length), down: list.filter(t => t.error), blind: list.filter(t => !t.error && !t.fp),
    again: list.filter(t => serves(t, v)), strange: list.filter(t => !t.error && t.fp && !certOf(t.fp) && t.version === null),
    back: list.filter(t => { const w = want(t); return w && w.id > v.id && !un.has(t.id); }), // 더 최근 인증서를 써야 하는 서버. 이름 하나짜리 새 인증서가 따로 있는 것은 되돌리는 것이 아니다
    dead: gone(v.not_after), late: late(v), sig: `${scope}|${approval ? 1 : 0}|${list.map(t => `${t.id}.${t.stage}`).join()}` };
  P.lower = P.back.filter(t => (certOf(t.fp)?.id ?? t.version ?? 0) > v.id); // 지금 더 최근 인증서를 쓰고 있어 정말로 내려가는 서버
  P.refused = P.late && !s.hub.simulate;
  P.sig += `|${P.late ? 1 : 0}|${P.back.length}|${P.lower.length}`;
  P.from = s.versions.find(x => x.id === most((list.length ? list : all).filter(t => !t.error && t.version && t.version !== v.id).map(t => t.version))) ?? null;
  // 그대로면 배포가 중단되는 첫 차례: 거부될 인증서면 첫 서버, 아니면 접속이 안 되는 서버가 든 차례
  P.stop = null;
  for (const [i, o] of order.entries()) { const g = P.refused ? 0 : o.groups.findIndex(x => x.some(t => t.error)); if (g >= 0) { P.stop = { i, g, stage: o.stage, after: sum(o.groups.slice(g + 1).map(x => x.length)) + sum(order.slice(i + 1).map(x => x.groups.flat().length)) }; break; } }
  P.blocks = blocksOf(P);
  return P;
}
const most = list => { const n = new Map(); for (const x of list) n.set(x, (n.get(x) ?? 0) + 1); return [...n].sort((a, b) => b[1] - a[1] || b[0] - a[0])[0]?.[0]; };
// 이번 배포에서만 빼는 단추. 빼고 나면 "직접 선택"이 된다
const without = (P, off, k) => P.list.length > off.length ? `<button type="button" class="link" data-act="cert-drop" data-v="${off.map(t => t.id).join()}" data-k="drop:${k}">이번 배포에서 ${off.length}대 빼기</button>` : "";
// 시작을 막는 것: [까닭, 푸는 길]. 허브도 같은 것을 거부한다
function blocksOf(P) {
  const { list, all, scope, v, d } = P, out = [], other = live(), shut = closed(), max = hub.s.hub.max_selected;
  if (shut) out.push([shut, ""]);
  if (other) {
    const h = holdOf(other.id);
    out.push([`배포 #${other.id} ${h ? holdBlock(h) ? "중단 필요" : "승인 대기 중" : "진행 중"}`, `<a class="link" href="#deployments/${other.id}" data-k="b:live">배포 #${other.id} 보기</a>`]);
  }
  const bad = uniq([...P.broken, ...P.bare]), drop = without(P, bad, "bad"); // 둘 다 있으면 한 번에 뺀다
  if (P.broken.length) out.push([`설정 오류 ${P.broken.length}대: ${names(P.broken, 4)}`, `<a class="link" href="#targets/${P.broken[0].id}/edit" data-k="b:rule">${esc(short(P.broken[0].name))} 설정 수정</a>${P.bare.length ? "" : drop}`]);
  if (P.bare.length) out.push([P.bare.length === all.length ? "이 인증서의 도메인을 쓰는 서버 없음" : `도메인 불일치 ${P.bare.length}대: ${names(P.bare, 4)}`, drop]);
  if (!d && !errorOf(url(v.id))) out.push(["도메인 확인 중", ""]);
  if (!list.length) out.push(!all.length ? ["배포 대상 서버 없음", '<a class="link" href="#targets" data-k="b:none">서버 목록</a>'] : scope === "stale" ? [`배포 대상 ${all.length}대 모두 #${v.id} 사용 중`, ""] : ["선택한 서버 없음", ""]);
  if (scope === "selected" && list.length > max) out.push([`한 번에 ${max}대까지 선택 가능`, ""]);
  return out;
}

const choose = changes => { const P = shownPrep(); P.F.said = ""; setQuery({ scope: P.scope, approval: P.approval ? "1" : "0", ...changes }); };
const shownPrep = () => { const r = state.route, v = version(r.params.id) ?? data(url(r.params.id)); return prepare(v, r); };
CHANGE["cert-scope"] = el => choose({ scope: el.value });
CHANGE["cert-approval"] = el => choose({ approval: el.value });
CHANGE.pick = el => { const { F } = shownPrep(), t = target(el.value); F.said = ""; if (el.checked) F.picked.set(t.id, t.name); else F.picked.delete(t.id); state.ask = null; render(); };
ACT["cert-drop"] = el => { const P = shownPrep(), off = new Set(el.dataset.v.split(",").map(Number)); P.F.picked = new Map(P.list.filter(t => !off.has(t.id)).map(t => [t.id, t.name])); choose({ scope: "selected" }); $('[data-k="scope:selected"]')?.focus({ preventScroll: true }); };
ACT["cert-scope"] = el => { choose({ scope: el.dataset.v }); $(`[data-k="scope:${el.dataset.v}"]`)?.focus({ preventScroll: true }); };
// 단계 통째로 넣고 빼기. 검색 글자가 있으면 찾은 서버만
ACT["cert-stage"] = el => { const P = shownPrep(), [s, add] = el.dataset.v.split(":"); P.F.said = ""; for (const t of P.all.filter(t => String(t.stage) === s && found(P.F, t))) if (add === "1") P.F.picked.set(t.id, t.name); else P.F.picked.delete(t.id); state.ask = null; render(); $(`[data-k="stage:${s}:${add === "1" ? 0 : 1}"]`)?.focus({ preventScroll: true }); };
INPUT["cert-find"] = el => { shownPrep().F.find = el.value; render(); };
const found = (F, t) => { const q = lower(F.find.trim()); return !q || [t.name, `${t.host}:${t.port}`, t.credential].some(x => lower(x).includes(q)); };

// 시작. 누르기 직전에 허브의 상태를 다시 읽어, 화면에서 본 서버와 하나라도 다르면 보내지 않는다
async function begin(id, shown) {
  const F = mem(id), path = `certs/${id}/deploy`; F.said = "";
  await load(true);
  const v = version(id) ?? data(url(id)), P = prepare(v, F.at), n = P.list.length;
  if (hub.fails) { F.said = "허브 응답이 없어 시작하지 않았습니다. 변경된 서버는 없습니다"; return; }
  if (P.blocks.length || P.sig !== shown) { F.said = "상태가 변경되어 시작하지 않았습니다. 내용을 확인하고 다시 시도하세요"; return; }
  const fields = [["scope", P.scope]];
  if (P.scope === "stale") fields.push(["stale_seen", n]);
  if (P.scope === "selected") for (const t of P.list) fields.push(["target", `${t.id}:${t.name}`]);
  if (P.approval) fields.push(["stage_approval", "on"]);
  let out;
  try { out = await send(`/certs/${id}/deploy`, fields); } catch (e) { F.said = e.message; if (state.route.path !== path) toast(e.message, { kind: "fail" }); return; }
  const here = state.route.path === path;
  if (!out.ok) { F.said = spoken(out); if (!here) toast(F.said, { kind: "fail" }); return; }
  const dep = numberIn(out.location); delete state.ui.prep[id];
  toast(`배포 #${dep} 시작${hub.s.hub.simulate ? ". 시험 모드, 서버 변경 없음" : P.approval && P.order.length > 1 ? `. ${P.order[0].stage}단계 ${P.first.length}대부터` : `. ${n}대`}`, { kind: "run", link: here ? null : [`#deployments/${dep}`, `배포 #${dep} 보기`] });
  if (here) go(`#deployments/${dep}`);
}
// 보내는 동안 단추가 다시 그려지므로 값은 누른 순간에 읽어 둔다
ACT["cert-deploy"] = el => { const { v, token } = el.dataset; return once(v, () => begin(Number(v.split(":")[1]), token)); };
DO["cert-deploy"] = (id, token) => begin(Number(id), token);

/* 그리기 */
const radio = (name, value, on, title, text, num, off = false) => `<label class="choice"><input type="radio" name="${name}" value="${value}" data-change="cert-${name}" data-k="${name}:${value}"${on ? " checked" : ""}${off ? " disabled" : ""}><span><b>${title}</b>${text ? `<small>${text}</small>` : ""}</span><span class="num">${num}</span></label>`;
function choices(P) {
  const { v, scope, approval, all, rest, F, order } = P, out = hub.s.targets.length - all.length, gates = Math.max(0, order.length - 1), picked = all.filter(t => F.picked.get(t.id) === t.name).length;
  return `<div class="choices"><fieldset data-k="scope"><legend>배포 대상</legend>
      ${radio("scope", "all", scope === "all", "전체", out ? `배포 제외 ${out}대 미포함` : "", `${all.length}대`, !all.length)}
      ${radio("scope", "stale", scope === "stale", "미적용 서버", `#${v.id} 미사용, 접속 불가와 미점검 포함`, `${rest.length}대`, !rest.length)}
      ${radio("scope", "selected", scope === "selected", "직접 선택", "", picked ? `${picked}대` : "", !all.length)}</fieldset>
    <fieldset data-k="approval"><legend>진행 방식</legend>
      ${radio("approval", "1", approval, "단계별 승인", "단계가 끝날 때마다 승인 대기", gates ? `승인 ${gates}회` : "")}
      ${radio("approval", "0", !approval, "자동 진행", "실패할 때만 중단", "")}</fieldset></div>`;
}
// 사전 점검: 배포를 막지는 않지만 누르기 전에 알아야 할 것. 급한 것부터
function checks(P) {
  const { v, d, list, from, order, stop, scope } = P, out = [], add = (head, n, text = "", more = "") => out.push(`<li data-k="c:${out.length}"><p class="c-h"><b>${head}</b>${n ? `<span>${n}대</span>` : ""}</p>${text ? `<p class="c-t">${text}</p>` : ""}${more ? `<p class="c-a">${more}</p>` : ""}</li>`);
  if (!list.length) return "";
  const cut = from ? nameDiff(from, v).cut : [], low = P.all.filter(t => t.stage < order[0].stage);
  if (P.late) add(P.dead ? "만료된 인증서" : "24시간 이내 만료", 0, P.refused ? "첫 서버의 유효기간 검사에서 거부되어 배포가 중단됩니다." : `${time(v.not_after)} 만료`);
  if (P.back.length) add("최신 인증서 아님", P.back.length, `최신 ${uniq(P.back.map(t => want(t).id)).map(certLink).join(", ")}${P.lower.length ? `, 더 최근 인증서 사용 중 ${P.lower.length}대` : ""}`);
  if (P.down.length) add("접속 불가", P.down.length, `${P.down.slice(0, 6).map(t => `${serverName(t)} ${errorText(t.error)}`).join(", ")}${P.down.length > 6 ? ` 외 ${P.down.length - 6}대` : ""}`, `${without(P, P.down, "down")}${scanButton("지금 점검", "link")}`);
  if (P.strange.length) add("미등록 인증서 사용", P.strange.length, serverList(P.strange, 6), without(P, P.strange, "strange"));
  if (P.blind.length) add("미점검", P.blind.length, serverList(P.blind, 6), P.down.length ? "" : scanButton("지금 점검", "link"));
  if (d?.chain.length === 1 && !d.chain[0].root) add("중간 인증서 없음", 0, "일부 기기에서 인증서 오류");
  if (cut.length) add("도메인 제외", 0, `${some(cut, 4)} 접속 시 인증서 오류`);
  if (from && from.key !== v.key) add("키 종류 변경", 0, "구형 기기 접속 확인 필요");
  if (!P.late && near(v)) add(`만료 ${dday(v)}`, 0, "30일 이내 재교체 필요");
  if (low.length && !on(v).length) add(`${low[0].stage}단계 미시험`, 0, `낮은 단계 ${low.length}대에 배포한 적 없음`);
  if (P.again.length) add(`이미 #${v.id} 사용`, P.again.length, "같은 인증서를 다시 설치하고 서비스 재적용", scope === "all" && P.rest.length ? `<button type="button" class="link" data-act="cert-scope" data-v="stale" data-k="only-stale">미적용 ${P.rest.length}대만 선택</button>` : "");
  return `<section aria-labelledby="check-h" data-k="checks">${cap("check-h", "사전 점검")}${out.length ? `<ul class="cautions">${out.join("")}</ul>` : '<p class="none">이상 없음</p>'}</section>`;
}
const side = P => `<aside aria-label="사전 점검과 변경 사항">${checks(P)}
  ${P.from ? `<section aria-labelledby="change-h" data-k="change"><header class="cap"><h2 id="change-h">변경 사항</h2><p class="mute mono">#${P.from.id} → #${P.v.id}</p></header>${changes(P.from, P.v)}</section>` : ""}
  <section aria-labelledby="fail-h" data-k="fail">${cap("fail-h", "실패 시")}<p class="fail-t">실패한 서버는 이전 인증서로 복구되고, 다음 차례부터 배포되지 않습니다. 시간 초과, 접속 끊김, 복구 실패, 배포 후 확인 실패는 자동 복구되지 않을 수 있습니다.</p></section></aside>`;
// 도메인 불일치는 이번 배포에 들어 있을 때만 붉게. 전부 불일치면 까닭은 아래 줄이 말한다
const pickCell = P => t => P.un.has(t.id) ? { cls: P.F.picked.get(t.id) === t.name ? "bad" : "", flag: "도메인 불일치" } : t.problems.length || t.error || !t.fp ? riskCell(t) : { flag: t.version ? `#${t.version}` : "미등록" };
const planCell = P => t => P.un.has(t.id) ? { cls: P.bare.length < P.all.length ? "bad" : "", flag: "도메인 불일치" } : riskCell(t);
// 실제로 도는 차례
function orderView(P) {
  const { F, all, list, order, approval, stop, scope } = P, pick = scope === "selected", shown = pick ? all.filter(t => found(F, t)) : list, seen = pick ? stages(shown) : order.map(o => o.stage);
  if (!all.length || !seen.length) return pick && all.length ? '<p class="none">조건에 맞는 서버 없음</p>' : '<p class="none">배포할 서버 없음</p>';
  return seen.map(s => {
    const at = order.findIndex(o => o.stage === s), o = order[at], n = o ? o.groups.flat().length : 0, here = shown.filter(t => t.stage === s), all1 = here.every(t => F.picked.get(t.id) === t.name), some1 = here.some(t => F.picked.get(t.id) === t.name), what = F.find.trim() ? "검색 결과 선택" : "전체 선택";
    const ends = stop && !pick && at === stop.i, edge = ends ? `${P.refused ? "유효기간 검사에서 거부" : "접속 불가로 실패 예상"}${stop.after ? `, 이후 ${stop.after}대 미배포` : ""}` : "", inside = ends && o.size > 1 && stop.g < o.groups.length - 1;
    const body = pick ? orderHTML([here], { size: 1, pick: new Map(list.map(t => [t.id, t.name])), cell: pickCell(P) })
      : o.size === 1 || o.groups.length === 1 ? `<div class="solo"><p class="batch-h">${n === 1 ? "1차" : o.size === 1 ? "1대씩" : "1차"}</p>${orderHTML(o.groups, { size: 1, cell: planCell(P) })}</div>`
      : orderHTML(o.groups, { size: o.size, cell: planCell(P), failAt: ends ? stop.g : -1, edge });
    const right = pick ? `<p class="leg-a">${all1 ? "" : `<button type="button" class="link" data-act="cert-stage" data-v="${s}:1" data-k="stage:${s}:1"><span class="sr">${s}단계 </span>${what}</button>`}${some1 ? `<button type="button" class="link" data-act="cert-stage" data-v="${s}:0" data-k="stage:${s}:0"><span class="sr">${s}단계 </span>선택 해제</button>` : ""}</p>` : `<p class="mute">${at === 0 ? "바로 시작" : approval ? "승인 후 시작" : "자동 진행"}</p>`;
    return `<section class="leg${stop && !pick && at > stop.i ? " after" : ""}" data-k="st:${s}" aria-label="${s}단계"><header><h3>${s}단계 ${mute(pick ? `${here.filter(t => F.picked.get(t.id) === t.name).length}/${here.length}대` : `${n}대`)}</h3>${right}</header>${body}${edge && !inside ? `<p class="edge">${edge}</p>` : ""}</section>`;
  }).join("");
}
// 아래에 붙는 줄: 지금 시작되는 것 한 줄과 단추 하나
function dock(P) {
  const { v, F, list, order, first, approval, blocks, dead, late, back, lower: falls } = P, key = `cert-deploy:${v.id}`, n = list.length, sim = hub.s.hub.simulate, one = order.length === 1, off = blocks.length > 0;
  const label = n ? `${n}대 배포` : "배포", wrap = html => `<div class="dock" data-k="bar">${html}</div>`, steps = !one && approval;
  if (isSending(key) && !asking(key)) return wrap(`<p class="say mute">허브 응답 대기 중</p><button type="button" class="btn main big" aria-disabled="true" data-k="start">배포 시작 중</button>`);
  if (!off && asking(key)) {
    const box = askBox({ key, token: P.sig, cls: late ? "danger" : "main", yes: label, no: "취소",
      title: late ? `${dead ? "만료된" : "24시간 이내에 만료되는"} 인증서 #${v.id} 배포` : falls.length ? `${falls.length}대를 이전 인증서 ${no(v.id, "으로", "로")} 변경` : `최신이 아닌 인증서 #${v.id} 배포`,
      body: P.refused ? "첫 서버의 유효기간 검사에서 거부되어 배포가 실패로 끝납니다. 서버의 인증서는 바뀌지 않습니다." : `${meta(`최신 ${uniq(back.map(t => want(t).id)).map(x => `#${x}`).join(", ") || `#${hub.s.latest_id}`}`, `#${v.id} ${ends(v, true)}`, steps ? `${order[0].stage}단계 ${first.length}대부터, 이후 단계별 승인` : `${n}대 중단 없이 진행`)}` });
    if (box) return wrap(box);
  }
  const say = P.refused && !off ? '<p class="say"><b>첫 서버에서 거부 예상</b></p>' : off ? `<ul class="say" id="prep-why">${blocks.map(([why, fix], i) => `<li data-k="b:${i}"><b>${why}</b> ${fix}</li>`).join("")}</ul>`
    : `<p class="say">${meta(sim ? "시험 모드, 서버 변경 없음" : "", steps ? `<b>${order[0].stage}단계 ${first.length}대 배포 후 승인 대기</b>` : `<b>${one ? `${order[0].stage}단계 ${n}대` : `${order.length}개 단계 ${n}대 연속 배포`}</b>`, steps ? mute(`나머지 ${n - first.length}대는 단계별 승인 후`) : "")}</p>`;
  const button = off ? `<button type="button" class="btn main big" aria-disabled="true" aria-describedby="prep-why" data-k="start">${label}</button>` : late || back.length ? askButton({ key, text: label, cls: P.refused ? "big" : "main big", token: P.sig }) : `<button type="button" class="btn main big" data-act="cert-deploy" data-v="${key}" data-token="${P.sig}" data-k="start">${label}</button>`;
  return wrap(`${F.said ? note("fail", esc(F.said)) : ""}${say}${button}`);
}
view("certs/:id/deploy", {
  nav: "certs", roles: ["admin", "operator"], title: r => `인증서 #${r.params.id} 배포`, needs: r => [url(r.params.id)],
  html: r => {
    const id = r.params.id, v = version(id) ?? data(url(id));
    if (!v) return missing(id, `인증서 #${id} 배포`);
    const P = prepare(v, r), { list, all, scope, F } = P, pick = scope === "selected";
    return `<div class="prep"><header class="lead"><p class="crumb"><a href="#certs/${v.id}" data-k="up">인증서 #${v.id}</a></p><h1>인증서 #${v.id} 배포</h1><p>${meta(mono(host(v.cn)), ends(v, true))}</p></header>
      <div class="split">${choices(P)}${side(P)}
        <section class="seq" aria-labelledby="seq-h" data-k="seq"><header class="cap"><h2 id="seq-h">${pick ? "서버 선택" : "배포 순서"} <span class="cnt-n" data-count>${pick ? `${list.length}/${all.length}대` : `${list.length}대`}</span></h2>${pick ? `<input type="search" data-input="cert-find" data-k="find" aria-label="서버 검색" placeholder="이름, 주소, 계정" value="${esc(F.find)}">` : suffix() && list.length ? `<p class="mute">${mono(esc(suffix()))} 생략</p>` : ""}</header>
        ${orderView(P)}</section></div>
      ${dock(P)}</div>`;
  },
});
