/* certhub.knuh 관리 콘솔: 알림, 감사 기록, 접속 계정, 배포 스크립트.
   가끔 여는 화면들이다. 한 달 만에 열어도 바로 읽히게, 같은 일은 한 줄로 접고 예외만 도드라지게 한다.
   문구: 상태와 내용은 이름씨로 짧게. 문장은 되돌릴 수 없는 일과 오류를 고치는 방법에만 둔다. */
import { $, ACT, CHANGE, DO, INPUT, ROLE, SUBMIT, SOON, askBox, askButton, asking, byName, can, cap, certLink, certOf, closed, copyButton, data, deployment, dot, dropDraft, empty, errorText, esc, every, expired, fillForm, formError, fpShort, go, gone, gone404, hl, hms, holdOf, hub, icon, isAdmin, isSending, left, leftText, lower, meta, note, now, once, polite, queryHref, render, say, sayWhen, scanButton, send, serverLink, short, spoken, st, startDraft, state, submit, target, time, toast, uniq, version, view, waited, waiting, want, weekday, working, ymd } from "./console-core.js";

/* ---------- 함께 쓰는 조각 ---------- */
// 한 줄로 접은 묶음. 펼친 것은 이 탭에서만 기억한다
const folds = new Set();
const foldId = k => `fold-${k.replace(/\s+/g, "_")}`;
const foldButton = (k, text) => `<button type="button" class="link adm-fold" data-act="adm-fold" data-v="${esc(k)}" data-k="fold:${esc(k)}" aria-expanded="${folds.has(k)}" aria-controls="${esc(foldId(k))}">${text}${icon(folds.has(k) ? "up" : "down")}</button>`;
ACT["adm-fold"] = el => { const k = el.dataset.v; if (!folds.delete(k)) folds.add(k); render(); };
const mute = x => x ? `<span class="mute">${x}</span>` : "";
const mono = x => `<span class="mono">${x}</span>`;
// 서버 이름의 묶음. more(t) 는 이름 옆에 붙일 말
const servers = (list, more = () => "") => `<ul class="adm-srv">${list.map(t => `<li>${serverLink(t.id, t.name, "mono")}${more(t)}</li>`).join("")}</ul>`;
const kv = rows => `<dl class="adm-kv">${rows.filter(Boolean).map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>`;
const has = (q, ...v) => !q || v.some(x => lower(x).includes(q));
const query = r => lower(r.q("q").trim());
const finder = (r, label) => `<input type="search" data-q="q" data-k="q" aria-label="${label}" placeholder="${label}" maxlength="120" autocomplete="off" value="${esc(r.q("q"))}">`;
const found = (n, all, unit) => `<p class="cnt" data-count>${all}${unit} 중 ${n}${unit}</p>`;
const clearLink = r => `<a class="btn" href="#${r.path}" data-replace data-k="clear">필터 초기화</a>`;
const none = r => empty("검색 결과 없음", "", clearLink(r));
// 허브에서 온 글의 번호를 그 배포와 인증서로 잇는다. 읽은 목록(배포 50건, 인증서 200개)보다 오래된 번호도 화면은 있다
const older = (list, total, id) => total > list.length && id < list.at(-1)?.id;
const REF = { "배포": ["deployments", id => deployment(id) || older(hub.s.deployments, hub.s.deployments_total, id)], "인증서": ["certs", id => version(id) || older(hub.s.versions, hub.s.versions_total, id)] };
const refs = (text, q = "") => text.split(/((?:배포|인증서) #\d+(?:, #\d+)*)/).map((part, i) => {
  if (!(i % 2)) return hl(part, q);
  const [what, ...ids] = part.split(/,? /), [to, known] = REF[what];
  return ids.map((id, n) => { const text = n ? id : `${what} ${id}`; return known(Number(id.slice(1))) ? `<a class="nb" href="#${to}/${id.slice(1)}">${hl(text, q)}</a>` : hl(text, q); }).join(", ");
}).join("");

/* ---------- 알림 ----------
   알림은 점검할 때만 열리고 닫힌다 (monitor.py). 그래서 배포로 이미 고쳐진 서버의 알림도 다음 점검까지 열려 있다: 맨 아래에 흐리게 둔다.
   한 인증서가 만료될 때 서버마다 알림이 하나씩 열린다. 같은 까닭은 한 줄로 묶고, 서버는 펼쳐서 본다. */
// 급한 것부터. [이름, 상태의 낱말, 표시, 몇 건부터 한 줄로 묶나]. 만료 예정은 아직 고장이 아니라 빨강이 아니다
const SECT = [
  ["unreachable", "접속 불가", "down", 6], ["expired", "만료", "expired", 2], ["mismatch", "인증서 불일치", "other", 6], ["cert-expired", "만료", "expired", 2],
  ["deploy-held", "승인 대기", "", 2], ["cert-expiry", "만료 예정", "", 2], ["target-expiry", "만료 예정", "", 2],
];
const sect = k => SECT.find(x => x[0] === k);
const numberOf = text => Number(text.match(/#(\d+)/)?.[1]);
const sentBy = a => Number(a.message.match(/배포 #(\d+)/)?.[1]); // "배포 #12 의 인증서와 다른 인증서를 …"
// 점검한 뒤에 상황이 바뀌어 다음 점검에서 닫힐 것으로 보이는 알림인가
function settled(a, t) {
  if (a.kind === "cert-expiry") return numberOf(a.subject) !== hub.s.latest_id;
  if (a.kind === "deploy-held") return !holdOf(numberOf(a.subject));
  if (!["unreachable", "mismatch", "target-expiry"].includes(a.kind)) return false;
  if (!t) return true; // 지웠거나 이름을 바꾼 서버
  if (t.error || !t.fp) return false;
  if (a.kind === "unreachable") return true;
  if (a.kind === "target-expiry") return left(t.not_after) > SOON;
  return hub.s.deployments.some(d => d.id >= sentBy(a) && d.status !== "running" && version(d.version_id)?.fp === t.fp);
}
const sectOf = (a, t) => a.kind === "target-expiry" && t && expired(t) ? "expired" : a.kind === "cert-expiry" && version(numberOf(a.subject)) && gone(version(numberOf(a.subject)).not_after) ? "cert-expired" : a.kind;
const causeOf = (k, a, t) => k === "settled" && a.target_id ? `${a.kind}|${t?.fp ?? ""}` : !t ? a.id : a.kind === "target-expiry" ? `${t.fp}|${t.enabled}` : a.kind === "mismatch" ? `${sentBy(a)}|${t.fp}` : a.kind === "unreachable" ? `${errorText(t.error ?? "")}|${a.first_seen.slice(0, 16)}` : a.id;
// 같은 까닭끼리. least 보다 적으면 묶지 않고 한 건씩 둔다
function bundle(list, cause, least) {
  const by = new Map();
  for (const a of list) { const c = cause(a); if (!by.has(c)) by.set(c, []); by.get(c).push(a); }
  return [...by].flatMap(([c, l]) => l.length >= least ? [[c, l]] : l.map(a => [`${a.id}`, [a]]));
}
const using = t => { const id = t.version ?? certOf(t.fp)?.id; return id ? mono(certLink(id)) : null; };
// 무엇이 잘못됐나. [내용, 덧붙일 사실]. 자료가 있으면 화면의 말로, 없으면 허브의 문구로
function problem(a, t) {
  if (a.kind === "deploy-held") { const h = holdOf(numberOf(a.subject)); return [`${h.next}단계 ${h.count}대`, ""]; }
  if (a.kind === "cert-expiry") { const v = version(numberOf(a.subject)); return v ? [`최신 인증서, ${gone(v.not_after) ? `${dot(v.not_after)} 만료` : `<span class="near">${leftText(v.not_after)}</span>`}`, "교체 인증서 없음"] : [refs(polite(a.message)), ""]; }
  // 주소를 고쳐 아직 다시 점검하지 않은 서버는 읽은 인증서가 없다. 그때는 허브의 문구를 그대로 쓴다
  if (a.kind === "unreachable" && t?.error) return [errorText(t.error), ""];
  if (a.kind === "mismatch" && t?.fp) { const d = deployment(sentBy(a)); return [`${using(t) ?? "미등록 인증서"} 사용`, d ? `<a href="#deployments/${d.id}">배포 #${d.id}</a> 기준 <a href="#certs/${d.version_id}">#${d.version_id}</a>` : ""]; }
  if (a.kind === "target-expiry" && t?.not_after) {
    const w = want(t), on = gone(t.not_after) ? `${dot(t.not_after)} 만료` : `<span class="near">${leftText(t.not_after)}</span>`;
    return [`${using(t) ?? "미등록 인증서"}, ${on}`, !t.enabled ? "배포 제외" : w && w.fp !== t.fp && !gone(w.not_after) ? `<a href="#certs/${w.id}">#${w.id}</a>로 교체 가능` : "교체 인증서 없음"];
  }
  return [refs(polite(a.message)), ""];
}
// 점검한 뒤에 풀린 까닭
const solved = (a, t) => a.kind === "deploy-held" ? "승인 대기 종료" : a.kind === "cert-expiry" ? `${mono(certLink(hub.s.latest_id))} 등록됨` : !t ? "서버 삭제 또는 이름 변경" : a.kind === "unreachable" ? "접속됨" : `${using(t) ?? "다른 인증서"} 사용`;
// 해결된 알림에는 그때의 허브 문구만 남아 있다. 짧은 말로 줄이고 원문은 title 에 둔다
function was(a) {
  const day = a.message.match(/(\d{4})-(\d\d)-(\d\d)/)?.slice(1).join("."), d = sentBy(a);
  return a.kind === "unreachable" ? errorText(a.message) : a.kind === "mismatch" ? (d ? refs(`배포 #${d} 인증서와 다름`) : "배포 인증서와 다름") : a.kind === "deploy-held" ? "승인 지연" : day ? `${day} 만료` : refs(polite(a.message));
}
const firstOf = list => list.reduce((x, a) => a.first_seen < x ? a.first_seen : x, list[0].first_seen);
// 보냈는지. 다 보냈으면 한 낱말이고, 경로 이름은 하나라도 못 보냈을 때만 적는다. 처음 발견한 점검에서 바로 보내므로 시각은 늦었을 때만 적는다
function sent(list) {
  const ways = list[0].sent.map((c, i) => { const all = list.map(a => a.sent[i]), bad = all.filter(x => !x.at && x.error).length; return { way: c.channel, bad, off: all.filter(x => !x.at).length - bad }; });
  const n = k => k === list.length ? "" : ` ${k}건`, last = list.flatMap(a => a.sent.map(c => c.at)).filter(Boolean).sort().at(-1), yet = list[0].resolved_at ? "미전송" : "대기";
  if (ways.every(w => w.off === list.length)) return mute(yet);
  if (!ways.some(w => w.bad || w.off)) return Date.parse(last) - Date.parse(list[0].first_seen) > 3e5 ? `${time(last, "say")} 완료` : mute("완료");
  return ways.map(w => `<span class="nb${w.bad ? " bad" : ""}">${esc(w.way)} ${w.bad ? `실패${n(w.bad)}` : w.off ? `${yet}${n(w.off)}` : "완료"}</span>`).join(", ");
}
// 줄의 이름: 한 대면 그 이름, 셋까지는 이름을 다 적고, 그보다 많거나 지운 서버가 섞이면 펼치는 단추
const named = list => list.length <= 3 && list.every(a => target(a.target_id));
function subject(k, list, q) {
  const ts = uniq(list.map(a => target(a.target_id)).filter(Boolean)), a = list[0];
  if (list.length === 1) {
    if (ts[0]) return [`<a class="mono" data-row href="#targets/${ts[0].id}">${hl(short(ts[0].name), q)}</a>`, `#targets/${ts[0].id}`];
    const n = numberOf(a.subject), to = a.kind === "deploy-held" ? "deployments" : a.kind === "cert-expiry" ? "certs" : null;
    return to ? [`<a data-row href="#${to}/${n}">${to === "certs" ? "인증서" : "배포"} ${mono(`#${n}`)}</a>`, `#${to}/${n}`] : [mono(hl(short(a.subject), q)), ""];
  }
  if (named(list)) return [ts.sort(byName).map(t => `<a class="mono" href="#targets/${t.id}">${hl(short(t.name), q)}</a>`).join(", "), ""];
  return [foldButton(k, `${uniq(list.map(x => x.subject)).length}대`), ""];
}
// 한 줄: 상태, 서버, 나머지 칸. 묶은 줄을 펼치면 서버 이름이 아래에 나온다
function alertRow(k, list, state1, cells, q) {
  const [head, href] = subject(k, list, q), ts = list.map(a => ({ a, name: a.subject, id: a.target_id })).sort(byName), first = firstOf(list), spread = list.some(a => a.first_seen.slice(0, 16) !== first.slice(0, 16));
  return `<tr data-k="a:${esc(k)}"${href ? ` data-href="${href}"` : ""}><td class="state">${state1}</td><th scope="row">${head}</th>${cells.join("")}</tr>${folds.has(k) && !named(list) && list.length > 1 ? `<tr class="in" data-k="in:${esc(k)}" id="${esc(foldId(k))}"><td></td><td colspan="${1 + cells.length}">${servers(ts, ({ a }) => `${spread ? ` ${mute(dot(a.first_seen))}` : ""}${a.sent.some(c => !c.at && c.error) && !list.every(b => b.sent.some(c => !c.at && c.error)) ? ' <span class="bad">전송 실패</span>' : ""}`)}</td></tr>` : ""}`;
}
const heads = list => `<thead><tr>${list.filter(Boolean).map(x => `<th scope="col">${x}</th>`).join("")}</tr></thead>`;
function openAlerts(list, a, q) {
  const t = x => target(x.target_id), ways = a.channels.length, by = new Map([...SECT.map(([k]) => [k, []]), ["settled", []]]);
  for (const x of list) { const k = settled(x, t(x)) ? "settled" : sectOf(x, t(x)); if (!by.has(k)) by.set(k, []); by.get(k).push(x); }
  const row = (k, [c, g]) => {
    const x = g[0], late = k === "settled", [, word, mark] = sect(late ? sectOf(x, t(x)) : k) ?? [k, esc(x.label), ""], [what, more] = late ? [solved(x, t(x)), "다음 점검 시 해결 처리"] : problem(x, t(x));
    return alertRow(`${k}:${c}`, g, late ? mute(word) : st(mark, word), [`<td class="what"><span class="fact">${what}</span>${more ? ` <span class="mute nb">${more}</span>` : ""}</td>`, `<td class="when mute">${time(firstOf(g), "day")}<span class="ago">${waited(firstOf(g))}</span></td>`, ...(ways ? [`<td class="way" data-l="전송">${sent(g)}</td>`] : [])], q);
  };
  return `<table class="tbl alerts${ways ? " sent" : ""}" aria-labelledby="open-h">${heads(["상태", "서버", "내용", "발생", ways && "전송"])}<tbody>${[...by].flatMap(([k, l]) => bundle(l, x => causeOf(k, x, t(x)), sect(k)?.[3] ?? 2).sort((x, y) => y[1].length - x[1].length || byName({ name: x[1][0].subject }, { name: y[1][0].subject })).map(x => row(k, x))).join("")}</tbody></table>`;
}
// 해결된 알림. 한 점검에서 같은 까닭으로 닫힌 것은 한 줄이다. 끝내 보내지 못했으면 그 까닭을 함께 적는다
const CLOSED = 12;
const unsaid = list => uniq(list.flatMap(a => a.sent.filter(c => !c.at && c.error).map(c => `${c.channel}: ${c.error}`))).map(x => `<span class="adm-why">${esc(polite(x))}</span>`).join("");
function closedAlerts(list, a, q) {
  const ways = a.channels.length, how = ways ? "day" : "full", all = bundle([...list].sort((x, y) => y.resolved_at.localeCompare(x.resolved_at) || y.id - x.id), x => `${x.kind}|${x.resolved_at.slice(0, 16)}|${x.message.match(/\d{4}-\d\d-\d\d/)?.[0] ?? ""}`, 4), shown = state.ui.closedAll ? all : all.slice(0, CLOSED);
  return `<section class="sec" data-k="closed" aria-labelledby="closed-h">${cap("closed-h", "해결된 알림", list.length)}<table class="tbl alerts past${ways ? " sent" : ""}" aria-labelledby="closed-h">${heads(["상태", "서버", "내용", "발생", "해결", ways && "전송"])}<tbody>${shown.map(([c, g]) =>
    alertRow(`closed:${c}`, g, sect(g[0].kind)?.[1] ?? esc(g[0].label), [`<td class="what" title="${esc(polite(g[0].message))}">${was(g[0])}${unsaid(g)}</td>`, `<td class="when mute">${time(firstOf(g), how)}</td>`, `<td class="when end mute">${time(g[0].resolved_at, how)}</td>`, ...(ways ? [`<td class="way" data-l="전송">${sent(g)}</td>`] : [])], q)).join("")}</tbody></table>
    ${all.length > shown.length ? `<p class="acts adm-more"><button type="button" class="btn" data-act="closed-all" data-k="closed-all">나머지 ${all.length - shown.length}줄 더 보기</button></p>` : ""}</section>`;
}
ACT["closed-all"] = () => { state.ui.closedAll = true; render(); };
// 보내지 못한 까닭마다 한 줄
function unsent(open) {
  const by = new Map();
  for (const a of open) for (const c of a.sent) if (!c.at && c.error) { const k = `${c.channel}\n${c.error}`; by.set(k, (by.get(k) ?? 0) + 1); }
  return [...by].map(([k, n]) => { const [way, why] = k.split("\n"); return note("fail", `${esc(way)} 전송 실패 ${n}건, 다음 점검 시 재전송<span class="adm-why">${esc(polite(why))}</span>`); }).join("");
}
function checkedLine() {
  const h = hub.s.hub, seen = hub.s.targets.filter(t => t.checked_at).map(t => t.checked_at).sort()[0], auto = h.scan_interval, late = seen && auto > 0 && now() - Date.parse(seen) > 2 * auto * 6e4;
  if (h.scanning || hub.scanAsked) return `서버 ${hub.s.targets.length}대 점검 중`;
  return meta(seen ? `마지막 점검 ${time(seen, "say")}` : "점검 기록 없음", `자동 점검 ${auto > 0 ? every(auto) : "꺼짐"}`, late && '<span class="bad">점검 지연</span>', hub.s.deployments.some(working) && "배포 중 갱신 중지");
}
function alertSettings(a) {
  const no1 = !a.channels.length, off = no1 ? "" : closed(), said = state.ui.alertTest, wait = isSending("alert-test");
  const ways = a.channels.map(c => c.match(/^(.+?)(?: \((.*)\))?$/)); // "메일 (smtp.example.internal:587, STARTTLS)"
  const test = isAdmin() ? `<p class="acts"><button type="button" class="btn small" data-act="alert-test" data-k="alert-test"${no1 || off || wait ? ` aria-disabled="true"${wait ? "" : ` aria-describedby="${no1 ? "way-none" : "test-off"}"`}` : ""}>${wait ? "전송 중" : "시험 전송"}</button>${off ? `<span class="mute" id="test-off">${off}</span>` : ""}</p>` : "";
  return `<aside aria-label="알림 설정"><section aria-labelledby="set-h">${cap("set-h", "알림 설정")}${kv([["전송 대상", no1 ? '<span id="way-none">없음</span>' : ways.map(w => esc(w[1])).join(", ")], ["자동 점검", hub.s.hub.scan_interval > 0 ? every(hub.s.hub.scan_interval) : "꺼짐"]])}${ways.filter(w => w[2]).map(w => `<p class="under">${esc(w[1])}: ${esc(w[2])}</p>`).join("")}${test}${said ? `<div class="test-said">${said.list.map(([k, text]) => `<p${k === "error" ? ' class="bad"' : ""}>${esc(polite(text))}</p>`).join("")}<p class="mute">${sayWhen(said.at)} 시험</p></div>` : ""}</section>
    <section aria-labelledby="when-h">${cap("when-h", "알림 조건")}${kv([["접속 불가", "점검 시"], ["인증서 불일치", "점검 시"], ["만료 예정", `D-${a.thresholds.join(", ")}`], a.hold_hours > 0 && ["승인 대기", `${a.hold_hours}시간 초과`]])}<p class="under">설정 위치: 허브 서버 <code>.env</code></p></section></aside>`;
}
view("monitor", {
  nav: "monitor", title: () => "알림", needs: () => ["/api/alerts"],
  html: r => {
    const a = data("/api/alerts"), q = query(r), rows = a?.rows ?? [], some = hub.s.targets.length > 0, never = hub.s.targets.filter(t => !t.checked_at);
    const list = rows.filter(x => has(q, x.subject, sect(sectOf(x, target(x.target_id)))?.[1] ?? x.label)), open = list.filter(x => !x.resolved_at), done = list.filter(x => x.resolved_at);
    const top = `<header class="lead"><h1>알림</h1>${some ? `<p>${checkedLine()}</p><p class="acts">${scanButton("지금 점검", never.length === hub.s.targets.length ? "btn main" : "btn")}${can() && closed() ? mute(closed()) : ""}</p>` : ""}</header>`;
    const body = !a ? waiting("/api/alerts") : `${a.warnings.map(w => note("warn", esc(polite(w)))).join("")}${unsent(rows.filter(x => !x.resolved_at))}
      ${rows.length ? `<div class="tools">${finder(r, "서버, 상태 검색")}${q ? found(list.length, rows.length, "건") : ""}</div>` : ""}
      ${q && !list.length ? none(r) : !some && !rows.length ? empty("등록된 서버 없음", "", can() ? '<a class="btn main" href="#targets/new">서버 추가</a>' : "") : `<section aria-labelledby="open-h">${cap("open-h", "열린 알림", open.length)}${open.length ? openAlerts(open, a, q) : '<p class="none">열린 알림이 없습니다.</p>'}</section>`}
      ${never.length && !q ? `<p class="under">미점검 ${never.length}대 미포함${never.length < hub.s.targets.length ? `: ${never.slice(0, 5).map(t => serverLink(t.id, t.name, "mono")).join(", ")}${never.length > 5 ? ` 외 ${never.length - 5}대` : ""}` : ""}</p>` : ""}
      ${done.length ? closedAlerts(done, a, q) : ""}
      ${a.total > rows.length ? `<p class="under">전체 ${a.total}건 중 최근 ${rows.length}건</p>` : ""}`;
    return `<div class="split mon"><div class="body">${top}${body}</div>${a ? alertSettings(a) : ""}</div>`;
  },
});
// 결과는 단추 밑에 남긴다. 실패한 까닭은 잠깐 뜨는 말로 읽기에 길다
ACT["alert-test"] = () => once("alert-test", async () => { const out = await send("/alerts/test"), at = new Date(now()).toISOString(); state.ui.alertTest = { list: out.messages, at }; say(spoken(out)); });

/* ---------- 감사 기록 ---------- */
const ACTION = {
  "login.ok": "로그인", "login.fail": "로그인 실패", logout: "로그아웃", "cert.upload": "인증서 등록",
  "deploy.start": "배포 시작", "deploy.retry": "재배포", "deploy.continue": "단계 승인", "deploy.hold": "승인 대기", "deploy.cancel": "배포 중단 요청", "deploy.finish": "배포 종료",
  "target.save": "서버 저장", "target.enable": "배포 제외 해제", "target.disable": "배포 제외", "target.delete": "서버 삭제", "target.import": "서버 CSV 가져오기", "targets.dir-limit-off": "경로 제한 경고",
  "credential.add": "접속 계정 추가", "credential.update": "접속 계정 수정", "credential.delete": "접속 계정 삭제",
  "scan.start": "수동 점검", "monitor.cycle": "자동 점검", "monitor.error": "자동 점검 오류", "alert.test": "알림 시험 전송", "hub.shutdown": "허브 종료", "hub.shutdown.forced": "허브 강제 종료",
  "key.accept": "키 확정", "key.partial": "키 일부 확인", "user.create": "사용자 추가", "user.disable": "사용자 중지", "user.enable": "사용자 재개", "user.logout": "사용자 로그아웃", "user.set-password": "사용자 암호 변경", "user.set-role": "사용자 역할 변경",
};
const ENDED = { success: "배포 성공", failed: "배포 실패", cancelled: "배포 중단", interrupted: "허브 종료로 배포 중단" };
const PARTS = [["", "전체"], ["deploy", "배포"], ["change", "설정 변경"], ["login", "로그인"], ["hub", "시스템"], ["failed", "실패"]];
const partOf = a => /^deploy\./.test(a) ? "deploy" : /^(cert|targets?|credential|user|key)\./.test(a) ? "change" : /^log(in|out)\b/.test(a) ? "login" : /^(scan|monitor|alert|hub)\./.test(a) ? "hub" : "";
const WHO = { system: "허브", cli: "허브 명령줄" };
const WAY = { mail: "메일", webhook: "웹훅" }, CRED = { ssh: "SSH", winrm: "WinRM", script: "스크립트 암호" }, CHANGED = { username: "계정", secret: "암호" };
const swap = (text, words) => text.replace(new RegExp(`\\b(${Object.keys(words).join("|")})\\b`, "g"), w => words[w]);
// 허브가 남긴 글을 화면의 낱말로
const TERMS = [[/대상 (?=\d+대)/g, "서버 "], [/범위: /g, ""], [/이 인증서를 쓰지 않는 서버만?/g, "미적용 서버"], [/고른 서버만?/g, "선택 서버"], [/단계마다 승인/g, "단계별 승인"], [/단계(?:까지)? 끝(?:났습니다)?/g, "단계 완료"],
  [/원본 배포 (#\d+)/g, "배포 $1 재배포"], [/(배포 #\d+) 의 실패한 서버/g, "$1 실패 서버"], [/, 제외 0대/g, ""], [/함께 보내지 않은 건너뜀/g, "미배포 유지"], [/단계부터, 남은/g, "단계부터"], [/해소 (?=\d)/g, "해결 "],
  [/서버 (\d+대), (미적용 서버|선택 서버|전체)/g, "$2 $1"], [/단계 완료\. /g, "단계 완료, "], [/단계 승인을 기다립니다/g, "단계 승인 대기"], [/돌던 묶음을 최대 (\d+초) 기다립니다/g, "진행 중인 서버 완료까지 최대 $1 대기"], [/(\d+개)를 강제로 끝냈습니다/g, "$1 강제 종료"]];
// 한 건을 사람 말로: { what, bad, text }. 모르는 일의 이름과 내용은 허브가 남긴 그대로 둔다
const said = new WeakMap();
function entry(e) {
  if (said.has(e)) return said.get(e);
  const a = e.action, end = a === "deploy.finish" && e.detail.match(/^(배포 #\d+): (\w+)$/), ended = end && ENDED[end[2]];
  let text = TERMS.reduce((s, [from, to]) => s.replace(from, to), polite(e.detail));
  if (ended) text = end[1];
  else if (a.startsWith("credential.")) { const m = e.detail.match(/^(.*) \((\w+)\)(?:: (.*))?$/); if (m) text = `${m[1]}, ${CRED[m[2]] ?? m[2]}${m[3] ? `, ${swap(m[3], CHANGED)} 변경` : ""}`; }
  else if (a === "user.create" || a === "user.set-role") text = text.replace(/(\((\w+)\)|: \w+ → \w+)$/, x => swap(x, ROLE));
  else if (a === "alert.test" || a === "monitor.cycle") text = swap(text.replace(/^점검 완료: /, ""), WAY);
  const bad = ["login.fail", "monitor.error", "hub.shutdown.forced"].includes(a) || ended && ["failed", "interrupted"].includes(end[2]) || a === "alert.test" && /: (?!성공)/.test(e.detail) || a === "monitor.cycle" && e.detail.includes("발송 실패");
  const out = { what: ended || (bad && a === "alert.test" ? "알림 시험 전송 실패" : ACTION[a] || a), bad: !!bad, text, who: a !== "login.fail" && Object.hasOwn(WHO, e.user) ? WHO[e.user] : e.user };
  said.set(e, out); return out;
}
function entryText(e, q) {
  const { text } = entry(e), cert = e.action === "cert.upload" && text.match(/^(.*), ([0-9A-F:]{95})$/), t = /^target\.(save|enable|disable)$/.test(e.action) && hub.s.targets.find(x => x.name === e.detail);
  return cert ? `${refs(cert[1], q)}, 지문 ${fpShort(cert[2])}` : t ? `<a class="mono" href="#targets/${t.id}">${hl(t.name, q)}</a>` : refs(text, q);
}
// 같은 사람의 같은 기록이 셋 넘게 이어지면 한 줄로 접는다 (자동 점검, 되풀이된 로그인 실패)
function runs(list) {
  const out = [];
  for (const e of list) { const last = out.at(-1)?.[0]; if (last && last.user === e.user && last.action === e.action && last.detail === e.detail) out.at(-1).push(e); else out.push([e]); }
  return out.flatMap(l => l.length > 2 ? [l] : l.map(e => [e]));
}
function auditRow(l, q) {
  const e = l[0], { what, bad, who } = entry(e), k = `audit:${l.at(-1).id}`, many = l.length > 1, text = entryText(e, q);
  return `<tr data-k="e:${l.at(-1).id}"><td class="at">${time(e.at, "hms")}</td><td class="by">${hl(who, q)}</td><th scope="row">${bad ? st("fail", hl(what, q)) : hl(what, q)}</th><td class="det">${text}${many ? `${text ? " " : ""}${foldButton(k, `${l.length}회`)} ${mute(`${hms(l.at(-1).at)}부터`)}` : ""}</td></tr>${many && folds.has(k) ? `<tr class="in" data-k="in:${k}" id="${foldId(k)}"><td></td><td></td><td></td><td><ul class="adm-ticks">${l.map(x => `<li>${time(x.at, "hms")}</li>`).join("")}</ul></td></tr>` : ""}`;
}
// 한 번에 그리는 기록. 거르기를 바꾸면 처음부터 다시 센다
const PAGE = 100;
const pageKey = r => r.query.toString();
const shownCount = r => state.ui.audit?.key === pageKey(r) ? state.ui.audit.n : PAGE;
ACT["audit-more"] = () => { const r = state.route; state.ui.audit = { key: pageKey(r), n: shownCount(r) + PAGE }; render(); };
view("audit", {
  nav: "audit", title: () => "감사 기록", needs: () => ["/api/audit"],
  html: r => {
    const a = data("/api/audit"), rows = [...a?.rows ?? []].sort((x, y) => y.at.localeCompare(x.at) || y.id - x.id), q = query(r), by = r.q("user"), part = r.q("part");
    const mine = rows.filter(e => (!by || e.user === by) && has(q, e.user, entry(e).who, e.action, entry(e).what, entry(e).text)), inPart = (e, p) => !p || (p === "failed" ? entry(e).bad : partOf(e.action) === p), list = mine.filter(e => inPart(e, part));
    const people = uniq([...rows.map(e => e.user), ...(by ? [by] : [])]).sort((x, y) => Object.hasOwn(WHO, x) - Object.hasOwn(WHO, y) || x.localeCompare(y)), days = new Map(), total = new Map(), n = shownCount(r);
    for (const e of list) { const d = ymd(e.at), t = total.get(d) ?? { n: 0, fail: 0 }; t.n++; if (e.action === "login.fail") t.fail++; total.set(d, t); }
    for (const e of list.slice(0, n)) { const d = ymd(e.at); if (!days.has(d)) days.set(d, []); days.get(d).push(e); }
    const head = (d, l) => { const { n, fail } = total.get(d); return `<tr class="grp"><th scope="rowgroup" colspan="4">${dot(l[0].at)}<span>${meta(d === ymd(now()) && "오늘", `${weekday(l[0].at)}요일`, `${n}건`, fail && `<span class="bad">로그인 실패 ${fail}</span>`)}</span></th></tr>`; };
    return `<header class="lead"><h1>감사 기록</h1>${!rows.length ? "" : `<p>${rows.length >= a.max ? meta(`최근 ${a.max}건`, "이전 기록은 허브 데이터베이스에 보관") : meta(`${rows.length}건`, `${dot(rows.at(-1).at)}부터`)}</p>`}</header>
      ${!a ? waiting("/api/audit") : !rows.length ? '<p class="none">감사 기록이 없습니다.</p>' : `<div class="tools">${finder(r, "사용자, 작업, 내용 검색")}
        <select class="adm-who" data-q="user" data-k="user" aria-label="사용자"><option value="">전체 사용자</option>${people.map(u => `<option value="${esc(u)}"${u === by ? " selected" : ""}>${esc(Object.hasOwn(WHO, u) ? WHO[u] : u)}</option>`).join("")}</select>
        <nav class="picks" aria-label="작업 종류">${PARTS.map(([p, text]) => `<a href="${queryHref({ part: p }, r)}" data-replace data-k="part:${p}"${part === p ? ' aria-current="true"' : ""}>${text} <span>${mine.filter(e => inPart(e, p)).length}</span></a>`).join("")}</nav>
        ${!q && !by ? "" : found(list.length, rows.length, "건")}</div>
      ${list.length ? `<table class="tbl audit" aria-label="감사 기록"><thead class="stick"><tr><th scope="col">시각</th><th scope="col">사용자</th><th scope="col">작업</th><th scope="col">내용</th></tr></thead>${[...days].map(([d, l]) => `<tbody data-k="day:${d}">${head(d, l)}${runs(l).map(x => auditRow(x, q)).join("")}</tbody>`).join("")}</table>${list.length > n ? `<p class="acts adm-more"><button type="button" class="btn" data-act="audit-more" data-k="audit-more">이전 기록 ${Math.min(PAGE, list.length - n)}건 더 보기</button></p>` : ""}` : none(r)}`}`;
  },
});

/* ---------- 접속 계정 (관리자만) ----------
   목록 옆에 상세와 양식이 자리를 나눠 갖는다. 1100px 아래에서는 목록을 감추고 상세만 한 화면으로 보인다 (console-admin.css).
   암호는 허브가 돌려주지 않는다. 적다 만 암호도 어디에도 남기지 않는다. */
const CREDS = "/api/credentials", SCRIPTS = "/api/scripts";
const credential = id => data(CREDS)?.rows.find(c => c.id === id);
const CRED_FOR = { ssh: "Linux: nginx, Apache, 배포 스크립트", winrm: "Windows: IIS", script: "접속용 아님. 키스토어 암호 등 스크립트 입력값" };
const AGAIN = "저장 후 다시 표시되지 않음";
const SECRET = { ssh: ["(선택)", `sudo 암호. 비우면 암호 없는 sudo 사용. ${AGAIN}`], winrm: ["", `Windows 로그인 암호. ${AGAIN}`], script: ["", `배포 스크립트에 전달. ${AGAIN}`] };
const USER_HELP = { winrm: "도메인 계정은 user@domain 형식" };
// 그 계정을 쓰는 서버. 스크립트 암호는 서버마다 넣은 값 가운데 암호 종류에 그 이름이 있는 것이다 (targets.script_secrets 와 같다)
function usersOf(c) {
  if (c.kind !== "script") return hub.s.targets.filter(t => t.credential === c.name);
  const scripts = data(SCRIPTS)?.rows ?? [];
  return hub.s.targets.filter(t => { if (t.type !== "script") return false; const s = scripts.find(x => x.name === t.params.script && !x.problem), v = Object.entries(t.params.values ?? {}); return v.some(([k, x]) => x === c.name && (!s || s.params.some(p => p.name === k && p.kind === "secret"))); });
}
// 사용 서버 칸: 대수와 이름. 이름은 자리가 모자라면 줄인다
const usedCell = (n, list) => n ? `<span class="n">${n}대</span><span class="mute mono many">${list.slice(0, 6).map(t => esc(short(t.name))).join(", ")}</span>` : mute("없음");
const secretText = c => c.has_secret ? "저장됨" : c.kind === "ssh" ? mute("없음") : '<span class="bad">없음</span>';
// 칸마다 오류 글의 자리가 있고 aria-describedby 로 늘 이어져 있다
const input = (name, label, { opt = "", type = "text", value = "", help = null, attrs = "" } = {}) => `<div class="field"><label for="cred-${name}">${label} <span class="mute" id="cred-${name}-opt">${opt}</span></label><input type="${type}" id="cred-${name}" name="${name}" value="${esc(value)}" aria-describedby="cred-${name}-err${help !== null ? ` cred-${name}-help` : ""}" data-input="cred-fix" ${attrs}><p class="err" id="cred-${name}-err"></p>${help !== null ? `<p class="help" id="cred-${name}-help">${help}</p>` : ""}</div>`;
const openId = r => r.params.id ?? (r.path === "credentials/new" ? "new" : null);
const credHref = (r, tail = "") => queryHref({}, { ...r, path: `credentials${tail}` });
let credAt = null, credRev = 0; // 닫을 때 포커스가 돌아갈 계정, 양식을 새로 그릴 때마다 느는 수
function credForm(c) {
  const draft = c ? `cred:${c.id}:${c.name}` : "cred:new", kind = c?.kind ?? "ssh";
  return `<form id="cred-form" novalidate autocomplete="off" data-keep="${esc(draft)}:${credRev}" data-draft="${esc(draft)}"><div class="form-err" id="cred-err" role="alert"></div><div id="cred-draft"></div><div class="form">
    ${c ? "" : `${input("name", "이름", { help: "등록 후 변경 불가", attrs: 'maxlength="64" required' })}
      <fieldset class="field"><legend class="lab">종류</legend><div>${Object.keys(CRED).map(k => `<label class="choice"><input type="radio" name="kind" value="${k}" data-change="cred-kind"${k === kind ? " checked" : ""}><span><b>${CRED[k]}</b><small>${CRED_FOR[k]}</small></span></label>`).join("")}</div></fieldset>`}
    ${kind === "script" ? "" : input("username", "계정", { value: c?.username, help: USER_HELP[kind] ?? "", attrs: 'maxlength="128" autocapitalize="off" spellcheck="false" required' })}
    ${input("secret", c ? "새 암호" : "암호", { opt: c ? "" : SECRET[kind][0], type: "password", help: !c ? SECRET[kind][1] : c.has_secret ? "비우면 기존 암호 유지" : "비우면 암호 없는 sudo 사용", attrs: 'autocomplete="new-password"' })}
    ${c?.kind === "ssh" && c.has_secret ? '<label class="check"><input type="checkbox" name="clear_secret"><span>저장된 암호 삭제, 암호 없는 sudo 사용</span></label>' : ""}
    <div><p class="acts"><button type="submit" class="btn main"${c?.used ? ' aria-describedby="cred-hit"' : ""}>${c ? "저장" : "계정 추가"}</button><button type="button" class="btn" data-act="cred-cancel">취소</button><span class="mute" id="cred-off"></span></p>${c?.used ? `<p class="under" id="cred-hit">사용 서버 ${c.used}대, 저장 이후 배포부터 적용</p>` : ""}</div></div></form>`;
}
function credAside(r, c) {
  const key = c ? `del-cred:${c.id}` : "", head = `<header><h2 id="cred-h">${c ? esc(c.name) : "계정 추가"}</h2><a class="shut" href="${credHref(r)}" data-k="cred-close">닫기</a></header>`;
  return `<aside aria-labelledby="cred-h" data-k="cred:${c?.id ?? "new"}:${credRev}">${head}${c ? kv([["종류", CRED[c.kind] ?? esc(c.kind)], ["암호", secretText(c)]]) : ""}${credForm(c)}${!c ? "" : `
    ${c.used ? `<section aria-labelledby="cred-use"><h3 id="cred-use">사용 서버 <span class="cnt-n">${c.used}</span></h3>${servers(usersOf(c).sort(byName))}</section>` : ""}
    <section class="del" aria-label="계정 삭제">${asking(key) && !c.used ? askBox({ key, token: c.name, title: `접속 계정 ${esc(c.name)} 삭제`, body: "저장된 암호도 삭제되며 복구할 수 없습니다.", yes: "계정 삭제", cls: "danger" })
      : `<p class="acts">${askButton({ key, text: "계정 삭제", cls: "stop", token: c.name, off: c.used ? "cred-used" : closed() ? "cred-off" : "" })}</p><p class="under" id="cred-used">${c.used ? `삭제하려면 사용 서버 ${c.used}대의 ${c.kind === "script" ? "스크립트 암호를" : "접속 계정을"} 먼저 변경하세요.` : "사용 서버 없음"}</p>`}</section>`}</aside>`;
}
function credentialsView(r) {
  const a = data(CREDS), rows = a?.rows ?? [], id = openId(r), c = typeof id === "number" ? credential(id) : null, q = query(r);
  if (a && id && id !== "new" && !c) return gone404(`접속 계정 #${id} 없음`, "#credentials", "접속 계정 목록");
  const list = rows.filter(x => has(q, x.name, x.username, CRED[x.kind], x.kind)), aside = a && id ? credAside(r, c) : "";
  const row = x => `<tr data-k="c:${x.id}" data-href="${credHref(r, `/${x.id}`)}"${x.id === id ? ' class="on"' : ""}><th scope="row"><a class="mono" data-row data-k="cred:${x.id}" href="${credHref(r, `/${x.id}`)}"${x.id === id ? ' aria-current="true"' : ""}>${hl(x.name, q)}</a></th><td class="kind">${CRED[x.kind] ?? esc(x.kind)}</td><td class="acc" title="${esc(x.username)}">${mono(hl(x.username, q))}</td><td class="sec-has" data-l="암호">${secretText(x)}</td><td class="used">${usedCell(x.used, usersOf(x).sort(byName))}</td></tr>`;
  const add = (cls = "") => `<a class="btn${cls}" href="${credHref(r, "/new")}" data-k="cred-new">계정 추가</a>`;
  return `<div class="creds${aside ? " open" : ""}"><header class="lead"><h1>접속 계정</h1>${id === "new" || a && !rows.length ? "" : `<p class="acts">${add()}</p>`}</header>
    ${!a ? waiting(CREDS) : `<div class="${aside ? "beside" : ""}" data-k="creds"><div class="cred-list">${rows.length > 8 || q ? `<div class="tools">${finder(r, "이름, 계정 검색")}${q ? found(list.length, rows.length, "개") : ""}</div>` : ""}
      ${list.length ? `<table class="tbl cred" aria-label="접속 계정"><thead><tr><th scope="col">이름</th><th scope="col">종류</th><th scope="col" class="acc">계정</th><th scope="col" class="sec-has">암호</th><th scope="col" class="used">사용 서버</th></tr></thead><tbody>${list.map(row).join("")}</tbody></table>`
        : rows.length ? none(r) : empty("등록된 접속 계정 없음", "서버 추가 전에 등록 필요", id === "new" ? "" : add(" main"))}</div>${aside}</div>`}</div>`;
}
// 오류 글을 그 칸 바로 아래에 둔다. 칸을 고치면 지운다
function fieldError(form, name, text) {
  const e = form.elements[name], box = $(`#cred-${name}-err`, form);
  formError(form, ""); for (const p of form.querySelectorAll(".err")) p.textContent = "";
  if (!e || !box) return;
  box.textContent = text; e.setAttribute("aria-invalid", "true"); e.focus();
}
INPUT["cred-fix"] = el => { if (el.getAttribute("aria-invalid") !== "true") return; el.removeAttribute("aria-invalid"); $(`#${el.id}-err`).textContent = ""; };
// 허브가 거부한 까닭이 한 칸의 이야기면 그 칸으로 옮긴다
function placeError(form) {
  const text = $(".form-err", form)?.textContent.trim(), name = !text || /바뀌었/.test(text) ? "" : /이름/.test(text) ? "name" : /암호/.test(text) ? "secret" : /계정/.test(text) ? "username" : "";
  if (name && form.elements[name]) fieldError(form, name, text);
}
// 양식은 저절로 다시 그리지 않는다. 적다 만 것을 채우고, 쓰기를 받을 수 없는 동안 단추만 끈다
function readyForm(root) {
  const form = $("#cred-form", root); if (!form) return;
  if (!form.dataset.ready) {
    form.dataset.ready = "1"; const kept = startDraft(form);
    if (kept) { fillForm(form, kept); if (form.elements.kind) setKind(form); $("#cred-draft", form).innerHTML = note("info", "저장하지 않은 내용 복원됨. 암호는 다시 입력하세요.", '<button type="button" class="link" data-act="cred-undo">지우기</button>'); }
  }
  const b = $("[type=submit]", form), off = closed();
  if (off) { b.setAttribute("aria-disabled", "true"); b.dataset.off = "1"; } else if (b.dataset.off) { b.removeAttribute("aria-disabled"); delete b.dataset.off; }
  $("#cred-off", form).textContent = off ?? "";
}
function setKind(form) {
  const k = form.elements.kind.value, user = form.elements.username.closest(".field");
  $("#cred-secret-opt", form).textContent = SECRET[k][0]; $("#cred-secret-help", form).textContent = SECRET[k][1]; form.elements.secret.required = k !== "ssh";
  user.hidden = k === "script"; $("#cred-username-help", form).textContent = USER_HELP[k] ?? "";
}
CHANGE["cred-kind"] = el => { setKind(el.form); for (const n of ["username", "secret"]) INPUT["cred-fix"](el.form.elements[n]); };
const credView = { nav: "credentials", roles: ["admin"], title: r => { const id = openId(r), c = credential(id); return id === "new" ? "접속 계정 추가" : c ? `${c.name}, 접속 계정` : "접속 계정"; }, needs: () => [CREDS, SCRIPTS], html: credentialsView, after: readyForm, key: () => "credentials" };
const closeTo = (r, from) => { const back = credAt ?? from.match(/^credentials\/(\d+)$/)?.[1]; credAt = null; return back ? `[data-k="cred:${back}"]` : from === "credentials/new" ? '[data-k="cred-new"]' : null; };
view("credentials", { ...credView, focus: closeTo });
view("credentials/new", { ...credView, focus: () => "#cred-name", back: r => credHref(r) });
view("credentials/:id", { ...credView, focus: () => state.ui.arrow ? null : "#cred-h", back: r => credHref(r), follow: () => true });
ACT["cred-undo"] = () => { dropDraft($("#cred-form").dataset.draft); credRev++; render(); $("#cred-form input").focus(); };
ACT["cred-cancel"] = () => { dropDraft($("#cred-form").dataset.draft); go(credHref(state.route)); };
SUBMIT["cred-form"] = async form => {
  const c = credential(openId(state.route)), f = form.elements, kind = c?.kind ?? f.kind.value, fields = [...new FormData(form)].filter(([k]) => k !== "clear_secret");
  fieldError(form, "", "");
  if (!c && !f.name.value.trim()) return fieldError(form, "name", "이름을 입력하세요");
  if (kind !== "script" && !f.username.value.trim()) return fieldError(form, "username", "계정을 입력하세요");
  if (!c && kind !== "ssh" && !f.secret.value) return fieldError(form, "secret", "암호를 입력하세요");
  if (c) fields.push(["name", c.name]);
  if (f.clear_secret?.checked) fields.push(["clear_secret", "on"]);
  const name = c?.name ?? f.name.value.trim();
  await submit(form, c ? `/credentials/${c.id}/edit` : "/credentials/new", fields, { done(out, here) {
    toast(!c ? `접속 계정 ${name} 추가됨` : /바뀐 것이 없/.test(spoken(out)) ? "변경 사항 없음" : `접속 계정 ${name} 저장됨`, { kind: "ok" });
    if (here) { credAt = data(CREDS)?.rows.find(x => x.name === name)?.id ?? null; go(credHref(state.route), { replace: true }); }
  } });
  if (form.isConnected) placeError(form);
};
DO["del-cred"] = async (id, name) => {
  const out = await send(`/credentials/${id}/delete`, [["name", name]]); toast(out.ok ? `접속 계정 ${name} 삭제됨` : spoken(out), { kind: out.ok ? "ok" : "fail" });
  if (!out.ok) return;
  dropDraft(`cred:${id}:${name}`);
  if (state.route.path === `credentials/${id}`) go(credHref(state.route), { replace: true });
};

/* ---------- 배포 스크립트 (관리자, 운영자) ----------
   허브 서버의 scripts 폴더에 있는 파일이다. 서버에서 root 로 돌기 때문에 화면에서는 보기만 한다. */
const scriptHref = name => `#scripts/${encodeURIComponent(name)}`;
const runsOn = name => hub.s.targets.filter(t => t.type === "script" && t.params.script === name).sort((a, b) => !!b.problems.length - !!a.problems.length || byName(a, b));
const WHERE = "추가: 허브 서버 <code>scripts</code> 폴더에 .sh 파일 저장. 형식은 같은 폴더의 README.md";
view("scripts", {
  nav: "scripts", roles: ["admin", "operator"], title: () => "배포 스크립트", needs: () => [SCRIPTS],
  focus: (r, from) => from.startsWith("scripts/") ? `[data-row][href="#${CSS.escape(from)}"]` : null,
  html: r => {
    const a = data(SCRIPTS), rows = a?.rows ?? [], q = query(r), list = rows.filter(s => has(q, s.name, s.title, ...s.params.map(p => p.label)));
    const row = s => `<tr data-k="s:${esc(s.name)}" data-href="${scriptHref(s.name)}"><th scope="row"><a data-row href="${scriptHref(s.name)}">${hl(s.title, q)}</a>${s.title === s.name ? "" : `<span class="mute mono file">${hl(s.name, q)}</span>`}</th><td class="in-val">${s.problem ? `<span class="bad">사용 불가</span> ${mute(esc(polite(s.problem)))}` : s.params.map(p => esc(p.label)).join(", ") || mute("없음")}</td><td class="used">${usedCell(s.used, runsOn(s.name))}</td><td class="when mute">${time(s.modified, "day")}</td></tr>`;
    return `<header class="lead"><h1>배포 스크립트</h1><p>nginx, Apache, IIS 외 Linux 서버용</p></header>
      ${!a ? waiting(SCRIPTS) : `${a.problem ? note("fail", esc(polite(a.problem))) : ""}${a.missing.map(m => note("fail", `<a class="mono" href="${scriptHref(m)}">${esc(m)}</a> 파일 없음, 사용 서버 ${runsOn(m).length}대 배포 불가`)).join("")}
      ${rows.length > 8 || q ? `<div class="tools">${finder(r, "이름, 입력값 검색")}${q ? found(list.length, rows.length, "개") : ""}</div>` : ""}
      ${list.length ? `<table class="tbl scripts" aria-label="배포 스크립트"><thead><tr><th scope="col">이름</th><th scope="col">입력값</th><th scope="col">사용 서버</th><th scope="col">수정</th></tr></thead><tbody>${list.map(row).join("")}</tbody></table><p class="under">${WHERE}</p>`
        : rows.length ? none(r) : a.problem ? "" : empty("등록된 스크립트 없음", WHERE)}`}`;
  },
});
const PARAM = { path: "경로", choice: "선택", text: "문자", secret: "암호" };
const codes = list => list.map(x => `<code>${esc(x)}</code>`).join(", ");
const rule = p => p.kind === "path" ? `${codes(p.dirs)}${p.ext.length ? `<br>${mute(codes(p.ext))}` : ""}` : p.kind === "choice" ? codes(p.values) : p.kind === "secret" ? "접속 계정의 스크립트 암호" : "영문, 숫자, <code>._@:/+-</code>";
// 머리말(# certhub-…) 바로 뒤의 주석이 그 스크립트의 설명이다. 파일의 글이므로 한 글자도 바꾸지 않는다
function aboutScript(text) {
  const lines = text.split("\n"), from = lines.findLastIndex(l => /^#\s*certhub-/.test(l)) + 1, out = [];
  for (const l of lines.slice(from)) { if (!l.startsWith("#")) break; out.push(l.replace(/^#\s?/, "")); }
  return out.join(" ").trim();
}
// 줄 번호는 CSS 가 그려 고르거나 복사할 때 딸려 가지 않는다. 가로로 넘치면 이 칸 안에서만 움직인다
const codeBlock = text => `<pre class="code" tabindex="0" role="region" aria-labelledby="code-h" data-k="code">${text.split("\n").map(l => `<span class="ln${/^\s*#/.test(l) ? " cm" : ""}">${esc(l)}\n</span>`).join("")}</pre>`;
const paramTable = s => `<section class="sec" aria-labelledby="param-h">${cap("param-h", "입력값", s.params.length)}<table class="tbl params" aria-labelledby="param-h"><thead><tr><th scope="col">이름</th><th scope="col">종류</th><th scope="col">허용 값</th><th scope="col">기본값</th></tr></thead><tbody>${s.params.map(p => `<tr data-k="p:${esc(p.name)}"><th scope="row">${esc(p.label)}${p.help ? `<span class="mute">${esc(p.help)}</span>` : ""}</th><td class="kind">${PARAM[p.kind] ?? esc(p.kind)}</td><td data-l="허용 값">${rule(p)}</td><td data-l="기본값">${p.default ? `<code>${esc(p.default)}</code>` : p.optional ? mute("없음") : "필수 입력"}</td></tr>`).join("")}</tbody></table></section>`;
view("scripts/:name", {
  nav: "scripts", roles: ["admin", "operator"], title: r => `${r.params.name}, 배포 스크립트`, needs: () => [SCRIPTS], back: () => "#scripts",
  focus: () => "h1",
  html: r => {
    const a = data(SCRIPTS), name = r.params.name, s = a?.rows.find(x => x.name === name), u = runsOn(name), crumb = '<p class="crumb"><a href="#scripts">배포 스크립트</a></p>';
    if (!a) return `<header class="lead">${crumb}<h1>${esc(name)}</h1></header>${waiting(SCRIPTS)}`;
    const using = `<section aria-labelledby="use-h">${cap("use-h", "사용 서버", u.length)}${u.length ? `<ul class="list">${u.map(t => `<li data-k="u:${t.id}"><div>${serverLink(t.id, t.name, "mono")}${t.problems.length ? `<p class="bad">설정 오류</p><p class="mute">${esc(t.problems.map(polite).join(" "))}</p>` : ""}</div><p class="end mute">${t.stage}단계</p></li>`).join("")}</ul>` : '<p class="none">없음</p>'}</section>`;
    if (!s) return `<div class="split scr"><div class="body"><header class="lead">${crumb}<h1>${esc(name)}</h1><p>파일 없음</p></header>${u.length ? note("fail", `사용 서버 ${u.length}대 배포 불가. 파일을 다시 저장하거나 서버 설정을 변경하세요.`) : ""}</div><aside aria-label="사용 서버">${using}</aside></div>`;
    const text = s.content.replace(/\n+$/, ""), about = aboutScript(text), held = hub.s.held.find(h => u.some(t => t.enabled && t.stage >= h.next));
    return `<div class="split scr"><div class="body"><header class="lead">${crumb}<h1>${esc(s.title)}</h1><p>${meta(mono(`scripts/${esc(s.name)}`), `<span class="nb">수정 ${time(s.modified)}</span>`)}</p></header>
        ${s.problem ? note("fail", `사용 불가, 사용 서버 ${u.length}대 배포 불가<span class="adm-why">${esc(polite(s.problem))}</span>`) : ""}
        ${about ? `<p class="about">${esc(about)}</p>` : ""}
        ${s.params.length ? paramTable(s) : ""}
        ${text ? `<section class="sec" aria-labelledby="code-h"><header class="cap"><h2 id="code-h">스크립트 내용</h2>${copyButton("스크립트 내용", s.content, "복사")}</header>${codeBlock(text)}</section>` : ""}</div>
      <aside aria-label="사용 서버와 파일">${using}<section aria-labelledby="file-h">${cap("file-h", "파일")}${kv([["수정 위치", "허브 서버"], ["적용", "다음 배포부터"], ["실행 권한", mono("root")], ["SHA-256", `<span class="mono" title="${esc(s.sha256)}">${esc(s.sha256.slice(0, 16))}</span>`]])}${held ? `<p class="under">수정 시 승인 대기 중인 <a href="#deployments/${held.id}">배포 #${held.id}</a> 진행 불가</p>` : ""}</section></aside></div>`;
  },
});
