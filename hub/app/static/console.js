/* certhub.knuh 관리 콘솔: 틀.
   머리의 메뉴와 찾기, 연결 상태 띠, 사용자 메뉴, 모든 화면이 함께 쓰는 단추와 키보드. 공통 부품은 console-core.js 에 있다. */
import { $, $$, ACT, CHANGE, DEP, INPUT, ROLE, SUBMIT, arrive, can, care, deployment, esc, go, hl, hm, hms, holdOf, hub, icon, isAdmin, keepDraft, live, lower, no, now, on, once, paint, polite, refresh, say, schedule, send, setQuery, short, state, tallyText, tell, tick, toast, working } from "./console-core.js";
import "./console-home.js";
import "./console-deploy.js";
import "./console-certs.js";
import "./console-targets.js";
import "./console-admin.js";

/* ---------- 메뉴 ---------- */
const NAV = [["home", "현황"], ["deployments", "배포"], ["targets", "서버"], ["certs", "인증서"], ["monitor", "알림"],
  ["credentials", "접속 계정", isAdmin], ["scripts", "배포 스크립트", can], ["audit", "감사 기록"]];
const FAR = ["credentials", "scripts", "audit"]; // 넓은 화면에서는 사용자 메뉴에 둔다
const menu = () => NAV.filter(([, , ok]) => !ok || ok());
function renderNav(r) {
  const at = r.def.nav, d = live(), n = care().length;
  const tag = k => !d || at === "home" ? "" : `<a class="tag ${d.status === "held" ? "wait" : "run"}" href="#deployments/${d.id}" data-k="${k}"><span class="sr">배포 #${d.id} </span>${d.status === "held" ? "승인 대기" : d.status === "cancelling" ? "중단 중" : "진행 중"}</a>`;
  const item = ([key, text]) => `<li data-k="n:${key}"${FAR.includes(key) ? ' class="far"' : ""}><a href="#${key}" data-k="nav:${key}"${at === key ? ' aria-current="page"' : ""}>${text}${key === "targets" && n ? `<span class="n"><span class="sr">, 확인 필요 </span>${n}<span class="sr">대</span></span>` : ""}</a>${key === "deployments" ? tag("nav:live") : ""}</li>`;
  paint($("#nav"), menu().map(item).join("")); paint($("#live"), tag("bar:live")); paint($("#new"), can() ? `<a class="btn new" href="#certs/new" data-k="new">인증서 등록</a>` : ""); // 메뉴가 접히는 폭에서는 머리에 보인다
}
function renderUser() {
  const { name, role } = hub.s.me, open = !!state.ui.user, at = state.route?.def.nav, far = menu().filter(([k]) => FAR.includes(k));
  paint($("#user"), `<button type="button" class="who${FAR.includes(at) ? " at" : ""}" data-act="user-menu" data-k="user" aria-expanded="${open}" aria-controls="user-pop"><b>${esc(name)}</b> <span>${ROLE[role] ?? esc(role)}</span>${icon("down", 12)}</button>
    <div class="pop" id="user-pop"${open ? "" : " hidden"}>${far.map(([k, t]) => `<a href="#${k}" data-k="far:${k}"${at === k ? ' aria-current="page"' : ""}>${t}</a>`).join("")}<hr><a href="/status" data-k="old">기존 화면 열기</a><button type="submit" form="logout" data-k="logout">로그아웃</button><p>모든 기기에서 로그아웃</p></div>`);
}
ACT["user-menu"] = () => { state.ui.user = !state.ui.user; renderUser(); if (state.ui.user) $("#user-pop a").focus(); };
const closeUser = back => { if (!state.ui.user) return false; state.ui.user = false; renderUser(); if (back) $('[data-k="user"]').focus(); return true; };
const closeMenu = () => { $("#menu").setAttribute("aria-expanded", "false"); };
ACT.menu = el => el.setAttribute("aria-expanded", el.getAttribute("aria-expanded") !== "true");
ACT.skip = () => $("#view").focus();

/* ---------- 머리 아래의 띠: 모든 화면에 걸리는 사실만 ---------- */
function renderStrip() {
  const h = hub.s.hub, out = [], row = (k, html, more = "", role = "") => out.push(`<div class="strip ${k}" data-k="strip:${k}${out.length}"${role ? ` role="${role}"` : ""}><p>${html}</p>${more}</div>`);
  if (hub.out) row("bad", "로그인이 만료되었습니다. 변경하려면 다시 로그인하세요.", '<button type="button" class="btn small" data-act="login" data-k="login">다시 로그인</button>', "alert");
  else if (hub.fails > 1) row("bad", `허브 연결 끊김. ${hm(hub.at)} 기준 내용이며, 연결되면 자동으로 갱신됩니다.`);
  if (h.stopping) row("bad", `허브 종료 중${h.stop_left ? ` (약 ${h.stop_left}초)` : ""}. 새 배포와 점검을 시작할 수 없습니다.${h.draining.length ? ` 진행 중이던 배포 ${h.draining.map(n => `#${n}`).join(", ")}: 시작한 서버까지만 완료` : ""}`);
  if (h.simulate) row("sim", "시험 모드. 배포해도 실제 서버는 변경되지 않습니다.");
  paint($("#strip"), out.join(""));
  $("#beat").textContent = hub.at ? `마지막 갱신 ${hms(hub.at)}` : "";
}
// 다시 로그인하면 보던 화면으로 돌아온다
ACT.login = async () => {
  if (Object.keys(state.drafts).length) { open("/login", "_blank", "noopener"); return; } // 적던 양식이 있으면 이 탭은 그대로 둔다
  await tick(); if (!hub.out) return; // 다른 탭에서 이미 로그인했다
  try { sessionStorage.setItem("certhub:back", location.hash); } catch { /* 저장소를 막아 둔 브라우저 */ } location.href = "/login";
};

/* ---------- 바뀐 것을 알린다 ---------- */
on.state.push((was, s, broken) => {
  if (!s) return;
  if (hub.out && !broken) say("로그인이 만료되었습니다");
  else if (hub.fails === 2) say("허브가 응답하지 않습니다");
  else if (broken && !hub.out && !hub.fails) say("허브 연결 복구됨");
  if (hub.on) renderStrip();
  if (!was || was === s) return;
  for (const old of was.deployments) {
    const d = s.deployments.find(x => x.id === old.id);
    if (!d || d.status === old.status || !working(old) || working(d)) continue;
    const here = state.route?.path.split("/").slice(0, 2).join("/") === `deployments/${d.id}`, h = holdOf(d.id);
    toast(d.status === "held" ? `배포 #${d.id} 승인 대기. ${h ? `${h.done}단계 완료` : ""}` : `배포 #${d.id} ${DEP[d.status][0]}. ${tallyText(d.tally)}`, { kind: DEP[d.status][1], link: here ? null : [`#deployments/${d.id}`, `배포 #${d.id} 보기`] });
  }
  if (hub.scanAsked && !s.hub.scanning && Date.now() - hub.scanAsked > 1200) {
    hub.scanAsked = 0; const n = care().length;
    toast(`점검 완료. ${n ? `확인 필요 ${n}대` : "이상 없음"}`, { kind: n ? "warn" : "ok" });
  }
});
ACT.scan = () => once("scan", async () => {
  const out = await send("/scan");
  if (out.ok) { hub.scanAsked = Date.now(); toast(`서버 ${hub.s.targets.length}대 점검 시작`, { kind: "run" }); } else tell(out);
  schedule();
});
on.paint.push(r => { renderNav(r); renderStrip(); renderUser(); });

/* ---------- 어디서나 찾기 (Ctrl+K): 서버, 인증서, 배포, 화면 ---------- */
const find = { at: 0, hits: [], open: false };
function look(q) {
  const s = hub.s, n = q.match(/^#?(\d+)$/)?.[1], has = (...v) => v.some(x => lower(x).includes(lower(q))), out = [];
  const push = (group, list, max) => { for (const x of list.slice(0, max)) out.push({ group, ...x }); };
  if (n) { const d = deployment(n), v = s.versions.find(x => x.id === Number(n)); push("번호", [d && { href: `#deployments/${n}`, text: `배포 #${n}`, more: DEP[d.status][0] }, v && { href: `#certs/${n}`, text: `인증서 #${n}`, more: v.cn }].filter(Boolean), 2); }
  const starts = t => lower(t.name).startsWith(lower(q)) ? 0 : 1;
  push("서버", s.targets.filter(t => has(t.name, `${t.host}:${t.port}`, t.credential)).sort((a, b) => starts(a) - starts(b)).map(t => ({ href: `#targets/${t.id}`, text: short(t.name), more: `${t.host}, ${t.stage}단계` })), 8);
  push("인증서", s.versions.filter(v => has(v.cn, v.serial, v.fp, ...v.sans)).map(v => ({ href: `#certs/${v.id}`, text: `#${v.id} ${v.cn}`, more: v.sans.find(x => has(x) && x !== v.cn) ?? "" })), 4);
  push("화면", menu().filter(([, t]) => has(t)).map(([k, t]) => ({ href: `#${k}`, text: t, more: "" })), 3);
  return out;
}
function renderFind() {
  const box = $("#find"), q = box.value.trim(), list = $("#find-list"); find.hits = q && hub.s ? look(q) : []; find.at = Math.min(find.at, Math.max(0, find.hits.length - 1));
  find.open = !!q && document.activeElement === box; list.hidden = !find.open; box.setAttribute("aria-expanded", find.open);
  let g = "";
  paint(list, find.open ? find.hits.map((h, i) => { const head = h.group !== g ? `<li class="g" role="presentation">${g = h.group}</li>` : ""; return `${head}<li role="option" id="hit-${i}" aria-selected="${i === find.at}" data-hit="${i}"><span>${hl(h.text, q)}</span><small>${hl(h.more, q)}</small></li>`; }).join("") || `<li class="none" role="presentation">검색 결과 없음</li>` : "");
  if (find.open && find.hits.length) box.setAttribute("aria-activedescendant", `hit-${find.at}`); else box.removeAttribute("aria-activedescendant");
}
let mute4find; const sayFind = () => { clearTimeout(mute4find); if (find.open) mute4find = setTimeout(() => { if (find.open) say(find.hits.length ? `검색 결과 ${find.hits.length}개` : "검색 결과 없음"); }, 600); };
function closeFind(clear = true) { if (clear) $("#find").value = ""; find.at = 0; find.open = false; $("#find-list").hidden = true; $("#find").setAttribute("aria-expanded", "false"); $("#find").removeAttribute("aria-activedescendant"); }
function pickFind(i) { const h = find.hits[i]; if (!h) return; closeFind(); $("#find").blur(); closeMenu(); go(h.href); }
$("#find").addEventListener("input", () => { find.at = 0; renderFind(); sayFind(); });
$("#find").addEventListener("focus", renderFind);
$("#find").addEventListener("blur", () => closeFind(false));
$("#find-list").addEventListener("pointerdown", e => e.preventDefault()); // 누르는 동안 입력 칸이 포커스를 잃으면 목록이 닫힌다
$("#find-list").addEventListener("click", e => { const li = e.target.closest("[data-hit]"); if (li) pickFind(Number(li.dataset.hit)); });

/* ---------- 누르기, 적기, 키보드 ---------- */
document.addEventListener("click", e => {
  if (!e.target.closest("#user")) closeUser();
  const el = e.target.closest("[data-act]");
  if (el) { if (hub.s && !el.disabled && el.getAttribute("aria-disabled") !== "true") ACT[el.dataset.act]?.(el, e); return; }
  const plain = e.button === 0 && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey, a = e.target.closest('a[href^="#"]');
  if (a) { if (plain && hub.s) { e.preventDefault(); closeMenu(); closeUser(); go(a.getAttribute("href"), { replace: "replace" in a.dataset }); } return; }
  // 줄 아무 데나 눌러도 그 줄의 링크로 간다. 키보드와 화면 읽기 프로그램은 줄 안의 링크를 쓴다
  const row = hub.s && plain && getSelection().isCollapsed && !e.target.closest("a, button, input, select, textarea, label, summary, pre") && e.target.closest("[data-href]");
  if (row) go(row.dataset.href);
});
document.addEventListener("submit", e => {
  if (e.target.id === "logout") return; // 로그아웃만 보통 양식으로 보낸다
  e.preventDefault(); if (hub.s) SUBMIT[e.target.getAttribute("id")]?.(e.target, e);
});
document.addEventListener("input", e => {
  const el = e.target; if (!hub.s) return;
  const form = el.closest("form[data-draft]"); if (form) keepDraft(form);
  if (el.dataset.q && el.matches("input:not([type=checkbox])")) setQuery({ [el.dataset.q]: el.value });
  if (el.dataset.input) INPUT[el.dataset.input]?.(el, e);
});
document.addEventListener("change", e => {
  const el = e.target; if (!hub.s) return;
  if (el.dataset.q && el.matches("select, [type=checkbox]")) setQuery({ [el.dataset.q]: el.type === "checkbox" ? (el.checked ? "1" : "") : el.value });
  if (el.dataset.change) CHANGE[el.dataset.change]?.(el, e);
});
document.addEventListener("keydown", e => {
  if (e.isComposing || !hub.s) return;
  const box = $("#find"), step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.code === "KeyK" || lower(e.key) === "k")) { e.preventDefault(); closeUser(); box.focus(); box.select(); return; }
  if (e.ctrlKey || e.altKey || e.metaKey) return;
  if (e.target === box) {
    if (step && find.hits.length) { e.preventDefault(); find.at = (find.at + step + find.hits.length) % find.hits.length; renderFind(); $(`#hit-${find.at}`).scrollIntoView({ block: "nearest" }); }
    if (e.key === "Enter") { e.preventDefault(); pickFind(find.at); }
    if (e.key === "Escape") { if (box.value) closeFind(); else box.blur(); }
    return;
  }
  if (e.key === "Escape") {
    if (closeUser(true)) return;
    if (state.ask) return ACT["ask-no"]();
    if (e.target.matches("input[data-q]") && e.target.value) { setQuery({ [e.target.dataset.q]: "" }); return; }
    const back = !e.target.matches("input, textarea, select") && state.route.def.back?.(state.route); if (back) go(back);
    return;
  }
  // 줄의 링크에서 ↑↓, 목록의 찾기 칸에서 ↓ 와 Enter
  const rows = step || e.key === "Enter" ? $$("#view [data-row]").filter(x => x.getClientRects().length) : [];
  if (e.target.matches("input[type=search][data-q]") && rows.length && (step === 1 || e.key === "Enter")) { e.preventDefault(); rows[0].focus(); if (e.key === "Enter") rows[0].click(); return; }
  const i = step ? rows.indexOf(e.target) : -1, next = rows[i + step];
  if (i >= 0) {
    e.preventDefault(); if (!next) return;
    next.focus(); next.scrollIntoView({ block: "nearest" });
    if (state.route.def.follow?.(state.route)) { state.ui.arrow = true; go(next.getAttribute("href"), { replace: true }); state.ui.arrow = false; }
  }
  // 탭 묶음에서 ←→
  const side = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
  if (side && e.target.matches('[role="tab"]')) { e.preventDefault(); const t = $$('[role="tab"]', e.target.closest('[role="tablist"]')), to = t[(t.indexOf(e.target) + side + t.length) % t.length]; to.focus(); to.click(); }
});
addEventListener("focus", () => { if (hub.out) tick(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); }); // 다른 탭에서 다시 로그인하고 돌아온 때도 여기서 풀린다

// "52분째", "19일 남음" 은 자료가 그대로여도 시간이 지나면 달라진다
let minute = "";
setInterval(() => { const m = hm(now()); if (hub.on && minute && m !== minute) refresh(); minute = m; }, 1e4);

/* ---------- 시작 ---------- */
on.start.push(() => {
  let back = null; try { back = sessionStorage.getItem("certhub:back"); sessionStorage.removeItem("certhub:back"); } catch { /* 저장소를 막아 둔 브라우저 */ }
  if (back?.startsWith("#") && location.hash.length < 2) history.replaceState(null, "", back);
  arrive();
  const said = JSON.parse(document.body.dataset.flashes || "[]"); // 기존 화면이나 로그인에서 남긴 안내
  if (said.length) toast(said.map(m => polite(m[1])).join(" "), { kind: said.some(m => m[0] === "error") ? "fail" : "" });
});
tick().then(() => {
  if (hub.s) return;
  $("#view").innerHTML = hub.out ? '<header class="lead"><h1>로그인 만료</h1></header><p class="acts"><a class="btn go" href="/login">다시 로그인</a></p>' : '<header class="lead"><h1>허브 응답 없음</h1><p>자동으로 다시 연결합니다.</p></header>';
});
