/* certhub.knuh 관리 콘솔: 모든 화면이 함께 쓰는 것.
   통신과 되풀이 읽기, 주소(#…), 다시 그리기, 서버와 배포의 상태 풀이, 공통 조각.
   화면마다의 코드는 console-home.js, console-deploy.js, console-certs.js, console-targets.js, console-admin.js 에 있다.
   읽기: GET /api/... 를 되풀이해 묻는다 (평소 15초, 승인을 기다리는 동안 5초, 배포나 점검이 도는 동안 2초).
   쓰기: 기존 화면의 양식과 같은 POST 경로로 보낸다. 검사와 권한은 허브가 본다. 여기서 숨기는 단추는 편의일 뿐이다.
   허브에서 온 글자는 모두 esc() 를 거쳐 넣는다. */

/* ---------- 도구 ---------- */
const DAY = 864e5, KST = 9 * 36e5;
export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ESC[c]);
export const lower = v => String(v ?? "").toLowerCase();
export const sum = a => a.reduce((x, y) => x + y, 0);
export const uniq = a => [...new Set(a)];
export const chunk = (a, n) => Array.from({ length: Math.ceil(a.length / n) }, (_, i) => a.slice(i * n, i * n + n));
export const byName = (a, b) => a.name.localeCompare(b.name, "en", { numeric: true });
const pad = n => String(n).padStart(2, "0");

// 시각은 허브가 UTC 로 준다. 보는 PC 의 시간대와 상관없이 한국 시간으로 보인다
const kst = t => new Date((typeof t === "string" ? Date.parse(t) : t) + KST);
export const ymd = t => { const d = kst(t); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`; };
export const dot = t => ymd(t).replaceAll("-", "."); // 화면에 적는 날짜. ymd 는 견주고 셀 때 쓴다
export const hms = t => { const d = kst(t); return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; };
export const hm = t => hms(t).slice(0, 5);
const WEEK = "일월화수목금토";
// "오늘 17:24", "12월 29일 12:16", 해가 다르면 "2025년 10월 30일". 문장 속에 쓴다
export const sayDay = t => { const d = kst(t), n = kst(now()); return ymd(t) === ymd(now()) ? "오늘" : `${d.getUTCFullYear() === n.getUTCFullYear() || Math.abs(now() - Date.parse(t)) < 180 * DAY ? "" : `${d.getUTCFullYear()}년 `}${d.getUTCMonth() + 1}월 ${d.getUTCDate()}일`; };
export const sayWhen = t => `${sayDay(t)} ${hm(t)}`;
export const weekday = t => WEEK[kst(t).getUTCDay()];
// 표에 쓰는 시각. 날짜와 시각을 늘 같은 자리에 둔다
export const time = (t, how = "full") => t ? `<time datetime="${esc(t)}" title="${dot(t)} ${hms(t)}">${{ full: `${dot(t)} ${hm(t)}`, day: dot(t), hm: hm(t), hms: hms(t), say: sayWhen(t), sayday: sayDay(t) }[how]}</time>` : "";
// 걸린 시간
export const took = (a, b) => { const s = Math.max(1, Math.round((Date.parse(b) - Date.parse(a)) / 1000)); return s < 60 ? `${s}초` : s < 3600 ? `${Math.floor(s / 60)}분${s % 60 ? ` ${s % 60}초` : ""}` : `${Math.floor(s / 3600)}시간${Math.floor(s % 3600 / 60) ? ` ${Math.floor(s % 3600 / 60)}분` : ""}`; };
// 기다린 시간. 분 아래는 세지 않는다
export const waited = t => { const m = Math.floor((now() - Date.parse(t)) / 6e4); return m < 1 ? "방금" : m < 60 ? `${m}분` : m < 1440 ? `${Math.floor(m / 60)}시간${m % 60 ? ` ${m % 60}분` : ""}` : `${Math.floor(m / 1440)}일`; };
export const every = min => min % 1440 === 0 ? `${min / 1440}일마다` : min % 60 === 0 ? `${min / 60}시간마다` : `${min}분마다`;

// 번호 뒤 조사. josa(12, "이", "가") → "가". 끝 숫자를 읽는 소리의 받침으로 고른다 ("으로/로"는 ㄹ 받침이 "로"라 따로 본다)
export const josa = (n, a, b) => { const d = String(n).at(-1); return a === "으로" ? ("036".includes(d) ? a : b) : "013678".includes(d) ? a : b; };
export const no = (n, a, b) => `#${n}${a ? josa(n, a, b) : ""}`;
// 허브의 문구는 "~다", "~할 것" 이다. 말끝과 낱말(버전은 인증서, 대상은 서버)을 화면에 맞추고 나열은 쉼표로 적는다. 실행 로그와 스크립트 내용에는 쓰지 않는다
const HANGUL = 0xAC00, END = "(?=[.:)]|$| \\()", tail = c => (c.charCodeAt(0) - HANGUL) % 28, put = (c, t) => String.fromCharCode(c.charCodeAt(0) - tail(c) + t);
const DA = new RegExp(`([가-힣])(는?)다${END}`, "g"), GEOT = new RegExp(`([가-힣]) 것${END}`, "g");
export const polite = s => String(s ?? "")
  .replace(DA, (all, a, neun) => neun ? (tail(a) ? `${a}습니다` : all)
    : tail(a) === 4 || tail(a) === 8 ? `${put(a, 17)}니다`                            // 한다, 길다
    : tail(a) === 0 ? ("이니하르크쁘".includes(a) ? `${put(a, 17)}니다` : `${a}입니다`) // 아니다 / 인증서다
    : `${a}습니다`)                                                                    // 했다, 없다
  .replace(GEOT, (all, a) => tail(a) === 8 ? `${put(a, 0)}세요` : all)                 // 확인할 것, 고를 것
  .replace(/버전 (?=#\d)/g, "인증서 ").replace(/대상 서버/g, "서버").replace(/배포 대상에/g, "배포에").replace(/·/g, ", ")
  .replace(/대상(은|이|을|과|으로)?(?=$|[\s,.:()'"]|별|에|도|의|만|들)/g, (_, j) => `서버${{ 은: "는", 이: "가", 을: "를", 과: "와", 으로: "로" }[j] ?? ""}`);

/* ---------- 상태 ---------- */
export const state = {
  route: null,   // { def, path, params, query }
  ask: null,     // 단추 자리에서 한 번 더 묻는 중인 일 { key, token }
  drafts: {},    // 적다 만 양식. 암호와 파일은 남기지 않는다
  ui: {},        // 화면마다 기억할 것 (주소에 둘 까닭이 없는 것만)
};
export const hub = {
  s: null, sig: "", skew: 0, at: 0, fails: 0, out: false,
  deps: new Map(),   // 지금까지 읽은 배포 {번호: 줄}
  data: new Map(),   // 화면이 따로 읽는 자료 {주소: {n, text, json, error, status}}
  scanAsked: 0, on: false,
};
export const now = () => Date.now() + hub.skew;
export const can = () => hub.s.me.role !== "viewer";
export const isAdmin = () => hub.s.me.role === "admin";
export const version = id => hub.s.versions.find(v => v.id === Number(id));
export const target = id => hub.s.targets.find(t => t.id === Number(id));
export const deployment = id => hub.deps.get(Number(id));
export const data = url => hub.data.get(url)?.json;
export const errorOf = url => hub.data.get(url)?.error;
// 쓰기를 받을 수 없는 까닭 (없으면 null). 단추를 끌 때 옆에 글로 적는다
export const closed = () => hub.out ? "로그인 만료" : hub.fails > 1 ? "허브 연결 끊김" : hub.s.hub.stopping ? "허브 종료 중" : null;

// 한 번 읽은 상태에서는 답이 같은 계산을 한 번만 한다
const memo = { s: null, of: new Map() };
export function once4state(key, make) {
  if (memo.s !== hub.s) { memo.s = hub.s; memo.of.clear(); }
  if (!memo.of.has(key)) memo.of.set(key, make());
  return memo.of.get(key);
}

/* ---------- 허브와 주고받기 ---------- */
export class Fail extends Error { constructor(text, status = 0) { super(text); this.status = status; } }
export async function call(url, opt = {}) {
  let r;
  try {
    r = await fetch(url, { ...opt, headers: { Accept: "application/json" }, credentials: "same-origin", signal: AbortSignal.timeout(opt.method ? 12e4 : 2e4) });
  } catch {
    throw new Fail(opt.method ? "응답을 받지 못했습니다. 처리 여부를 확인한 뒤 다시 시도하세요" : "허브가 응답하지 않습니다");
  }
  if (r.ok) return r;
  const said = await r.json().then(j => j.detail, () => null), text = typeof said === "string" && said !== "Not Found" ? polite(said) : null;
  if (r.status === 401) { hub.out = true; throw new Fail("로그인이 만료되었습니다", 401); }
  throw new Fail(text ?? (r.status === 404 ? "찾을 수 없습니다" : r.status === 403 ? "조회 권한이 없습니다" : `요청 처리 실패 (${r.status})`), r.status);
}
const csrf = () => $("#logout [name=csrf]");
// 기존 화면의 양식과 같은 값을 보낸다. 돌려주는 것: { ok, messages: [[종류, 문구]], location }
export async function send(path, fields = [], files = false) {
  const who = hub.s.me.name;
  const post = async () => {
    const body = files ? new FormData() : new URLSearchParams();
    for (const [k, v] of fields) body.append(k, v);
    body.append("csrf", csrf().value);
    const r = await call(path, { method: "POST", body });
    try { const out = await r.json(); if (!Array.isArray(out?.messages)) throw 0; return out; }
    catch { throw new Fail("응답을 받지 못했습니다. 처리 여부를 확인한 뒤 다시 시도하세요"); }
  };
  const used = csrf().value;
  let out;
  try { out = await post(); }
  catch (e) {
    // 다른 탭에서 다시 로그인하면 토큰이 바뀐다. 거부된 요청이므로 같은 사람이면 새 토큰으로 한 번 더 보낸다
    if (e.status === 403) { await load(true); schedule(); } // 아래에서 그만두더라도 되풀이 읽기는 이어 간다
    if (e.status !== 403 || csrf().value === used || hub.s.me.name !== who) { if (hub.out) refresh(); throw e; }
    out = await post();
  }
  await load(true); schedule();
  return out;
}
export const spoken = out => out.messages.map(m => polite(m[1])).join(" ");
// 답의 주소 끝 번호 ("/deployments/13" → 13)
export const numberIn = path => Number(path.match(/(\d+)(?:\?.*)?$/)?.[1]);

// 되풀이해 읽는 것. 달라졌을 때만 다시 그린다
let loading = null;
export async function load(fresh = false) {
  if (loading) { await loading; if (!fresh) return; if (loading) return loading; }
  loading = pull().finally(() => { loading = null; });
  return loading;
}
export const on = { state: [], paint: [] }; // 틀(console.js)이 듣는다
async function pull() {
  const was = hub.s, broken = hub.out || hub.fails > 1;
  let changed = false;
  try {
    const s = await (await call("/api/state")).json();
    hub.skew = Date.parse(s.now) - Date.now(); hub.at = now(); hub.fails = 0; hub.out = false;
    if (s.csrf) csrf().value = s.csrf;
    const sig = JSON.stringify({ ...s, now: 0, csrf: 0, hub: { ...s.hub, stop_left: 0 } });
    changed = broken || sig !== hub.sig; hub.s = s; hub.sig = sig;
    for (const d of s.deployments) hub.deps.set(d.id, d);
  } catch (e) {
    if (!hub.out) hub.fails++;
    for (const f of on.state) f(was, hub.s, broken);
    if ((hub.out || hub.fails > 1) && !broken && hub.s) refresh();
    return;
  }
  for (const f of on.state) f(was, hub.s, broken);
  if (await sync(true) || changed) refresh(); // 스크립트 파일이나 감사 기록은 /api/state 가 그대로여도 바뀐다
}
export const working = d => d.status === "running" || d.status === "cancelling";
const busy = () => hub.s.deployments.some(working) || hub.s.hub.scanning || hub.s.hub.stopping || !!hub.scanAsked;

// 지금 화면이 따로 읽어야 하는 주소. 볼 수 없는 화면의 것은 묻지 않는다 (403)
const barred = def => !!def.roles && !def.roles.includes(hub.s?.me.role);
const wanted = () => { const r = state.route; return r?.def.needs && !barred(r.def) ? r.def.needs(r).filter(Boolean) : []; };
let asked = 0;
export async function sync(force = false) {
  let dirty = false;
  const one = async url => {
    const n = ++asked, had = hub.data.get(url);
    let next;
    try { const text = await (await call(url)).text(); next = { n, text, json: url.startsWith("/api/") ? JSON.parse(text) : text }; }
    catch (e) { if (had?.json !== undefined && e.status !== 404 && e.status !== 403) return; next = { n, text: "", error: e.message, status: e.status }; }
    const cur = hub.data.get(url);
    if (cur && cur.n > n) return; // 나중에 물은 답이 먼저 왔다
    if (!cur || cur.text !== next.text || cur.error !== next.error) dirty = true;
    hub.data.set(url, next);
  };
  const seen = new Set();
  for (let more = wanted().filter(u => force || data(u) === undefined); more.length; more = wanted().filter(u => !seen.has(u) && !hub.data.has(u))) {
    for (const u of more) seen.add(u);
    await Promise.all(more.map(one)); // 하나를 읽고 나서야 다음에 읽을 것이 정해지는 때가 있다
  }
  return dirty;
}
export const reread = () => sync(true).then(d => { if (d || hub.out) refresh(); });

let timer;
const pause = () => hub.fails ? Math.min(15e3, 3e3 * hub.fails) : document.hidden ? (busy() ? 15e3 : 6e4) : busy() ? 1800 : hub.s.held.length ? 5e3 : 15e3;
export function schedule() { clearTimeout(timer); if (!hub.out) timer = setTimeout(tick, hub.s ? pause() : 3e3); }
export async function tick() { clearTimeout(timer); await load(); if (hub.s && !hub.on) { hub.on = true; for (const f of on.start ?? []) f(); } schedule(); }
on.start = [];

/* ---------- 주소 ---------- */
// view("targets/:id", { ... }) 로 화면을 등록한다. :id 는 1부터의 번호, :name 은 아무 글자다.
//   nav       켜질 메뉴 이름                        roles  볼 수 있는 역할 (없으면 모두)
//   title     (r) => 문서 제목                      needs  (r) => 따로 읽을 주소들
//   html      (r) => 화면                           after  (뿌리, r, 새로 열었나) => 그린 뒤 할 일
//   key       (r) => 같은 값이면 같은 화면이다: 스크롤과 포커스를 그대로 둔다 (없으면 경로)
//   focus     (r, 앞 경로) => 포커스를 옮길 곳의 선택자 (없으면 새 화면일 때 h1)
//   back      (r) => Esc 로 돌아갈 주소 (옆 상세 닫기)
//   follow    (r) => 참이면 줄의 링크([data-row])에서 ↑↓ 로 옮길 때 그 줄을 바로 연다 (옆 상세가 열려 있을 때)
const VIEWS = [];
export function view(pattern, def) {
  const names = [], source = pattern.split("/").map(p => p[0] === ":" ? (names.push(p.slice(1)), p === ":id" || p.endsWith("Id") ? "([1-9]\\d{0,9})" : "([^/]+)") : p).join("/");
  VIEWS.push({ ...def, pattern, names, re: new RegExp(`^${source}$`) });
}
function resolve(hash) {
  const raw = hash.replace(/^#/, ""), cut = raw.indexOf("?"), path = (cut < 0 ? raw : raw.slice(0, cut)).replace(/\/+$/, "") || "home", query = new URLSearchParams(cut < 0 ? "" : raw.slice(cut + 1));
  for (const def of VIEWS) {
    const m = path.match(def.re); if (!m) continue;
    let params; try { params = Object.fromEntries(def.names.map((n, i) => [n, n === "id" || n.endsWith("Id") ? Number(m[i + 1]) : decodeURIComponent(m[i + 1])])); } catch { break; }
    return { def, path, params, query, q: k => query.get(k) ?? "" };
  }
  return { def: LOST, path, params: {}, query, q: () => "" };
}
const LOST = { title: () => "페이지 없음", html: () => gone404("페이지를 찾을 수 없습니다", "#home", "현황으로") };
// 화면을 옮긴다. replace 는 같은 화면 안에서 거르기처럼 되돌아갈 까닭이 없을 때 쓴다
export function go(to, { replace = false } = {}) {
  const hash = to.startsWith("#") ? to : `#${to}`;
  if (replace) history.replaceState(history.state, "", hash);
  else { history.replaceState({ ...history.state, y: scrollY }, ""); history.pushState({ y: 0 }, "", hash); }
  arrive(replace ? null : 0);
}
// 지금 주소의 거르기만 바꾼다. 빈 값은 지운다. 다른 거르기는 그대로 둔다
export function queryHref(changes, r = state.route) {
  const q = new URLSearchParams(r.query);
  for (const [k, v] of Object.entries(changes)) if (v === "" || v == null || v === false) q.delete(k); else q.set(k, v);
  const s = q.toString();
  return `#${r.path}${s ? `?${s}` : ""}`;
}
export const setQuery = changes => go(queryHref(changes), { replace: true });
let shownHash = null, wantY = null;
export function arrive(y = null) {
  const hash = location.hash, before = state.route;
  shownHash = hash; state.route = resolve(hash); state.ask = null; wantY = y;
  render(before);
  const moved = before?.path !== state.route.path;
  if (moved || wanted().some(u => data(u) === undefined)) sync(moved).then(d => { if (d || hub.out) refresh(); wantY = null; });
  else wantY = null;
}
addEventListener("popstate", e => { if (hub.s && location.hash !== shownHash) arrive(e.state?.y ?? 0); });
addEventListener("hashchange", () => { if (hub.s && location.hash !== shownHash) arrive(0); });
history.scrollRestoration = "manual";

/* ---------- 다시 그리기 ---------- */
// 새 HTML 과 지금 화면을 견주어 달라진 곳만 바꾼다. 그래서 포커스, 스크롤, 펼쳐 둔 details, 적던 글자가 그대로 남는다.
//   id 나 data-k 가 같은 것끼리 짝짓는다 (없으면 차례대로)
//   data-keep="이름" 이 같은 곳은 손대지 않는다 (적는 양식, 줄만 덧붙이는 기록)
const keyOf = n => n.nodeType === 1 ? n.getAttribute("id") || n.dataset.k || n.dataset.keep || "" : "";
function morph(from, to) {
  if (to.dataset?.keep && from.dataset?.keep === to.dataset.keep) return;
  const mine = a => a.name === "open" && from.nodeName === "DETAILS" || a.name === "style" && (to.dataset.w || to.dataset.css) || a.name === "tabindex" && from === document.activeElement; // 사람이 펼친 것과 dress() 가 넣은 것
  for (const a of [...from.attributes]) if (!to.hasAttribute(a.name) && !mine(a)) from.removeAttribute(a.name);
  for (const a of to.attributes) if (from.getAttribute(a.name) !== a.value && !mine(a)) {
    from.setAttribute(a.name, a.value);
    if (a.name === "value" && from.nodeName === "INPUT" && !["checkbox", "radio"].includes(from.type) && from.value !== a.value) from.value = a.value;
  }
  if (from.nodeName === "INPUT") {
    if (["checkbox", "radio"].includes(from.type)) from.checked = to.hasAttribute("checked");
    else if (!to.hasAttribute("value") && from.hasAttribute("data-q")) from.value = "";
    return;
  }
  const v = from.nodeName === "SELECT" ? ($("option[selected]", to) ?? to.options[0])?.value : undefined; // children() 이 새 항목을 to 에서 옮겨 가기 전에 읽는다
  children(from, to);
  if (v !== undefined && from.value !== v) from.value = v;
}
const alike = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);
function children(from, to) {
  const keyed = new Map(), coming = new Set([...to.childNodes].map(keyOf));
  for (const n of from.childNodes) { const k = keyOf(n); if (k) keyed.set(k, n); }
  let cur = from.firstChild;
  for (const next of [...to.childNodes]) {
    while (cur && keyOf(cur) && !coming.has(keyOf(cur))) { const n = cur.nextSibling; cur.remove(); cur = n; } // 이제 없는 것
    const k = keyOf(next), old = k ? keyed.get(k) : null;
    if (old && old.nodeName === next.nodeName) {
      if (old === cur) cur = cur.nextSibling; else from.insertBefore(old, cur);
      keyed.delete(k); morph(old, next);
    } else if (cur && alike(cur, next) && !k) {
      if (next.nodeType === 1) morph(cur, next); else if (cur.data !== next.data) cur.data = next.data;
      cur = cur.nextSibling;
    } else from.insertBefore(next, cur);
  }
  while (cur) { const n = cur.nextSibling; cur.remove(); cur = n; }
}
// data-w="40" 은 폭 40%, data-css="--c:3" 은 CSS 변수. 인라인 style 속성은 CSP 가 막는다
function dress(el) {
  for (const b of $$("[data-w]", el)) b.style.width = `${b.dataset.w}%`;
  for (const b of $$("[data-css]", el)) for (const one of b.dataset.css.split(";")) { const [k, v] = one.split(":"); b.style.setProperty(k.trim(), v); }
}
// 좁은 화면에서 표의 줄을 grid 로 바꾸면 브라우저가 표의 뜻을 지운다. 역할을 적어 두어 화면 읽기 프로그램에는 늘 표로 남게 한다
function roles(table) {
  const set = (list, role) => { for (const e of list) if (!e.hasAttribute("role")) e.setAttribute("role", role); };
  set([table], "table"); set($$("thead, tbody, tfoot", table), "rowgroup"); set($$("tr", table), "row"); set($$("thead th", table), "columnheader"); set($$("tbody th", table), "rowheader"); set($$("td", table), "cell");
}
export function paint(el, html, fresh = false) {
  const act = document.activeElement, k = !fresh && el.contains(act) ? act.dataset.k || act.id : null;
  const box = document.createElement("template"); box.innerHTML = html;
  for (const t of $$("table.tbl", box.content)) roles(t);
  if (fresh) el.replaceChildren(box.content); else children(el, box.content);
  dress(el);
  // 옮겨 꽂으면 포커스가 풀린다. 그 단추가 사라졌으면 본문에 둔다
  if (k && !el.contains(document.activeElement)) ($(`[data-k="${CSS.escape(k)}"], #${CSS.escape(k)}`, el) ?? $("#view")).focus({ preventScroll: true });
}

const shown = { key: null, path: null, focus: null };
export function render(before) {
  const r = state.route, d = r.def, v = $("#view"), key = d.key ? d.key(r) : r.path, fresh = key !== shown.key, moved = before !== undefined && shown.path !== r.path;
  let html;
  if (barred(d)) html = gone404(d.roles.length === 1 ? "관리자 전용 화면" : "관리자, 운영자 전용 화면", "#home", "현황으로");
  else try { html = d.html(r); } catch (e) { console.error(e); html = gone404("화면을 표시하지 못했습니다. 새로고침 후에도 같으면 기존 화면을 이용하세요", "/status", "기존 화면 열기"); }
  paint(v, html, fresh);
  const title = d.title?.(r) ?? ""; document.title = `${title ? `${title} - ` : ""}certhub.knuh`;
  const from = shown.path; shown.key = key; shown.path = r.path;
  d.after?.(v, r, fresh);
  const n = $("[data-count]", v)?.textContent.trim() ?? ""; if ($("#count").textContent !== n) $("#count").textContent = n; // 화면 읽기 프로그램용
  for (const f of on.paint) f(r);
  // 화면을 옮겼으면 제목으로 포커스를 옮긴다. 자료를 아직 읽는 중이면 다 읽고 그릴 때 한다 (그사이 사람이 다른 곳을 눌렀으면 그만둔다)
  if (moved) shown.focus = from === null ? null : d.focus?.(r, from) ?? (fresh ? "h1" : null);
  else if (shown.focus && ![document.body, v].includes(document.activeElement)) shown.focus = null;
  const to = shown.focus && $(shown.focus, v);
  if (to) {
    if (to.matches("h1, h2, h3, section, article, aside") && !to.hasAttribute("tabindex")) to.tabIndex = -1;
    to.focus({ preventScroll: true }); if (shown.focus !== "h1") to.scrollIntoView({ block: "nearest" });
    shown.focus = null;
  }
  if (wantY !== null && (fresh || wantY)) scrollTo(0, wantY);
}

// 저절로 다시 그리기. 마우스를 누르고 있거나 글자를 골라 둔 동안은 미룬다. 누른 단추가 바뀌면 클릭이, 고른 글자는 선택이 사라진다
let pressing = false, waiting4 = false;
const selecting = () => { const s = getSelection(); return !s.isCollapsed && $("#view").contains(s.anchorNode); };
export function refresh() {
  if (!hub.on) return; // 처음 그리는 것은 틀이 한다
  if (pressing || selecting()) { waiting4 = true; return; }
  render();
}
function release() { pressing = false; if (waiting4 && !selecting()) { waiting4 = false; setTimeout(refresh, 0); } }
addEventListener("pointerdown", () => { pressing = true; }, true);
addEventListener("pointerup", release, true);
addEventListener("pointercancel", release, true);
addEventListener("blur", release); // 창이 포커스를 잃을 때만. 요소의 blur 는 창까지 올라오지 않는다
document.addEventListener("selectionchange", () => { if (!pressing && waiting4) release(); });

/* ---------- 동작 ----------
   단추의 data-act 가 ACT 의 이름이다. 양식의 id 가 SUBMIT, data-change 가 CHANGE 의 이름이다.
   거르기 칸은 data-q="이름" 만 두면 주소의 ?이름= 과 이어진다. a[data-replace] 는 뒤로 가기에 남지 않는다. */
export const ACT = {}, SUBMIT = {}, CHANGE = {}, INPUT = {};
const sending = new Set();
// 단추 하나로 끝나는 일. 답이 올 때까지 다시 누를 수 없게 한다
export async function once(key, work) {
  if (sending.has(key)) return;
  sending.add(key); getSelection().removeAllRanges(); render();
  try { return await work(); } catch (e) { toast(e.message, { kind: "fail" }); } finally { sending.delete(key); refresh(); }
}
export const isSending = key => sending.has(key);
export const tell = (out, done) => toast(spoken(out) || done, { kind: out.ok ? "ok" : "fail" });

let toastTimer;
// kind: ok, fail, wait, warn. link: [주소, 글자]
export function toast(msg, { kind, link } = {}) {
  const t = $("#toast");
  t.innerHTML = `<span>${esc(msg)}</span>${link ? `<a href="${esc(link[0])}">${esc(link[1])}</a>` : ""}<button type="button" class="x" data-act="toast-off" aria-label="알림 닫기">${icon("x")}</button>`;
  t.className = `toast on${kind === "fail" ? " fail" : ""}`; say(msg);
  // 가리키거나 포커스가 있는 동안은 닫지 않는다. 긴 문구와 실패는 읽을 시간을 더 준다
  const hide = () => { if (t.matches(":hover, :focus-within")) toastTimer = setTimeout(hide, 1000); else t.classList.remove("on"); };
  clearTimeout(toastTimer); toastTimer = setTimeout(hide, Math.min(15e3, (link || kind === "fail" ? 7e3 : 4e3) + Math.max(0, msg.length - 40) * 60));
}
ACT["toast-off"] = () => { clearTimeout(toastTimer); $("#toast").classList.remove("on"); $("#view").focus({ preventScroll: true }); };
// 화면 읽기 프로그램에 한 번 읽힌다
export function say(msg) { const e = $("#say"); e.textContent = ""; setTimeout(() => { e.textContent = msg; }, 50); }

/* ---------- 한 번 더 묻기 (단추가 있던 자리에서) ----------
   askButton({ key, text, cls }) 로 첫 단추를, askBox({...}) 로 묻는 상자를 그린다.
   state.ask.token 은 물을 때 본 것의 값이다. 다시 그릴 때 값이 달라졌으면 그사이 다른 일이 된 것이라 상자를 닫는다. */
export const DO = {};
export const asking = key => state.ask?.key === key;
export const askButton = ({ key, text, cls = "", token = "", off = "" }) => `<button type="button" class="btn ${cls}" data-act="ask" data-v="${esc(key)}" data-token="${esc(token)}" data-k="ask:${esc(key)}"${off ? ` aria-disabled="true" aria-describedby="${off}"` : ""}>${text}</button>`;
export function askBox({ key, token = "", title, body = "", yes, no: nope = "취소", cls = "go" }) {
  const wait = isSending(key);
  if (!wait && String(state.ask.token) !== String(token)) {
    setTimeout(() => { if (asking(key)) { state.ask = null; render(); if ([document.body, $("#view")].includes(document.activeElement)) $(`[data-k="ask:${CSS.escape(key)}"]`)?.focus(); toast("상태가 변경되어 취소했습니다. 내용을 확인하고 다시 시도하세요", { kind: "warn" }); } });
    return "";
  }
  return `<div class="ask" role="group" aria-labelledby="ask-t" data-k="askbox:${esc(key)}"><p class="ask-t" id="ask-t">${title}</p>${body ? `<div class="ask-b">${body}</div>` : ""}
    <p class="acts"><button type="button" class="btn ${cls}" data-act="ask-yes" data-k="ask-yes"${wait ? ' aria-disabled="true"' : ""}>${wait ? "처리 중" : yes}</button><button type="button" class="btn" data-act="ask-no" data-k="ask-no"${wait ? ' aria-disabled="true"' : ""}>${nope}</button></p></div>`;
}
ACT.ask = el => { state.ask = { key: el.dataset.v, token: el.dataset.token, at: performance.now() }; render(); $('[data-k="ask-no"]')?.focus(); $('[data-k="ask-no"]')?.closest(".ask").scrollIntoView({ block: "nearest" }); };
ACT["ask-no"] = () => { const key = state.ask?.key; if (isSending(key)) return; state.ask = null; render(); $(`[data-k="ask:${CSS.escape(key)}"]`)?.focus(); };
ACT["ask-yes"] = (el, e) => {
  if (e?.detail && (e.detail > 1 || performance.now() - state.ask.at < 500)) return; // 첫 단추를 두 번 누른 것. 확인 단추가 그 자리에 열린다 (키보드는 detail 이 0)
  const { key, token } = state.ask, [what, ...rest] = key.split(":");
  return once(key, () => DO[what](rest.join(":"), token)).finally(() => { if (asking(key)) state.ask = null; refresh(); schedule(); });
};

/* ---------- 양식 ---------- */
// 틀리면 그 자리에 까닭을 보이고 적은 것은 그대로 둔다. names: 틀린 칸의 이름들 (첫 칸으로 포커스)
export function formError(form, text, ...names) {
  const box = $(".form-err", form); box.innerHTML = text ? note("fail", esc(text)) : "";
  for (const e of $$("[aria-invalid]", form)) { e.removeAttribute("aria-invalid"); e.removeAttribute("aria-errormessage"); }
  for (const n of names) { const e = form.elements[n]; if (e?.setAttribute) { e.setAttribute("aria-invalid", "true"); e.setAttribute("aria-errormessage", box.id ||= "form-err"); } }
  if (text) { if (names[0]) form.elements[names[0]]?.focus?.(); else box.scrollIntoView({ block: "nearest" }); }
}
// done(out, here): here 는 아직 그 화면을 보고 있는지
export async function submit(form, path, fields, { files = false, done }) {
  const btn = $("[type=submit]", form) ?? $(`[type=submit][form="${form.id}"]`), text = btn.innerHTML, at = state.route.path;
  if (sending.has(form.id) || btn.getAttribute("aria-disabled") === "true") return;
  sending.add(form.id);
  btn.setAttribute("aria-disabled", "true"); btn.textContent = files ? "등록 중" : "처리 중";
  try {
    const out = await send(path, fields, files), here = state.route.path === at;
    if (!out.ok) { if (here && form.isConnected) formError(form, spoken(out)); else toast(spoken(out), { kind: "fail" }); return; }
    dropDraft(form.dataset.draft);
    await done(out, here);
  } catch (e) { if (form.isConnected) formError(form, e.message); else toast(e.message, { kind: "fail" }); }
  finally { sending.delete(form.id); if (btn.isConnected) { btn.removeAttribute("aria-disabled"); btn.innerHTML = text; } }
}
// 적다 만 양식. form[data-draft="이름"] 에서 사람이 바꾼 칸만 남긴다: 다시 열 때 나머지 칸은 그사이 바뀐 지금 설정으로 보인다
export function formValues(form) {
  const out = {};
  for (const e of form.elements) if (e.name && !["password", "file"].includes(e.type) && (e.type !== "radio" || e.checked)) out[e.name] = e.type === "checkbox" ? e.checked : e.value;
  return out;
}
const bases = new WeakMap();
export const startDraft = form => { bases.set(form, formValues(form)); return state.drafts[form.dataset.draft] ?? null; };
export function keepDraft(form) {
  const base = bases.get(form); if (!base) return;
  const changed = Object.entries(formValues(form)).filter(([k, v]) => base[k] !== v);
  if (changed.length) state.drafts[form.dataset.draft] = Object.fromEntries(changed); else dropDraft(form.dataset.draft);
}
export const dropDraft = key => { delete state.drafts[key]; };
export function fillForm(form, values) {
  for (const e of form.elements) if (e.name && e.name in values) {
    if (e.type === "radio") e.checked = e.value === values[e.name]; else if (e.type === "checkbox") e.checked = values[e.name];
    else { e.value = values[e.name]; if (e.selectedIndex === -1) e.selectedIndex = 0; } // 그사이 지워진 항목이다
  }
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; }
  catch { // HTTP 로 연 화면에는 clipboard API 가 없다
    const t = document.createElement("textarea"), back = document.activeElement; t.value = text; t.className = "sr"; document.body.append(t); t.select();
    const ok = document.execCommand("copy"); t.remove(); back?.focus({ preventScroll: true });
    return ok;
  }
}
// copyButton("지문", v.fp)
export const copyButton = (name, text, label = "복사") => `<button type="button" class="link copy" data-act="copy" data-name="${esc(name)}" data-text="${esc(text)}" data-k="copy:${esc(name)}"><span class="sr">${esc(name)} </span>${label}</button>`;
ACT.copy = async el => { const ok = await copyText(el.dataset.text); toast(ok ? `${eul(el.dataset.name)} 복사했습니다` : "복사하지 못했습니다", { kind: ok ? "ok" : "fail" }); };
const endsWithBatchim = s => { const c = s.at(-1); return /[가-힣]/.test(c) && tail(c) > 0; };
export const eul = s => `${s}${endsWithBatchim(s) ? "을" : "를"}`;

/* ---------- 뜻풀이: 서버 ---------- */
export const pool = () => hub.s.targets.filter(t => t.enabled);       // 배포에 포함한 서버
export const base = () => version(hub.s.latest_id) ?? null;           // 기준 인증서: 가장 최근에 올린 것
export const isBase = v => v.id === hub.s.latest_id;
export const serves = (t, v) => !t.error && t.fp === v.fp;
export const stale = v => pool().filter(t => !serves(t, v));          // 허브의 status.stale_targets 와 같은 판단
// 인증서가 이름을 덮는가. certs._dns_match 와 같다: * 는 맨 왼쪽 한 칸만. 화면 안내용이고, 막고 여는 판단은 허브의 uncovered 를 쓴다
const bare = s => lower(s).replace(/\.$/, "");
export function covers(v, name) {
  const want = bare(name).split(".");
  return (v.sans.length ? v.sans : [v.cn]).some(p => { const a = bare(p).split("."); return a.join(".") === want.join(".") || a[0] === "*" && a.length > 1 && a.length === want.length && a.slice(1).join(".") === want.slice(1).join("."); });
}
// 그 서버가 써야 할 인증서: 이름을 덮는 가장 최근 것. 와일드카드를 쓰는 허브에 한 이름짜리 인증서를 올려도 나머지 서버가 뒤처진 것이 되지 않는다
export const want = t => once4state(`want:${t.id}`, () => t.covered ? base() : hub.s.versions.find(v => !isBase(v) && covers(v, t.name)) ?? null);

// 표시 이름, 낱말, 칸에 붙이는 짧은 말
export const KIND = {
  new: ["최신", ""], old: ["이전 인증서", ""], other: ["인증서 불일치", "인증서 불일치"], down: ["접속 불가", "접속 불가"], none: ["미점검", "미점검"],
  bare: ["인증서 없음", "인증서 없음"], rule: ["설정 오류", "설정 오류"], out: ["배포 제외", "제외"],
  run: ["배포 중", "배포 중"], fail: ["배포 실패", "실패"], skip: ["미배포", "미배포"],
};
// 서버 한 대의 처지. 제외한 서버는 showOut 이 false 면 제외라고 하지 않고 인증서 상태를 준다
export function kind(t, showOut = true) {
  if (showOut && !t.enabled) return "out";
  if (t.problems.length) return "rule";
  if (t.error) return "down";
  if (!t.fp) return "none";
  const w = want(t);
  return !w ? "bare" : t.fp === w.fp ? "new" : t.version === null ? "other" : "old";
}
export const expired = t => !!t.not_after && gone(t.not_after);
// 손볼 서버: 까닭은 가장 급한 것 하나. 이전 인증서를 쓰는 것은 차례를 기다리는 것이라 넣지 않는다
const CARE = ["rule", "down", "other", "expired", "bare", "none"];
export const care = () => once4state("care", () => pool().map(t => { const k = kind(t); return { t, why: !t.error && expired(t) && k !== "rule" ? "expired" : k }; })
  .filter(c => CARE.includes(c.why) && !(["bare", "other"].includes(c.why) && !hub.s.versions.length))
  .sort((a, b) => CARE.indexOf(a.why) - CARE.indexOf(b.why) || a.t.stage - b.t.stage || byName(a.t, b.t)));
// 접속 오류를 사람 말로. 원문은 상세에서 그대로 보인다
export const errorText = e => /refused/i.test(e) ? "연결 거부" : /timed? ?out/i.test(e) ? "응답 없음" : /certificate|ssl|tls/i.test(e) ? "TLS 오류" : /getaddrinfo|name or service|not known/i.test(e) ? "DNS 조회 실패" : "접속 오류";
// 지문으로 인증서를 찾는다
export const certOf = fp => fp ? hub.s.versions.find(v => v.fp === fp) ?? null : null;
export const TYPE = { nginx: "nginx", apache: "Apache", iis: "IIS", script: "스크립트" };
export const ROLE = { admin: "관리자", operator: "운영자", viewer: "조회 전용" };
export const stages = (list = hub.s.targets) => uniq(list.map(t => t.stage)).sort((a, b) => a - b);

// 남은 날은 허브의 알림과 기존 화면이 세는 방법과 같다 (24시간 단위로 내림)
export const left = t => Math.floor((Date.parse(t) - now()) / DAY);
export const gone = t => Date.parse(t) <= now();
export const SOON = 30;
// 보이는 날수는 달력에서 세는 것과 같다 (D-18). 알림이 울리는 때를 가를 때만 left 를 쓴다
export const days = t => Math.round((Date.parse(ymd(t)) - Date.parse(ymd(now()))) / DAY);
export const leftText = t => gone(t) ? "만료" : days(t) ? `D-${days(t)}` : "오늘 만료";
// 만료: 30일 넘게 남았으면 보통 글자, 안쪽이면 굵게, 지났으면 빨강
export const expiry = (t, how = "both") => { if (!t) return ""; const c = gone(t) ? "bad" : left(t) <= SOON ? "near" : "soft"; return how === "left" ? `<span class="${c}">${leftText(t)}</span>` : `${time(t, "day")} <span class="${c}">${leftText(t)}</span>`; };

/* ---------- 뜻풀이: 배포 ---------- */
// [낱말, 표시]
export const DEP = { running: ["진행 중", "run"], cancelling: ["중단 중", "run"], held: ["승인 대기", "wait"], success: ["성공", "ok"], failed: ["실패", "fail"], cancelled: ["중단", "skip"], interrupted: ["허브 종료로 중단", "warn"] };
export const RES = { pending: ["대기", "none"], running: ["배포 중", "run"], success: ["성공", "ok"], failed: ["실패", "fail"], skipped: ["미배포", "skip"] };
// 집계와 범위의 말. 잘못된 것을 먼저 적는다
export const tallyText = t => [["failed", "실패"], ["running", "배포 중"], ["pending", "대기"], ["skipped", "미배포"], ["success", "성공"]].filter(([k]) => t[k]).map(([k, l]) => `${l} ${t[k]}대`).join(", ") || "서버 없음";
export const scopeText = d => d.retry_of ? `#${d.retry_of} 재배포` : d.scope.replace("이 인증서를 쓰지 않는 서버", "미적용 서버").replace("고른 서버", "선택 서버").replace(/ \d+대$/, "");
export const live = () => hub.s.deployments.find(d => working(d) || d.status === "held") ?? null;
export const holdOf = id => hub.s.held.find(h => h.id === Number(id)) ?? null;
// 승인을 기다리는 배포를 이어 갈 수 없는 까닭 (없으면 null). 허브의 _continue_block_reason 과 같은 판단이다
export function holdBlock(h) {
  const d = deployment(h.id), v = version(h.version_id), b = base();
  if (b && d && b.id !== h.version_id && Date.parse(b.uploaded_at) > Date.parse(d.started_at)) return { why: `배포 시작 후 인증서 #${b.id} 등록됨. 이 배포를 중단하고 #${b.id}로 새로 배포하세요`, next: b };
  if (v && gone(v.not_after)) return { why: `인증서 #${v.id} 만료. 이 배포를 중단하고 새 인증서를 등록하세요` };
  return null;
}
// 실제로 배포가 도는 순서: 낮은 단계부터, 단계 안에서는 이름 순. 배포의 가장 낮은 단계는 한 대씩, 그 뒤로는 batch 대씩 (deployer.py)
// 돌려주는 것: [{ stage, size, groups: [[서버]] }]
export function plan(list, { lowest = Math.min(...list.map(t => t.stage)) } = {}) {
  return stages(list).map(stage => { const size = stage === lowest ? 1 : Math.max(1, hub.s.hub.batch); return { stage, size, groups: chunk(list.filter(t => t.stage === stage), size) }; });
}

/* ---------- 공통 조각 ---------- */
export const icon = (n, s = 16) => `<svg class="i" width="${s}" height="${s}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
// 상태는 낱말로 적고, 고장과 실패만 빨강이다
export const st = (k, text) => `<span class="st st-${k}">${text}</span>`;
// 알림 한 줄. kind: fail, warn, wait, ok, info
export const note = (k, html, more = "") => `<div class="note ${k}"><div>${html}</div>${more}</div>`;
// 구역 머리: 제목, 개수, 오른쪽 "전체 보기". 사실을 가운뎃점으로 잇는 줄
export const cap = (id, text, n = 0, href = "", go = "전체 보기") => `<header class="cap"><h2 id="${id}">${text}${n ? ` <span class="cnt-n">${n}</span>` : ""}</h2>${href ? `<a class="more" href="${href}" data-k="${id}-all">${go}</a>` : ""}</header>`;
export const meta = (...parts) => parts.filter(Boolean).join('&#8288;<span class="sep" aria-hidden="true">·</span><wbr>'); // 줄이 바뀌면 가운뎃점은 앞줄 끝에 남는다
export const empty = (title, text = "", more = "") => `<div class="empty"><p class="empty-t">${title}</p>${text ? `<p>${text}</p>` : ""}${more ? `<p class="acts">${more}</p>` : ""}</div>`;
export const gone404 = (title, href, text) => `<header class="lead"><h1>${title}</h1></header><p class="acts"><a class="btn" href="${href}">${text}</a></p>`;
// 지금 점검. 모든 서버에 접속해 본다 (허브에는 한 대만 점검하는 기능이 없다)
export const scanButton = (text = "지금 점검", cls = "btn", k = "scan") => { const on = hub.s.hub.scanning || hub.scanAsked || isSending("scan"); return can() ? `<button type="button" class="${cls}" data-act="scan" data-k="${k}"${on || closed() ? ' aria-disabled="true"' : ""}>${on ? "점검 중" : text}</button>` : ""; };
// 아직 읽지 못했거나 읽지 못한 자료의 자리
export const waiting = url => errorOf(url) ? note("fail", esc(errorOf(url))) : '<div class="waiting" aria-hidden="true"><span class="sk"></span><span class="sk"></span><span class="sk"></span></div><p class="sr">불러오는 중</p>';

// 서버 이름의 공통 꼬리(.example.internal). 반 넘는 서버가 같은 꼬리를 쓰면 흐리게 보이거나 한 번만 적는다
export const suffix = () => once4state("suffix", () => {
  const n = new Map(); for (const t of hub.s.targets) { const i = t.name.indexOf("."); if (i > 0) n.set(t.name.slice(i), (n.get(t.name.slice(i)) ?? 0) + 1); }
  const [best, count] = [...n].sort((a, b) => b[1] - a[1])[0] ?? ["", 0];
  return count >= 3 && count > hub.s.targets.length / 2 ? best : "";
});
export const short = name => suffix() && name.endsWith(suffix()) ? name.slice(0, -suffix().length) : name;
// 꼬리를 흐리게. 좁은 자리에서는 점 뒤에서 줄이 바뀐다
export const fullName = name => { const s = short(name); return `<span class="nm">${dots(s)}</span>${s === name ? "" : `<span class="sfx">${dots(suffix())}</span>`}`; };
const dots = s => esc(s).replace(/\./g, ".<wbr>");
export const names = (list, max = 8) => list.slice(0, max).map(t => `<span class="nb">${esc(short(t.name))}</span>`).join(", ") + (list.length > max ? ` 외 ${list.length - max}대` : "");
export const serverLink = (id, name, cls = "") => target(id)?.name === name ? `<a class="${cls}" href="#targets/${id}">${esc(short(name))}</a>` : `<span class="${cls}">${esc(short(name))}</span>`; // 지운 서버의 번호를 다른 서버가 받았을 수 있다
export const certLink = id => version(id) ? `<a href="#certs/${id}">#${id}</a>` : `#${id}`;
export const fpHTML = h => `<code class="hex">${esc(h).replace(/:/g, ":<wbr>")}</code>`;
export const fpShort = h => `<code title="${esc(h)}">${esc(h.split(":").slice(0, 4).join(":"))}</code>`;
export const path = s => `<code class="path">${esc(s).replace(/\//g, "/<wbr>")}</code>`;
// 찾은 글자를 밑줄로
export function hl(text, q) { text = String(text ?? ""); const i = q ? lower(text).indexOf(lower(q)) : -1; return i < 0 ? esc(text) : `${esc(text.slice(0, i))}<mark>${esc(text.slice(i, i + q.length))}</mark>${esc(text.slice(i + q.length))}`; }

// 배포 순서. 함께 배포하는 서버가 한 줄이다: "1차  api-gw  api  auth"
//   groups: plan() 의 묶음들   size: 함께 배포하는 대수   cell(t): 이름 옆에 붙일 것 { cls, flag }   pick: 고른 서버의 Set 이면 이름 앞에 체크 상자
//   failAt: 실패가 예상되는 첫 줄. 그 아래 줄은 흐리다   edge: 그 사이에 적을 말
export function orderHTML(groups, { size, cell = () => ({}), failAt = -1, running = -1, pick = null, from = 0, edge = "" } = {}) {
  const item = t => {
    const { cls = "", flag = "" } = cell(t), body = `<span class="nm">${esc(short(t.name))}</span>${flag ? ` <span class="flag">${flag}</span>` : ""}`;
    return `<li class="${cls}">${pick ? `<label><input type="checkbox" name="target" value="${t.id}" data-change="pick" data-k="pick:${t.id}"${pick.has(t.id) ? " checked" : ""}><span>${body}</span></label>` : body}</li>`;
  };
  if (pick || size === 1) return `<ul class="order flat">${groups.flat().map(item).join("")}</ul>`; // 한 대씩이면 이름 차례가 곧 순서다
  return `<ol class="order">${groups.map((g, k) => `${failAt >= 0 && k === failAt + 1 && edge ? `<li class="edge">${edge}</li>` : ""}<li class="batch${failAt >= 0 && k > failAt ? " after" : k === running ? " now" : ""}"><p class="batch-h">${from + k + 1}차</p><ul>${g.map(item).join("")}</ul></li>`).join("")}</ol>`;
}
// 묶음 표의 한 칸에 붙일 말: 접속이 안 되거나 점검한 적이 없는 서버만
export const riskCell = t => t.problems?.length ? { cls: "bad", flag: "설정 오류" } : t.error ? { cls: "bad", flag: errorText(t.error) } : !t.fp ? { cls: "blind", flag: "미점검" } : {};
