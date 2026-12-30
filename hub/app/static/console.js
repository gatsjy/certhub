/* certhub.knuh 관리 콘솔
   읽기: GET /api/... 를 되풀이해 묻는다 (평소 15초, 배포나 점검이 도는 동안 2초).
   쓰기: 기존 화면의 양식과 같은 POST 경로로 보낸다. 검사와 권한은 허브가 본다. 여기서 숨기는 단추는 편의일 뿐이다.
   허브에서 온 글자는 모두 esc() 를 거쳐 넣는다. */
(() => {
  "use strict";

  /* ---------- 도구 ---------- */
  const DAY = 864e5, KST = 9 * 36e5;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ESC[c]);
  // 문장 속 도메인, 날짜, 번호도 고정폭으로 보인다
  const codeHTML = s => esc(s).replace(/[\w*-]+(?:\.[\w*-]+)+|\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}(?::\d{2})?)?|(?<![&\w])#\d+(?!;)/g, '<span class="mono">$&</span>');
  const icon = (n, s = 16) => `<svg class="i" width="${s}" height="${s}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
  const pad = n => String(n).padStart(2, "0");
  const lower = v => String(v ?? "").toLowerCase();
  // 시각은 허브가 UTC 로 준다. 보는 PC 의 시간대와 상관없이 한국 시간으로 보인다
  const kst = t => new Date((typeof t === "string" ? Date.parse(t) : t) + KST);
  const ymd = t => { const d = kst(t); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`; };
  const hms = t => { const d = kst(t); return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; };
  const hm = t => hms(t).slice(0, 5);
  const when = t => t ? `${ymd(t)} ${hm(t)}` : "-";
  const took = (a, b) => { const s = Math.max(1, Math.round((Date.parse(b) - Date.parse(a)) / 1000)); return s < 60 ? `${s}초` : s < 3600 ? `${Math.floor(s / 60)}분 ${s % 60}초` : `${Math.floor(s / 3600)}시간 ${Math.floor(s % 3600 / 60)}분`; };
  const every = min => min % 1440 === 0 ? `${min / 1440}일마다` : min % 60 === 0 ? `${min / 60}시간마다` : `${min}분마다`;
  const flat = h => h.replace(/:/g, "").toLowerCase();

  /* ---------- 상태 ---------- */
  const state = {
    view: "certs", q: "", seg: {}, sort: { by: "id", dir: -1 },
    // cert {id, tab, run, raw} / deploy {id, form} / upload / target {id, tab} / target-form {id} / csv / cred {id} / script {id: 파일 이름}
    panel: null,
    ask: null,    // 한 번 더 확인하는 중인 동작 ("cancel:5")
    retry: null,  // 다시 배포 양식 { id, skip, approval }
    drafts: {},   // 적다 만 양식. 암호와 파일은 남기지 않는다
  };
  const hub = {
    s: null, sig: "", skew: 0, at: 0, fails: 0, out: false,
    deps: new Map(),   // 지금까지 읽은 배포 {번호: 줄}
    data: new Map(),   // 화면이 따로 읽는 자료 {주소: {n, text, json, error}}
    form: null, scanAsked: 0, on: false,
  };
  const now = () => Date.now() + hub.skew;
  const can = () => hub.s.me.role !== "viewer";
  const isAdmin = () => hub.s.me.role === "admin";
  const version = id => hub.s.versions.find(v => v.id === id);
  const target = id => hub.s.targets.find(t => t.id === id);
  const data = url => hub.data.get(url)?.json;

  /* ---------- 허브와 주고받기 ---------- */
  class Fail extends Error { constructor(text, status = 0) { super(text); this.status = status; } }
  async function call(url, opt = {}) {
    let r;
    try {
      r = await fetch(url, { ...opt, headers: { Accept: "application/json" }, credentials: "same-origin", signal: AbortSignal.timeout(opt.method ? 12e4 : 2e4) });
    } catch {
      throw new Fail(opt.method ? "허브의 답을 받지 못했습니다. 처리됐는지 화면에서 확인한 뒤 다시 시도하세요" : "허브가 응답하지 않습니다");
    }
    if (r.ok) return r;
    const said = await r.json().then(j => j.detail, () => null), text = typeof said === "string" && said !== "Not Found" ? said : null;
    if (r.status === 401) { hub.out = true; throw new Fail("로그인이 끝났습니다. 다시 로그인하세요", 401); }
    throw new Fail(text ?? (r.status === 404 ? "찾을 수 없습니다. 지워졌을 수 있습니다" : `허브가 요청을 처리하지 못했습니다 (${r.status})`), r.status);
  }
  const csrf = () => $("#logout [name=csrf]");
  // 기존 화면의 양식과 같은 값을 보낸다. 돌려주는 것: { ok, messages: [[종류, 문구]], location }
  async function send(path, fields = [], files = false) {
    const who = hub.s.me.name;
    const post = async () => {
      const body = files ? new FormData() : new URLSearchParams();
      for (const [k, v] of fields) body.append(k, v);
      body.append("csrf", csrf().value);
      return (await call(path, { method: "POST", body })).json();
    };
    const used = csrf().value;
    let out;
    try { out = await post(); }
    catch (e) {
      // 다른 탭에서 다시 로그인하면 토큰이 바뀐다. 거부된 요청이므로 같은 사람이면 새 토큰으로 한 번 더 보낸다
      if (e.status === 403) { await load(true); schedule(); } // 아래에서 그만두더라도 되풀이 읽기는 이어 간다
      if (e.status !== 403 || csrf().value === used || hub.s.me.name !== who) { if (hub.out) refresh(true); throw e; }
      out = await post();
    }
    await load(true); schedule();
    return out;
  }
  const spoken = out => out.messages.map(m => m[1]).join(" ");

  // 되풀이해 읽는 것. 달라졌을 때만 다시 그린다
  let loading = null;
  async function load(fresh = false) {
    if (loading) { await loading; if (!fresh) return; if (loading) return loading; }
    loading = pull().finally(() => { loading = null; });
    return loading;
  }
  async function pull() {
    const was = hub.s;
    let changed = false;
    try {
      const s = await (await call("/api/state")).json();
      hub.skew = Date.parse(s.now) - Date.now(); hub.at = now(); changed = hub.fails > 1 || hub.out; hub.fails = 0; hub.out = false;
      if (s.csrf) csrf().value = s.csrf;
      const sig = JSON.stringify({ ...s, now: 0, csrf: 0, hub: { ...s.hub, stop_left: 0 } });
      changed ||= sig !== hub.sig; hub.s = s; hub.sig = sig;
      for (const d of s.deployments) hub.deps.set(d.id, d);
    } catch (e) {
      if (!hub.out) hub.fails++;
      if (hub.out || hub.fails === 2) changed = true;
      renderHealth(); if (changed && hub.s) refresh(); return;
    }
    if (was) announce(was, hub.s);
    if (await sync(true) || changed) refresh(true); // 스크립트 파일이나 감사 로그는 /api/state 가 그대로여도 바뀐다
    renderHealth();
  }
  const working = d => d.status === "running" || d.status === "cancelling";
  const busy = () => hub.s.deployments.some(working) || hub.s.hub.scanning || hub.s.hub.stopping || !!hub.scanAsked;

  // 지금 보이는 것이 따로 읽어야 하는 주소
  function wanted() {
    const p = state.panel, urls = { monitor: ["/api/alerts"], audit: ["/api/audit"], credentials: ["/api/credentials"], scripts: ["/api/scripts"] }[state.view]?.slice() ?? [];
    if (p?.mode === "cert" || p?.mode === "deploy") urls.push(`/api/versions/${p.id}`);
    if (p?.mode === "cert" && p.tab === "log" && runOf(p)) urls.push(`/api/deployments/${runOf(p)}`);
    if (p?.mode === "cert" && p.tab === "log" && p.raw) urls.push(rawURL(p));
    if (p?.mode === "target") urls.push(`/api/targets/${p.id}`);
    if (can() && (p?.mode === "script" || p?.mode === "target" && target(p.id)?.type === "script")) urls.push("/api/scripts");
    return urls;
  }
  let asked = 0;
  async function sync(force = false) {
    let dirty = false;
    const one = async url => {
      const n = ++asked, had = hub.data.get(url);
      let next;
      try { const text = await (await call(url)).text(); next = { n, text, json: url.startsWith("/api/") ? JSON.parse(text) : text }; }
      catch (e) { if (had?.json !== undefined && e.status !== 404 && e.status !== 403) return; next = { n, text: "", error: e.message }; }
      const cur = hub.data.get(url);
      if (cur && cur.n > n) return; // 나중에 물은 답이 먼저 왔다
      if (!cur || cur.text !== next.text || cur.error !== next.error) dirty = true;
      hub.data.set(url, next);
    };
    await Promise.all(wanted().filter(u => force || data(u) === undefined).map(one));
    // 버전을 읽고 나서야 어느 배포를 보일지 정해지는 때가 있다
    const more = wanted().filter(u => !hub.data.has(u));
    if (more.length) await Promise.all(more.map(one));
    return dirty;
  }
  const reread = () => sync(true).then(d => { if (d || hub.out) refresh(true); });

  let timer;
  const pause = () => hub.fails ? Math.min(15e3, 3e3 * hub.fails) : document.hidden ? (busy() ? 15e3 : 6e4) : busy() ? 1800 : 15e3;
  function schedule() { clearTimeout(timer); if (!hub.out) timer = setTimeout(tick, hub.s ? pause() : 3e3); }
  async function tick() { clearTimeout(timer); await load(); if (hub.s && !hub.on) start(); schedule(); }

  // 끝난 배포와 점검을 알린다
  function announce(was, s) {
    for (const old of was.deployments) {
      const d = s.deployments.find(x => x.id === old.id);
      if (!d || d.status === old.status || !working(old) || working(d)) continue;
      const p = state.panel, seen = p?.mode === "cert" && p.tab === "log" && runOf(p) === d.id;
      toast(`배포 #${d.id} ${d.status === "held" ? "승인 대기. 확인한 뒤 다음 단계를 진행하세요" : `${DEP[d.status][0]}. ${tallyText(d.tally)}`}`, { dot: DEP[d.status][1], run: seen ? null : d.id });
    }
    if (hub.scanAsked && !s.hub.scanning && Date.now() - hub.scanAsked > 1200) {
      hub.scanAsked = 0; toast(`점검이 끝났습니다. ${s.alerts_open ? `열린 알림 ${s.alerts_open}건` : "열린 알림이 없습니다"}`, { dot: s.alerts_open ? "failed" : "ok" });
    }
  }

  /* ---------- 뜻풀이 ---------- */
  // [문구, 신호]. 신호: ok, expiring(살펴볼 것), failed, running, 빈 값(중립)
  const DEP = { running: ["진행 중", "running"], cancelling: ["중단하는 중", "running"], held: ["승인 대기", "expiring"], success: ["성공", "ok"], failed: ["실패", "failed"], cancelled: ["중단됨", ""], interrupted: ["허브 종료로 멈춤", "expiring"] };
  const RES = { pending: ["대기", ""], running: ["진행 중", "running"], success: ["성공", "ok"], failed: ["실패", "failed"], skipped: ["건너뜀", ""] };
  const SRV = { match: ["일치", "ok"], old: ["이전 버전", "expiring"], mismatch: ["불일치", "failed"], error: ["접속 오류", "failed"], unknown: ["미점검", ""] };
  const VER = { running: ["배포 중", "running"], held: ["승인 대기", "expiring"], failed: ["배포 실패", "failed"], expired: ["만료됨", "failed"], expiring: ["만료 임박", "expiring"], ok: ["사용 중", "ok"], fresh: ["배포 전", ""], tested: ["시험 배포됨", ""], idle: ["쓰는 서버 없음", ""] };
  const ROLE = { admin: "관리자", operator: "운영자", viewer: "조회 전용" };
  const tallyText = t => [["success", "성공"], ["failed", "실패"], ["running", "진행"], ["pending", "대기"], ["skipped", "건너뜀"]].filter(([k]) => t[k]).map(([k, l]) => `${l} ${t[k]}`).join(", ") || "대상 없음";
  const total = t => Object.values(t).reduce((a, b) => a + b, 0);

  // 남은 날은 허브의 알림과 기존 화면이 세는 방법과 같다 (24시간 단위로 내림)
  const left = t => Math.floor((Date.parse(t) - now()) / DAY);
  const gone = t => Date.parse(t) <= now();
  const dday = t => gone(t) ? "만료" : left(t) === 0 ? "D-DAY" : `D-${left(t)}`;
  const heat = t => gone(t) ? "failed" : left(t) <= 30 ? "expiring" : "ok";

  const pool = () => hub.s.targets.filter(t => t.enabled);
  const serves = (t, v) => !t.error && t.fp === v.fp;
  const stale = v => pool().filter(t => !serves(t, v)); // 허브의 status.stale_targets 와 같은 판단
  const isBase = v => v.id === hub.s.latest_id;
  function verState(v) {
    const d = v.last, newest = hub.s.deployments[0];
    if (d && working(d)) return "running";
    if (d?.status === "held") return "held";
    if (d && ["failed", "interrupted"].includes(d.status) && (isBase(v) || newest?.id === d.id) && stale(v).length) return "failed";
    if (v.serving || isBase(v)) {
      if (gone(v.not_after)) return "expired";
      if (left(v.not_after) <= 30) return "expiring";
    }
    if (v.serving) return "ok";
    return !d ? "fresh" : d.status === "success" && hub.s.hub.simulate ? "tested" : "idle";
  }
  const running = () => hub.s.deployments.find(working);
  const label = v => `#${v.id} ${v.cn}`;

  /* ---------- 그리기 도구 ---------- */
  const EASE = "cubic-bezier(.16, 1, .3, 1)", still = matchMedia("(prefers-reduced-motion: reduce)");
  // 고른 알약을 제자리에 놓는다. 자리가 바뀌었으면 앞 자리에서 미끄러져 온다
  const thumbs = {};
  function placeThumbs(root) {
    for (const g of $$("[data-seg]", root)) {
      const on = $('[aria-pressed="true"], [aria-selected="true"]', g), t = $(".thumb", g), was = thumbs[g.dataset.seg];
      if (!on) continue;
      const box = on.getBoundingClientRect(), to = { transform: `translateX(${box.left - g.getBoundingClientRect().left}px)`, width: `${box.width}px` };
      Object.assign(t.style, to);
      if (was && was.transform !== to.transform && !still.matches) t.animate([was, to], { duration: 320, easing: EASE });
      thumbs[g.dataset.seg] = to;
    }
  }
  // 다시 그려도 포커스와 스크롤(data-scroll 이 같은 곳)이 그대로 남게 한다
  function paint(el, html) {
    const act = document.activeElement, k = el.contains(act) ? act.dataset.k : null, tops = new Map($$("[data-scroll]", el).map(s => [s.dataset.scroll, s.scrollTop]));
    el.innerHTML = html;
    for (const b of $$("[data-w]", el)) b.style.width = `${b.dataset.w}%`;
    placeThumbs(el);
    for (const s of $$("[data-scroll]", el)) if (tops.get(s.dataset.scroll)) s.scrollTop = tops.get(s.dataset.scroll);
    if (k) ($(`[data-k="${CSS.escape(k)}"]`, el) ?? el.closest("[tabindex]") ?? $("#view")).focus({ preventScroll: true }); // 그 단추가 사라졌으면 묶음에 둔다
  }
  let toastTimer;
  function toast(msg, { dot, run } = {}) {
    const t = $("#toast");
    t.innerHTML = `${dot ? `<span class="dot ${dot}"></span>` : ""}<span>${codeHTML(msg)}</span>${run ? `<button type="button" data-act="show-run" data-v="${run}">로그 보기</button>` : ""}`;
    t.classList.add("on"); $("#say").textContent = msg;
    // 가리키거나 포커스가 있는 동안은 닫지 않는다. 긴 문구와 실패는 읽을 시간을 더 준다
    const hide = () => { if (t.matches(":hover, :focus-within")) toastTimer = setTimeout(hide, 1000); else { t.classList.remove("on"); $("#say").textContent = ""; } };
    clearTimeout(toastTimer); toastTimer = setTimeout(hide, Math.min(12e3, (run || dot === "failed" ? 5200 : 2600) + Math.max(0, msg.length - 40) * 60));
  }
  function hl(text) {
    text = String(text ?? "");
    const q = lower(state.q.trim()), i = q ? lower(text).indexOf(q) : -1;
    return i < 0 ? esc(text) : `${esc(text.slice(0, i))}<mark>${esc(text.slice(i, i + q.length))}</mark>${esc(text.slice(i + q.length))}`;
  }
  const found = (...v) => { const q = lower(state.q.trim()); return !q || v.some(x => lower(x).includes(q)); };
  const seg = () => state.seg[state.view] ?? "all";
  const segs = (items, name) => `<div class="segs" role="group" aria-label="${name}" data-seg="${state.view}"><span class="thumb" aria-hidden="true"></span>${items.map(([v, text, n, dot]) => `<button type="button" class="seg" data-act="filter" data-v="${v}" data-k="filter:${v}" aria-pressed="${v === seg()}">${dot ? `<span class="dot ${dot}"></span>` : ""}${text}<span class="mono">${n}</span></button>`).join("")}</div>`;
  const badge = ([text, dot]) => `<span class="badge ${dot}"><span class="dot ${dot}"></span>${text}</span>`;
  const mini = ([text, dot]) => `<span class="mini ${dot}"><span class="dot ${dot}"></span>${text}</span>`;
  const dotCell = ([text, dot]) => `<td class="c-dot"><span class="dot ${dot}" title="${text}"></span><span class="sr">${text}</span></td>`;
  const copyBtn = (what, name) => `<button type="button" class="icon-btn" data-act="copy" data-v="${esc(what)}" data-k="copy:${esc(what)}" aria-label="${name} 복사" title="복사">${icon("copy", 14)}</button>`;
  const act = (name, v, ic, text) => `<button type="button" class="icon-btn" data-act="${name}" data-v="${esc(v)}" data-k="${name}:${esc(v)}" aria-label="${esc(text)}" title="${esc(text.split("|")[0])}">${icon(ic, 14)}</button>`;
  const split = h => esc(h).replace(/:/g, ":<wbr>");
  const note = (kind, html, more = "") => `<div class="notice ${kind}"><span class="dot ${kind}"></span><p>${html}</p>${more}</div>`;
  const none = (n, text, more = "") => `<tr><td colspan="${n}" class="wide"><div class="empty"><strong>${text}</strong>${state.q.trim() ? `검색어 <span class="mono">${esc(state.q.trim())}</span><br>` : ""}${more}</div></td></tr>`;
  const reset = '<button type="button" class="btn small" data-act="reset" data-k="reset">필터와 검색어 지우기</button>';
  const filtered = () => seg() !== "all" || state.q.trim();
  const waitRow = (n, url) => `<tr><td colspan="${n}" class="wide"><div class="empty">${esc(hub.data.get(url)?.error ?? "불러오는 중입니다")}</div></td></tr>`;
  const th = (text, cls = "") => `<th scope="col" class="${cls}">${text}</th>`;

  /* ---------- 사이드바와 헤더 ---------- */
  const NAV = {
    certs: ["인증서 인벤토리", "cert", () => hub.s.versions_total, "도메인, SAN, 시리얼, 지문"],
    deployments: ["배포 기록", "history", () => hub.s.deployments_total, "번호, 도메인, 시작한 사람"],
    targets: ["배포 대상", "server", () => hub.s.targets.length, "이름, 주소, 접속 계정"],
    scripts: ["배포 스크립트", "script", () => "", "파일 이름, 제목"],
    monitor: ["점검과 알림", "clock", () => hub.s.alerts_open || "", "대상, 알림 내용"],
    audit: ["감사 로그", "audit", () => "", "사용자, 작업, 내용"],
    credentials: ["접속 계정", "key", () => "", "이름, 계정"],
  };
  const views = () => Object.keys(NAV).filter(v => v === "credentials" ? isAdmin() : v !== "scripts" || can());
  function renderNav() {
    const name = NAV[state.view][0];
    paint($("#nav"), views().map(v => { const [text, ic, n] = NAV[v], count = n(); return `<li><a href="#${v}" data-k="nav:${v}" aria-label="${text}${v === "monitor" && count ? `, 열린 알림 ${count}건` : ""}" title="${text}"${state.view === v ? ' aria-current="page"' : ""}>${icon(ic)}<span>${text}</span><span class="n mono${v === "monitor" && count ? " hot" : ""}" aria-hidden="true">${count}</span></a></li>`; }).join(""));
    $("#crumb").innerHTML = `<span>${hub.s.hub.simulate ? "시험 모드" : "운영"}</span><span class="slash" aria-hidden="true">/</span><h1>${name}</h1>`;
    $("#q").placeholder = NAV[state.view][3]; $("#q").setAttribute("aria-label", `${name} 검색`);
    document.title = `${name} - certhub.knuh`;
  }
  function renderUser() {
    const { name, role } = hub.s.me;
    paint($("#user"), `<button type="button" class="env-btn" data-act="user-menu" data-k="user" aria-haspopup="menu" aria-expanded="false" aria-label="사용자: ${esc(name)}, ${ROLE[role] ?? esc(role)}" title="사용자 메뉴"><span class="mark" aria-hidden="true"></span><span class="who"><b>${esc(name)}</b><small>${ROLE[role] ?? esc(role)}</small></span>${icon("updown", 14)}</button>
      <div class="pop" id="user-pop" role="menu" aria-label="사용자 메뉴" hidden><a role="menuitem" href="/status">기존 화면 열기</a><button type="submit" role="menuitem" form="logout">로그아웃<small>모든 브라우저에서 함께 로그아웃됩니다</small></button></div>`);
  }
  function userMenu(open) {
    const m = $("#user-pop"); if (!m || m.hidden === !open) return;
    m.hidden = !open; $(".env-btn").setAttribute("aria-expanded", open);
    if (open) $("[role=menuitem]", m).focus();
  }
  function renderHealth() {
    const s = hub.s, [cls, text] = hub.out ? ["bad", "로그인 끝남"] : hub.fails > 1 || !s ? ["bad", "허브 응답 없음"] : s.hub.stopping ? ["warn", "허브 종료 중"] : s.hub.scanning ? ["", "점검 중"] : ["", "허브 정상"], t = hub.at ? hms(hub.at) : "-";
    $("#health").className = `health ${cls}`; $("#health-t").textContent = text; $("#beat").textContent = t;
    $("#health").title = `${text}, 마지막 확인 ${t}`;
  }
  // 화면 위의 알림 줄: 지금 손봐야 하는 것만
  function notices() {
    const s = hub.s, out = [];
    if (hub.out) out.push(note("failed", "로그인이 끝났습니다. 보이는 내용은 마지막으로 읽은 것입니다.", '<a class="btn small" href="/login" data-k="login">다시 로그인</a>'));
    else if (hub.fails > 1) out.push(note("failed", `허브가 응답하지 않습니다. <span class="mono">${hms(hub.at)}</span>에 읽은 내용이며, 다시 연결되면 저절로 바뀝니다.`));
    if (s.hub.stopping) out.push(note("expiring", `허브가 종료되는 중입니다. 새 배포와 점검을 시작할 수 없습니다.${s.hub.draining.length ? ` 배포 ${codeHTML(s.hub.draining.map(n => `#${n}`).join(", "))}은(는) 이미 시작한 대상만 마치고 멈춥니다.` : ""}`));
    for (const h of s.held) if (!(state.panel?.mode === "cert" && state.panel.tab === "log" && runOf(state.panel) === h.id)) out.push(note("expiring", `${codeHTML(`배포 #${h.id}`)}: ${h.done === null ? "" : `${h.done}단계까지 끝났습니다. `}다음 ${h.next}단계 ${h.count}대가 승인을 기다립니다.`, `<button type="button" class="btn small" data-act="show-run" data-v="${h.id}" data-k="held:${h.id}">확인하기</button>`));
    return out.length ? `<div class="notices" id="notices">${out.join("")}</div>` : "";
  }

  /* ---------- 인증서 인벤토리 ---------- */
  const inUse = v => v.serving > 0;
  const CERT_SEG = { all: () => true, used: inUse, soon: v => (inUse(v) || isBase(v)) && left(v.not_after) <= 30, failed: v => verState(v) === "failed" };
  const SORT = { id: v => v.id, cn: v => v.cn.replace(/^\*\./, ""), ca: v => v.issuer, key: v => v.key, exp: v => Date.parse(v.not_after), on: v => v.serving };
  const applied = v => pool().filter(t => serves(t, v)).length;
  function visible() {
    const get = SORT[state.sort.by], dir = state.sort.dir, bare = lower(state.q).replace(/[:\s]/g, "");
    return hub.s.versions.filter(CERT_SEG[seg()] ?? CERT_SEG.all)
      .filter(v => found(v.cn, ...v.sans, v.issuer, v.key, `#${v.id}`, v.uploaded_by) || (bare.length >= 4 && (flat(v.serial).includes(bare) || flat(v.fp).includes(bare))))
      .sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : a.id - b.id) * dir; });
  }
  function expCell(v, st) {
    const cls = st === "expired" ? "failed" : st === "expiring" || (st === "failed" && left(v.not_after) <= 30) ? heat(v.not_after) : "", days = left(v.not_after), all = Math.max(1, Math.round((Date.parse(v.not_after) - Date.parse(v.not_before)) / DAY));
    const pct = gone(v.not_after) ? 0 : Math.min(100, Math.max(2, days / all * 100));
    return `<td class="c-exp"><span class="exp mono"><span class="from">${ymd(v.not_before)}</span><span>${ymd(v.not_after)}</span><b class="${cls}">${dday(v.not_after)}</b></span><span class="life" aria-hidden="true"><i class="${cls}" data-w="${pct.toFixed(1)}"></i></span></td>`;
  }
  const san = v => v.sans.filter(s => s !== v.cn);
  function certRow(v) {
    const st = verState(v), sel = (state.panel?.mode === "cert" || state.panel?.mode === "deploy") && state.panel.id === v.id, more = san(v), q = lower(state.q.trim());
    const hit = q && !lower(v.cn).includes(q) ? v.sans.find(s => lower(s).includes(q)) : null, n = pool().length, on = applied(v);
    return `<tr data-open="cert:${v.id}" class="${sel ? "is-sel" : ""}">
      ${dotCell(VER[st])}
      <td class="w-id mono">#${v.id}</td>
      <td><div class="cn"><button type="button" class="cn-btn" data-act="open" data-k="open:cert:${v.id}" title="${esc(v.cn)}" aria-expanded="${sel}" aria-controls="panel">${hl(v.cn)}</button>${more.length ? `<span class="pill" title="${esc(more.join("\n"))}">+${more.length} SAN</span>` : ""}${isBase(v) ? '<span class="base" title="가장 최근에 올린 인증서. 서버 상태를 이 인증서와 비교합니다">기준</span>' : ""}${hit ? `<span class="hit mono">${hl(hit)}</span>` : ""}</div></td>
      <td class="c-ca"><span class="cut" title="${esc(v.issuer)}">${hl(v.issuer)}</span></td>
      <td class="c-key mono">${esc(v.key)}</td>
      ${expCell(v, st)}
      <td class="c-on mono" title="배포 대상 ${n}대 중 ${on}대가 마지막 점검에서 이 인증서를 제공했습니다">${on ? `${on}<span class="muted">/${n}</span>` : '<span class="muted">-</span>'}</td>
      <td class="c-act"><div class="acts">${can() ? act("deploy", v.id, "deploy", `${label(v)} 배포`) : ""}${act("view", `cert:${v.id}`, "panel", `${label(v)} 상세 보기`)}${act("copy", `cn:${v.id}`, "copy", `${v.cn} 도메인 복사`)}</div></td>
    </tr>`;
  }
  function sortTh(key, text, cls = "") {
    const on = state.sort.by === key;
    return `<th scope="col" class="${cls}"${on ? ` aria-sort="${state.sort.dir > 0 ? "ascending" : "descending"}"` : ""}><button type="button" data-act="sort" data-v="${key}" data-k="sort:${key}">${text}${on ? icon(state.sort.dir > 0 ? "up" : "down", 11) : ""}</button></th>`;
  }
  function certsView() {
    const s = hub.s, list = visible(), base = version(s.latest_id), n = k => s.versions.filter(CERT_SEG[k]).length;
    const summary = !base ? "" : !pool().length ? '배포 대상이 없습니다' : `기준 <span class="mono">#${base.id}</span>, 배포 대상 ${pool().length}대 중 ${applied(base)}대 적용`;
    const empty = s.versions.length ? none(8, "조건에 맞는 인증서가 없습니다", reset) : none(8, "올린 인증서가 없습니다", can() ? `인증서와 개인키를 올리면 검증한 뒤 여기에 보입니다<br><button type="button" class="btn small" data-act="upload" data-k="upload-first">새 인증서 업로드</button>` : "운영자가 인증서를 올리면 여기에 보입니다");
    return `<div class="tools">${segs([["all", "전체", s.versions.length], ["used", "사용 중", n("used"), "ok"], ["soon", "30일 이내 만료", n("soon"), "expiring"], ["failed", "배포 실패", n("failed"), "failed"]], "상태로 거르기")}<p class="note">${summary}</p></div>
      <div class="card scroll" data-scroll="certs"><table><thead><tr>${th('<span class="sr">상태</span>', "c-dot")}${sortTh("id", "버전", "w-id")}${sortTh("cn", "도메인")}${sortTh("ca", "발급기관", "c-ca")}${sortTh("key", "키 타입", "c-key")}${sortTh("exp", "유효기간", "c-exp")}${sortTh("on", "적용 서버", "c-on")}${th('<span class="sr">빠른 실행</span>', "c-act")}</tr></thead>
      <tbody>${list.map(certRow).join("") || empty}</tbody></table></div>
      <p class="foot">${list.length === s.versions.length ? `인증서 ${list.length}개` : `${s.versions.length}개 중 ${list.length}개`}${s.versions_total > s.versions.length ? `. 최근 ${s.versions.length}개만 보입니다. <a href="/certs">전체 ${s.versions_total}개는 기존 화면</a>` : ""}</p>`;
  }

  /* ---------- 배포 기록 ---------- */
  const DEP_SEG = { all: () => true, live: d => working(d) || d.status === "held", ok: d => d.status === "success", failed: d => ["failed", "interrupted"].includes(d.status) };
  const deployments = () => [...hub.deps.values()].sort((a, b) => b.id - a.id);
  function tallyCell(t) {
    const part = ([k, text]) => t[k] ? `<span${k === "failed" ? ' class="bad"' : k === "success" ? "" : ' class="muted"'}>${text} <span class="mono">${t[k]}</span></span>` : "";
    return `<span class="tally">${[["success", "성공"], ["failed", "실패"], ["running", "진행"], ["pending", "대기"], ["skipped", "건너뜀"]].map(part).join("")}</span>`;
  }
  function deploymentsView() {
    const all = deployments(), n = k => all.filter(DEP_SEG[k]).length, p = state.panel, cur = p?.mode === "cert" && p.tab === "log" ? runOf(p) : null;
    const list = all.filter(DEP_SEG[seg()] ?? DEP_SEG.all).filter(d => found(`#${d.id}`, `#${d.version_id}`, version(d.version_id)?.cn, d.started_by, d.scope, DEP[d.status]?.[0]));
    const row = d => { const v = version(d.version_id), end = d.finished_at ? took(d.started_at, d.finished_at) : ""; return `<tr data-open="run:${d.id}"${cur === d.id ? ' class="is-sel"' : ""}>
      <td class="w-id mono"><button type="button" class="cn-btn" data-act="open" data-k="open:run:${d.id}" aria-label="배포 #${d.id} 로그 열기">#${d.id}</button></td>
      <td class="w-state">${badge(DEP[d.status] ?? [esc(d.status), ""])}</td>
      <td><div class="cn"><span class="mono muted">#${d.version_id}</span><span class="cn-btn cut">${hl(v?.cn ?? "")}</span></div></td>
      <td class="w-note"><span class="cut">${codeHTML(d.scope)}</span></td>
      <td class="w-tally">${tallyCell(d.tally)}</td>
      <td class="w-actor mono"><span class="cut">${hl(d.started_by)}</span></td>
      <td class="w-when mono">${when(d.started_at)}</td>
      <td class="w-took num">${end}</td></tr>`; };
    return `<div class="tools">${segs([["all", "전체", all.length], ["live", "진행 중", n("live"), "running"], ["ok", "성공", n("ok"), "ok"], ["failed", "실패", n("failed"), "failed"]], "결과로 거르기").replace('<span class="dot running"></span>', "")}<p class="note">행을 누르면 진행 기록과 대상별 로그가 열립니다</p></div>
      <div class="card scroll" data-scroll="deps"><table><thead><tr>${th("배포", "w-id")}${th("결과", "w-state")}${th("인증서")}${th("범위", "w-note")}${th("대상", "w-tally")}${th("시작한 사람", "w-actor")}${th("시작", "w-when")}${th("걸린 시간", "w-took num")}</tr></thead>
      <tbody>${list.map(row).join("") || (all.length ? none(8, "조건에 맞는 배포가 없습니다", reset) : none(8, "아직 배포한 적이 없습니다"))}</tbody></table></div>
      <p class="foot">${all.length < hub.s.deployments_total ? `최근 ${all.length}건 / 전체 ${hub.s.deployments_total}건 <button type="button" class="btn small" data-act="more" data-k="more">더 보기</button>` : `배포 ${all.length}건`}</p>`;
  }

  /* ---------- 배포 대상 ---------- */
  const BAD = ["mismatch", "error"];
  const TARGET_SEG = { all: () => true, match: t => t.state === "match", old: t => t.state === "old", bad: t => BAD.includes(t.state), unknown: t => t.state === "unknown" };
  const served = t => !t.fp ? '<span class="muted">-</span>' : t.version ? `<span class="mono">#${t.version}</span>` : "모르는 인증서";
  const command = t => t.type === "iis" ? `IIS 사이트 ${t.params.iis_site ?? "-"}` : (t.type === "script" ? t.params.script : t.params.cert_test_cmd) ?? "-";
  const via = t => t.type === "iis" ? "WinRM" : t.type === "script" ? "SSH, 스크립트" : `SSH, reload ${esc(t.params.cert_service ?? "-")}`;
  function targetRow(t) {
    const sel = state.panel?.mode?.startsWith("target") && state.panel.id === t.id;
    return `<tr data-open="target:${t.id}" class="${sel ? "is-sel" : ""}${t.enabled ? "" : " off"}">
      <td class="w-on">${can() ? `<button type="button" class="switch" role="switch" data-act="enabled" data-v="${t.id}" data-k="enabled:${t.id}" aria-checked="${t.enabled}" aria-label="${esc(t.name)} 배포에 포함" title="${t.enabled ? "배포에 포함" : "배포에서 제외"}"></button>` : `<span class="muted">${t.enabled ? "포함" : "제외"}</span>`}</td>
      <td><span class="two"><button type="button" class="cn-btn" data-act="open" data-k="open:target:${t.id}" title="${esc(t.name)}" aria-expanded="${!!sel}" aria-controls="panel">${hl(t.name)}</button><span class="mono muted cut">${hl(`${t.host}:${t.port}`)}</span></span></td>
      <td class="w-type"><span class="two"><span>${esc(TYPE[t.type] ?? t.type)}</span><span class="muted">${esc(t.stage)}단계</span></span></td>
      <td class="w-state">${t.problems.length ? badge(["규칙 위반", "failed"]) : badge(SRV[t.state])}</td>
      <td class="w-cert">${t.fp ? `<span class="two"><span>${served(t)}</span><span class="mono ${heat(t.not_after) === "ok" ? "muted" : heat(t.not_after) === "failed" ? "bad" : "warn"}">${t.not_after ? dday(t.not_after) : ""}</span></span>` : '<span class="muted">-</span>'}</td>
      <td class="w-cmd"><span class="two"><span class="cut mono" title="${esc(command(t))}">${esc(command(t))}</span><span class="muted cut">${via(t)}</span></span></td>
      <td class="w-when mono">${t.checked_at ? when(t.checked_at) : '<span class="muted">-</span>'}</td>
      <td class="c-edit"><div class="acts">${can() ? act("edit-target", t.id, "edit", `${t.name} 수정`) : ""}${act("view", `target:${t.id}`, "panel", `${t.name} 상세 보기`)}</div></td></tr>`;
  }
  function targetsView() {
    const all = hub.s.targets, n = k => all.filter(TARGET_SEG[k]).length;
    const list = all.filter(TARGET_SEG[seg()] ?? TARGET_SEG.all).filter(t => found(t.name, `${t.host}:${t.port}`, t.type, t.credential, command(t), SRV[t.state][0]));
    const add = can() ? '<button type="button" class="btn small" data-act="add-target" data-k="add-first">대상 추가</button>' : "";
    return `<div class="tools">${segs([["all", "전체", all.length], ["match", "일치", n("match"), "ok"], ["old", "이전 버전", n("old"), "expiring"], ["bad", "확인 필요", n("bad"), "failed"], ["unknown", "미점검", n("unknown")]], "상태로 거르기")}${can() ? `<div class="line"><button type="button" class="btn" data-act="csv" data-k="csv">CSV 가져오기</button><button type="button" class="btn" data-act="add-target" data-k="add-target">${icon("plus", 14)}대상 추가</button></div>` : ""}</div>
      <div class="card scroll" data-scroll="targets"><table><thead><tr>${th("배포", "w-on")}${th("대상")}${th("유형", "w-type")}${th("상태", "w-state")}${th("제공 인증서", "w-cert")}${th("배포 방법", "w-cmd")}${th("마지막 점검", "w-when")}${th('<span class="sr">빠른 실행</span>', "c-edit")}</tr></thead>
      <tbody>${list.map(targetRow).join("") || (all.length ? none(8, "조건에 맞는 대상이 없습니다", reset) : none(8, "등록한 배포 대상이 없습니다", add))}</tbody></table></div>
      <p class="foot">${list.length === all.length ? `대상 ${all.length}대` : `${all.length}대 중 ${list.length}대`}, 배포에 포함 ${pool().length}대. 상태는 마지막 점검 결과를 기준 인증서와 비교한 것입니다</p>`;
  }

  /* ---------- 점검과 알림 ---------- */
  function monitorView() {
    const s = hub.s, a = data("/api/alerts"), rows = a?.rows ?? [], F = { all: () => true, open: r => !r.resolved_at, closed: r => r.resolved_at }, cur = state.seg.monitor ?? "open";
    state.seg.monitor = cur;
    const list = rows.filter(F[cur] ?? F.all).filter(r => found(r.label, r.subject, r.message));
    const scan = s.hub.scanning || hub.scanAsked, off = s.hub.stopping ? ' disabled title="허브가 종료되는 중입니다"' : scan ? ' aria-disabled="true"' : "";
    const facts = a ? [
      ["자동 점검", s.hub.scan_interval > 0 ? every(s.hub.scan_interval) : '<span class="warn">꺼짐</span>'],
      ["만료 알림", `만료 ${a.thresholds.join(", ")}일 전, 만료됐을 때`],
      ["승인 대기 알림", a.hold_hours > 0 ? `${a.hold_hours}시간 넘게 기다리면` : "꺼짐"],
      ["알림 경로", a.channels.length ? a.channels.map(codeHTML).join("<br>") : '<span class="warn">없음. 이 화면에만 보입니다</span>'],
    ] : [];
    const sent = r => a.channels.length ? r.sent.map(c => `<span class="${c.at ? "muted" : c.error ? "bad" : "muted"}" title="${esc(c.error ?? "")}">${esc(c.channel)} ${c.at ? `<span class="mono">${hm(c.at)}</span>` : c.error ? "실패" : "대기"}</span>`).join("") : '<span class="muted">-</span>';
    const row = r => `<tr${r.target_id ? ` data-open="target:${r.target_id}"` : ""}>
      <td class="w-kind">${mini([esc(r.label), r.resolved_at ? "" : "failed"])}</td>
      <td class="w-subj">${r.target_id ? `<button type="button" class="cn-btn cut" data-act="open" data-k="open:alert:${r.id}">${hl(r.subject)}</button>` : `<span class="cut">${hl(r.subject)}</span>`}</td>
      <td><span class="cut" title="${esc(r.message)}">${codeHTML(r.message)}</span></td>
      <td class="w-when mono">${when(r.first_seen)}</td>
      <td class="w-when mono">${r.resolved_at ? when(r.resolved_at) : '<span class="muted">-</span>'}</td>
      <td class="w-sent"><span class="tally">${sent(r)}</span></td></tr>`;
    return `<div class="tools">${segs([["open", "열린 알림", rows.filter(F.open).length, "failed"], ["closed", "해소됨", rows.filter(F.closed).length], ["all", "전체", rows.length]], "알림 거르기")}<div class="line">${isAdmin() ? `<button type="button" class="btn" data-act="alert-test" data-k="alert-test"${a?.channels.length ? "" : ' disabled title="설정한 알림 경로가 없습니다"'}>시험 알림 보내기</button>` : ""}${can() ? `<button type="button" class="btn" data-act="scan" data-k="scan"${off}><svg class="i${scan ? " spin" : ""}" width="14" height="14" aria-hidden="true"><use href="#i-refresh"/></svg>${scan ? "점검 중" : "지금 점검"}</button>` : ""}</div></div>
      ${facts.length ? `<dl class="facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>` : ""}
      ${(a?.warnings ?? []).map(w => note("expiring", codeHTML(w))).join("")}
      <div class="card scroll" data-scroll="alerts"><table><thead><tr>${th("종류", "w-kind")}${th("대상", "w-subj")}${th("내용")}${th("처음 발견", "w-when")}${th("해소", "w-when")}${th("발송", "w-sent")}</tr></thead>
      <tbody>${!a ? waitRow(6, "/api/alerts") : list.map(row).join("") || (rows.length && (cur !== "open" || state.q.trim()) ? none(6, "조건에 맞는 알림이 없습니다", reset) : none(6, "열린 알림이 없습니다"))}</tbody></table></div>
      <p class="foot">${a && a.total > rows.length ? `최근 ${rows.length}건 / 전체 ${a.total}건. ` : ""}점검 주기와 알림 경로는 허브 서버의 .env에서 바꿉니다</p>`;
  }

  /* ---------- 감사 로그 ---------- */
  const ACTION = {
    "login.ok": "로그인", "login.fail": "로그인 실패", logout: "로그아웃", "cert.upload": "인증서 업로드",
    "deploy.start": "배포 시작", "deploy.retry": "다시 배포", "deploy.continue": "다음 단계 진행", "deploy.hold": "승인 대기", "deploy.cancel": "배포 중단", "deploy.finish": "배포 끝",
    "target.save": "대상 저장", "target.enable": "배포에 포함", "target.disable": "배포에서 제외", "target.delete": "대상 삭제", "target.import": "대상 CSV 가져오기", "targets.dir-limit-off": "경로 제한 경고",
    "credential.add": "접속 계정 추가", "credential.update": "접속 계정 수정", "credential.delete": "접속 계정 삭제",
    "scan.start": "점검 시작", "monitor.cycle": "자동 점검", "monitor.error": "자동 점검 오류", "alert.test": "시험 알림", "hub.shutdown": "허브 종료",
    "key.accept": "키 확정", "key.partial": "키 일부 확인", "user.create": "사용자 추가", "user.disable": "사용자 중지", "user.enable": "사용자 재개", "user.logout": "사용자 로그아웃", "user.set-password": "암호 변경", "user.set-role": "역할 변경",
  };
  // 배포가 끝난 기록의 상태는 영문으로 남는다 ("배포 #3: success")
  const finished = e => e.action === "deploy.finish" ? e.detail.match(/^(배포 #\d+: )(\w+)$/) : null;
  const auditBad = e => ["login.fail", "monitor.error"].includes(e.action) || (e.action === "deploy.finish" && /: (failed|interrupted)$/.test(e.detail));
  const auditText = e => { const m = finished(e); return m && DEP[m[2]] ? m[1] + DEP[m[2]][0] : e.detail; };
  function auditView() {
    const a = data("/api/audit"), rows = a?.rows ?? [], n = k => rows.filter(F[k]).length;
    const F = { all: () => true, deploy: e => /^deploy\./.test(e.action), change: e => /^(cert|target|targets|credential|user|key)\./.test(e.action), login: e => /^log(in|out)/.test(e.action), failed: auditBad };
    const list = rows.filter(F[seg()] ?? F.all).filter(e => found(e.user, e.action, ACTION[e.action], auditText(e)));
    const row = e => { const m = e.detail.match(/^배포 #(\d+)/), v = e.action === "cert.upload" && e.detail.match(/^버전 #(\d+)/), open = m && e.action.startsWith("deploy.") ? `run:${m[1]}` : v ? `cert:${v[1]}` : ""; return `<tr${open ? ` data-open="${open}"` : ""}>
      <td class="w-when mono" title="${ymd(e.at)} ${hms(e.at)}">${when(e.at)}</td><td class="w-actor mono"><span class="cut">${hl(e.user)}</span></td>
      <td class="w-what">${open ? `<button type="button" class="link" data-act="open" data-k="open:audit:${e.id}">${esc(ACTION[e.action] ?? e.action)}</button>` : `<span class="cut${auditBad(e) ? " bad" : ""}">${esc(ACTION[e.action] ?? e.action)}</span>`}</td>
      <td><span class="cut" title="${esc(e.detail)}">${codeHTML(auditText(e)) || '<span class="muted">-</span>'}</span></td></tr>`; };
    return `<div class="tools">${segs([["all", "전체", n("all")], ["deploy", "배포", n("deploy")], ["change", "설정 변경", n("change")], ["login", "로그인", n("login")], ["failed", "실패", n("failed"), "failed"]], "작업으로 거르기")}<p class="note">배포와 업로드 행을 누르면 상세가 열립니다</p></div>
      <div class="card scroll" data-scroll="audit"><table><thead><tr>${th("시각", "w-when")}${th("사용자", "w-actor")}${th("작업", "w-what")}${th("내용")}</tr></thead>
      <tbody>${!a ? waitRow(4, "/api/audit") : list.map(row).join("") || none(4, "조건에 맞는 기록이 없습니다", filtered() ? reset : "")}</tbody></table></div>
      <p class="foot">${a && rows.length >= a.max ? `최근 ${a.max}건만 보입니다` : `기록 ${rows.length}건`}</p>`;
  }

  /* ---------- 접속 계정 ---------- */
  const KIND = { ssh: "SSH (Linux)", winrm: "WinRM (Windows)", script: "스크립트 암호" };
  const SECRET_HINT = { ssh: "SSH는 sudo 암호입니다. 암호 없는 sudo면 비워 두세요", winrm: "WinRM은 암호가 꼭 필요합니다", script: "키스토어 암호처럼 배포 스크립트에 넘길 암호입니다. 대상에서 이 이름을 고릅니다" };
  function credentialsView() {
    const a = data("/api/credentials"), rows = a?.rows ?? [], list = rows.filter(c => found(c.name, c.username, c.kind));
    const row = c => `<tr data-open="cred:${c.id}" class="${state.panel?.mode === "cred" && state.panel.id === c.id ? "is-sel" : ""}"><td><button type="button" class="cn-btn cut" data-act="open" data-k="open:cred:${c.id}">${hl(c.name)}</button></td><td class="w-kind">${KIND[c.kind] ?? esc(c.kind)}</td><td class="mono"><span class="cut mono">${c.username ? hl(c.username) : "-"}</span></td><td class="w-date">${c.has_secret ? "저장됨" : '<span class="muted">없음</span>'}</td><td class="w-date num mono">${c.used}대</td><td class="c-edit"><div class="acts">${act("view", `cred:${c.id}`, "edit", `${c.name} 고치기`)}</div></td></tr>`;
    return `<div class="tools"><p class="note">대상 서버에 접속하는 계정과 배포 스크립트에 넘기는 암호입니다. 암호는 암호화해 저장하고 다시 보여 주지 않습니다</p><button type="button" class="btn" data-act="add-cred" data-k="add-cred">${icon("plus", 14)}접속 계정 추가</button></div>
      <div class="card scroll" data-scroll="creds"><table><thead><tr>${th("이름")}${th("종류", "w-kind")}${th("계정")}${th("암호", "w-date")}${th("쓰는 대상", "w-date num")}${th('<span class="sr">빠른 실행</span>', "c-edit")}</tr></thead>
      <tbody>${!a ? waitRow(6, "/api/credentials") : list.map(row).join("") || none(6, rows.length ? "조건에 맞는 접속 계정이 없습니다" : "등록한 접속 계정이 없습니다", rows.length ? reset : "")}</tbody></table></div>`;
  }

  /* ---------- 배포 스크립트 ---------- */
  // 허브 서버의 scripts 폴더에 있는 파일. 화면에서는 보기만 한다: 대상 서버에서 root 로 돌기 때문이다
  const script = name => data("/api/scripts")?.rows.find(s => s.name === name);
  const usable = s => s.problem ? ["쓸 수 없음", "failed"] : ["사용 가능", "ok"];
  function scriptsView() {
    const a = data("/api/scripts"), rows = a?.rows ?? [], list = rows.filter(s => found(s.name, s.title, ...s.params.map(p => p.label)));
    const row = s => `<tr data-open="script:${esc(s.name)}" class="${state.panel?.mode === "script" && state.panel.id === s.name ? "is-sel" : ""}">
      <td><span class="two"><button type="button" class="cn-btn sans" data-act="open" data-k="open:script:${esc(s.name)}" title="${esc(s.title)}" aria-controls="panel">${hl(s.title)}</button><span class="mono muted cut">${hl(s.name)}</span></span></td>
      <td class="w-state">${badge(usable(s))}</td>
      <td class="w-cmd"><span class="cut" title="${esc(s.params.map(p => p.label).join(", "))}">${s.params.length ? esc(s.params.map(p => p.label).join(", ")) : '<span class="muted">없음</span>'}</span></td>
      <td class="w-date num mono">${s.used}대</td>
      <td class="w-when mono">${s.modified ? when(s.modified) : "-"}</td>
      <td class="c-edit"><div class="acts">${act("view", `script:${s.name}`, "panel", `${s.title} 내용 보기`)}</div></td></tr>`;
    const help = '허브 서버의 <span class="mono">scripts</span> 폴더에 .sh 파일을 넣으면 여기에 보입니다. 쓰는 법은 그 폴더의 README.md에 있습니다';
    return `${a?.problem ? `<div class="notices">${note("failed", esc(a.problem))}</div>` : ""}${a?.missing.length ? `<div class="notices">${note("failed", `대상이 쓰는 스크립트가 폴더에 없습니다: <span class="mono">${a.missing.map(esc).join(", ")}</span>. 파일을 다시 넣거나 대상을 고칠 때까지 그 대상이 들어간 배포는 시작되지 않습니다.`)}</div>` : ""}
      <div class="tools"><p class="note">nginx, Apache, IIS는 스크립트가 필요 없습니다. Tomcat처럼 방식이 다른 Linux 서버에만 씁니다</p></div>
      <div class="card scroll" data-scroll="scripts"><table><thead><tr>${th("스크립트")}${th("상태", "w-state")}${th("넣을 값", "w-cmd")}${th("쓰는 대상", "w-date num")}${th("고친 시각", "w-when")}${th('<span class="sr">빠른 실행</span>', "c-edit")}</tr></thead>
      <tbody>${!a ? waitRow(6, "/api/scripts") : list.map(row).join("") || (rows.length ? none(6, "조건에 맞는 스크립트가 없습니다", reset) : a.problem ? none(6, "스크립트 폴더를 읽을 수 없습니다") : none(6, "스크립트가 없습니다", help))}</tbody></table></div>
      <p class="foot">${rows.length ? `<span>${help}</span>` : ""}</p>`;
  }

  const VIEWS = { certs: certsView, deployments: deploymentsView, targets: targetsView, scripts: scriptsView, monitor: monitorView, audit: auditView, credentials: credentialsView };
  function renderView() {
    const v = $("#view"), top = v.scrollTop;
    paint(v, notices() + VIEWS[state.view]()); v.scrollTop = top;
    const n = $(".foot", v)?.textContent ?? ""; if ($("#count").textContent !== n) $("#count").textContent = n; // 화면 읽기 프로그램용
  }

  /* ---------- 상세 패널: 인증서 ---------- */
  const runOf = p => p.run ?? data(`/api/versions/${p.id}`)?.deployments[0]?.id ?? version(p.id)?.last?.id ?? null;
  const rawURL = p => `/deployments/${runOf(p)}/log/${p.raw}`;
  const closeBtn = name => `<button type="button" class="icon-btn" data-act="close" data-k="close" aria-label="${name} 닫기" title="닫기 (Esc)">${icon("x", 15)}</button>`;
  const tabs = (items, cur) => `<div class="p-tabs"><div class="segs n${items.length}" role="tablist" aria-label="상세 정보" data-seg="tabs"><span class="thumb" aria-hidden="true"></span>${items.map(([v, l]) => `<button type="button" class="seg" role="tab" id="tab-${v}" data-act="tab" data-v="${v}" data-k="tab:${v}" aria-selected="${cur === v}" aria-controls="p-body" tabindex="${cur === v ? 0 : -1}">${l}</button>`).join("")}</div></div>`;
  const TABS = { cert: [["info", "개요"], ["chain", "인증서 체인"], ["log", "배포 로그"]], target: [["info", "개요"], ["log", "배포 이력"]] };
  const waiting = url => `<p class="empty">${esc(hub.data.get(url)?.error ?? "불러오는 중입니다")}</p>`;
  const srvItem = (t, st) => `<li><button type="button" data-act="go-target" data-v="${t.id}" data-k="srv:${t.id}"><span class="dot ${st[1]}"></span><span class="mono nm2">${hl(t.name)}</span><span class="svc">${st[0]}</span><span class="ip mono">${esc(t.host)}:${t.port}</span><span class="via">${esc(t.type)}, ${esc(t.stage)}단계</span></button></li>`;

  function infoTab(v, d) {
    const leaf = d?.chain[0], on = hub.s.targets.filter(t => serves(t, v)), off = isBase(v) || on.length ? stale(v) : [];
    return `${v.warnings.length ? `<section class="sec"><h3>업로드 경고 <span class="mono">${v.warnings.length}건</span></h3>${v.warnings.map(w => note("expiring", codeHTML(w))).join("")}</section>` : ""}
      ${d?.uncovered.length ? `<section class="sec">${note("expiring", `배포 대상 ${d.uncovered.length}대의 이름이 이 인증서에 없습니다. 이 대상이 들어간 배포는 시작되지 않습니다.<br><span class="mono">${d.uncovered.map(i => esc(target(i)?.name ?? `#${i}`)).join("<br>")}</span>`)}</section>` : ""}
      <section class="sec"><h3>Subject</h3><dl class="kv">
        <dt>DN</dt><dd class="mono">${esc(leaf?.subject ?? `CN=${v.cn}`)}</dd>
        <dt>발급기관</dt><dd>${esc(v.issuer)}</dd>
        <dt>유효기간</dt><dd class="mono">${ymd(v.not_before)} ~ ${ymd(v.not_after)}</dd>
        <dt>키 / 서명</dt><dd class="mono">${esc(v.key)}${leaf ? ` / ${esc(leaf.signature)}` : ""}</dd>
        <dt>업로드</dt><dd><span class="mono">${when(v.uploaded_at)}</span> ${esc(v.uploaded_by)}</dd></dl></section>
      <section class="sec"><h3>SAN <span class="mono">${v.sans.length}개</span></h3>${v.sans.length ? `<ul class="san-list">${v.sans.map(s => `<li>${hl(s)}</li>`).join("")}</ul>` : '<p class="muted">SAN이 없습니다</p>'}</section>
      <section class="sec"><h3>SHA-256 Fingerprint${copyBtn(`fp:${v.id}`, "지문")}</h3><p class="hex">${split(v.fp)}</p></section>
      ${d ? `<section class="sec"><h3>Windows 지문 (SHA-1)${copyBtn(`sha1:${v.id}`, "Windows 지문")}</h3><p class="hex">${esc(d.thumb_sha1)}</p></section>` : ""}
      ${v.serial ? `<section class="sec"><h3>시리얼 번호${copyBtn(`serial:${v.id}`, "시리얼 번호")}</h3><p class="hex">${split(v.serial)}</p></section>` : ""}
      <section class="sec"><h3>적용된 서버 <span class="mono">${on.length}대</span></h3>${on.length ? `<ul class="srv">${on.map(t => srvItem(t, t.enabled ? ["적용됨", "ok"] : ["배포 제외", "ok"])).join("")}</ul>` : `<p class="muted">${hub.s.hub.simulate ? "시험 모드라 서버의 인증서가 바뀌지 않습니다" : "마지막 점검에서 이 인증서를 제공한 서버가 없습니다"}</p>`}</section>
      ${off.length ? `<section class="sec"><h3>적용되지 않은 배포 대상 <span class="mono">${off.length}대</span></h3><ul class="srv">${off.map(t => srvItem(t, t.state === "old" || t.state === "match" ? [`#${t.version} 제공`, "expiring"] : t.state === "mismatch" ? ["모르는 인증서", "failed"] : SRV[t.state])).join("")}</ul></section>` : ""}`;
  }
  function chainTab(d) {
    if (!d.chain.length) return '<p class="empty">저장된 인증서를 읽을 수 없습니다</p>';
    const all = [...d.chain].reverse(), top = all[0];
    const node = (c, i) => { const leaf = i === all.length - 1; return `<li><p class="lvl">${leaf ? "Leaf" : c.root ? "Root" : "Intermediate"}</p><p class="nm"><span${leaf ? ' class="mono"' : ""}>${esc(c.name)}</span><span class="hash" title="SHA-256 ${esc(c.fp)}">${flat(c.fp.slice(0, 11))}</span></p><p class="meta"><span class="mono">${esc(c.key)}</span>, <span class="mono">${ymd(c.not_after)}</span> 만료</p></li>`; };
    // 서버는 루트를 보내지 않는 것이 보통이다. 없는 루트를 지어내지 않고 이름만 알린다
    return `<ol class="chain">${top.root ? "" : `<li class="absent"><p class="lvl">Root</p><p class="nm"><span>${esc(top.issuer)}</span></p><p class="meta">올린 파일에 없습니다. PC와 서버가 이미 믿는 CA여야 합니다</p></li>`}${all.map(node).join("")}</ol>`;
  }

  /* 배포 로그: 허브가 남긴 결과 줄로 시간순 기록을 만든다. 지어낸 문장은 없다 */
  const LV = { info: "INFO", ok: "OK", warn: "WARN", err: "ERR" };
  function timeline(d) {
    const out = [], add = (at, lv, m) => at && out.push({ at: Date.parse(at), lv, m }), n = d.results.length, short = fp => fp ? flat(fp.slice(0, 11)) : null;
    add(d.started_at, "info", `배포 #${d.id} 시작. 인증서 #${d.version_id}, ${/\d+대$/.test(d.scope) ? d.scope : `${d.scope} ${n}대`}, ${d.started_by}`);
    for (const r of d.results) {
      if (r.status === "skipped") continue;
      add(r.started_at, "info", `${r.name} 시작 (${r.stage}단계)`);
      if (r.status === "success") add(r.finished_at, "ok", `${r.name} ${r.fp_after ? `새 인증서 확인 sha256=${short(r.fp_after)}` : "성공 (시험 모드, 접속하지 않음)"}`);
      if (r.status === "failed") add(r.finished_at, "err", `${r.name} 실패. ${r.fp_after ? `지금 제공 sha256=${short(r.fp_after)}` : "제공 인증서를 확인하지 못함"}`);
    }
    const last = Math.max(...out.map(l => l.at)), skipped = d.results.filter(r => r.status === "skipped"), end = d.finished_at ?? new Date(last).toISOString();
    for (const st of [...new Set(skipped.map(r => r.stage))]) add(end, "warn", `${st}단계 ${skipped.filter(r => r.stage === st).length}대 건너뜀`);
    if (d.hold) add(d.hold.since ?? end, "warn", d.message ?? "승인 대기");
    else if (d.message) add(end, d.status === "failed" ? "err" : "warn", d.message);
    if (d.finished_at) add(d.finished_at, { success: "ok", failed: "err" }[d.status] ?? "warn", `끝. ${DEP[d.status]?.[0] ?? d.status}, ${tallyText(d.tally)}, ${took(d.started_at, d.finished_at)}`);
    return out.map((l, i) => ({ ...l, i })).sort((a, b) => a.at - b.at || a.i - b.i);
  }
  const TOKEN = /([\w.-]+)=("[^"]*"|\S+)|("[^"]*")|(\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|#\d+|\b\d+(?=대|단계|초|분))/g;
  function code(m) {
    let out = "", i = 0;
    for (const t of m.matchAll(TOKEN)) {
      out += esc(m.slice(i, t.index)); i = t.index + t[0].length;
      out += t[1] ? `<span class="k">${esc(t[1])}=</span><span class="s">${esc(t[2])}</span>` : t[3] ? `<span class="s">${esc(t[3])}</span>` : `<span class="a">${esc(t[4])}</span>`;
    }
    return out + esc(m.slice(i));
  }
  const lineHTML = (l, n) => `<div class="ln is-${l.lv}" data-n="${n}"><time>${hms(l.at)}</time><span class="lv-${l.lv}">${LV[l.lv]}</span><span>${code(l.m)}</span></div>`;
  const rawLevel = l => /^(fatal|failed):|\bFAILED!|UNREACHABLE!|^ERROR|^\[허브 검증 실패\]|^실행 오류/.test(l) ? "err" : /^(TASK|PLAY|RUNNING HANDLER)\b/.test(l) ? "head" : /^ok:/.test(l) ? "ok" : /^(changed:|\[WARNING\])/.test(l) ? "warn" : "info";
  function askBox(id, text, yes, danger = true) {
    return `<div class="ask" role="group" aria-label="확인"><p>${text}</p><div><button type="button" class="btn" data-act="ask-no" data-k="ask-no">취소</button><button type="button" class="btn ${danger ? "danger" : "primary"}" data-act="ask-yes" data-v="${id}" data-k="ask-yes">${yes}</button></div></div>`;
  }
  function runActions(d) {
    if (!can()) return d.hold ? note("expiring", `다음 ${d.hold.next}단계 ${d.hold.count}대가 운영자의 승인을 기다립니다.`) : "";
    const id = d.id, stop = hub.s.hub.stopping;
    if (d.hold) {
      const h = d.hold, prev = h.done === null ? "앞 단계" : `${h.done}단계`;
      if (state.ask === `continue:${id}`) return askBox(`continue:${id}`, `${prev} 서버에서 새 인증서가 제대로 쓰이는지 확인했나요? ${h.next}단계 ${h.count}대에 인증서 <span class="mono">#${d.version_id}</span>을 배포합니다.`, `${h.count}대에 배포`, false);
      if (state.ask === `cancel:${id}`) return askBox(`cancel:${id}`, `배포를 중단합니다. 남은 ${h.left}대는 건너뜁니다. 이미 바뀐 서버는 그대로 둡니다.`, "배포 중단");
      return `<div class="gate"><p><b>${prev}까지 끝나고 승인을 기다립니다.</b> ${prev} 서버를 확인한 뒤 다음 ${h.next}단계 ${h.count}대를 진행하세요.${h.left > h.count ? ` 남은 대상은 모두 ${h.left}대입니다.` : ""} 그동안 새 배포를 시작할 수 없습니다.</p><div><button type="button" class="btn" data-act="ask" data-v="cancel:${id}" data-k="ask:cancel">배포 중단</button><button type="button" class="btn primary" data-act="ask" data-v="continue:${id}" data-k="ask:continue"${stop ? ' disabled title="허브가 종료되는 중입니다"' : ""}>다음 단계 진행</button></div></div>`;
    }
    if (d.status === "running") return state.ask === `cancel:${id}` ? askBox(`cancel:${id}`, "배포를 중단합니다. 이미 시작한 대상은 끝까지 실행하고, 남은 대상은 건너뜁니다.", "배포 중단") : `<div class="gate one"><p>진행 중입니다. ${tallyText(d.tally)}</p><button type="button" class="btn" data-act="ask" data-v="cancel:${id}" data-k="ask:cancel">배포 중단</button></div>`;
    if (d.status === "cancelling") return note("running", "중단을 요청했습니다. 이미 시작한 대상이 끝나면 멈춥니다.");
    const r = d.retry; if (!r.failed && !r.skipped) return "";
    const left = r.excluded.length ? `<details><summary>빠지는 대상 ${r.excluded.length}대</summary><ul>${r.excluded.map(e => `<li><span class="mono">${esc(e.name)}</span> ${esc(e.why)}</li>`).join("")}</ul></details>` : "";
    if (!r.allowed) return `<div class="gate"><p class="muted">다시 배포할 수 없습니다. ${codeHTML(r.reason)}</p>${left}</div>`;
    if (state.retry?.id !== id) state.retry = { id, skip: false, approval: hub.s.hub.approval };
    const f = state.retry, both = r.runnable_failed > 0 && r.runnable_skipped > 0, n = r.runnable_failed ? r.runnable_failed + (both && f.skip ? r.runnable_skipped : 0) : r.runnable_skipped;
    return `<form class="gate" id="retry" data-v="${id}"><p><b>${r.runnable_failed ? `실패한 대상 ${r.runnable_failed}대` : `건너뛴 대상 ${r.runnable_skipped}대`}를 같은 인증서로 다시 배포할 수 있습니다.</b>${d.status === "cancelled" ? " 사람이 중단한 배포입니다. 중단한 까닭이 풀렸는지 확인하세요." : ""}${d.status === "interrupted" && r.failed ? " 허브가 배포 도중 멈췄습니다. 실패한 대상은 설치 도중 끊겼을 수 있으니 로그를 먼저 확인하세요." : ""}</p>
      ${both ? `<label class="check"><input type="checkbox" name="skip" data-k="retry:skip"${f.skip ? " checked" : ""}>건너뛴 대상 ${r.runnable_skipped}대도 함께</label>` : ""}
      <label class="check"><input type="checkbox" name="approval" data-k="retry:approval"${f.approval ? " checked" : ""}>단계마다 승인 받기</label>${left}
      <div><button type="submit" class="btn primary" data-k="retry"${stop ? ' disabled title="허브가 종료되는 중입니다"' : ""}>${n}대 다시 배포</button></div></form>`;
  }
  function term(p, d) {
    if (p.raw) {
      const r = d.results.find(x => x.id === p.raw), url = rawURL(p), text = data(url), lines = text?.replace(/\n+$/, "").split("\n") ?? [];
      return `<div class="term"><div class="term-head"><button type="button" class="icon-btn" data-act="raw" data-v="" data-k="raw:back" aria-label="진행 기록으로 돌아가기" title="진행 기록으로">${icon("back", 14)}</button><span class="cut">${esc(r?.name ?? "")}</span><span class="res lv-${{ success: "ok", failed: "err" }[r?.status] ?? "info"}">${RES[r?.status]?.[0] ?? ""}</span>${copyBtn("raw", "로그")}</div>
        <div class="term-out raw" id="term" role="log" aria-label="${esc(r?.name ?? "")} 실행 로그" tabindex="0" data-k="term" data-scroll="raw:${p.raw}">${text === undefined ? `<p class="term-wait">${esc(hub.data.get(url)?.error ?? "불러오는 중입니다")}</p>` : lines.map((l, i) => `<div class="ln raw lv-${rawLevel(l)}" data-n="${i + 1}"><span>${esc(l) || " "}</span></div>`).join("")}</div></div>`;
    }
    const [text, dot] = DEP[d.status] ?? [d.status, ""];
    return `<div class="term"><div class="term-head"><span>배포 #${d.id}</span><span>${ymd(d.started_at)}</span><span class="res ${{ ok: "lv-ok", failed: "lv-err", expiring: "lv-warn" }[dot] ?? ""}">${text}${d.finished_at ? ` ${took(d.started_at, d.finished_at)}` : ""}</span>${copyBtn("log", "로그")}</div>
      <div class="term-out" id="term" role="log" aria-label="배포 #${d.id} 진행 기록" tabindex="0" data-k="term" data-run="${d.id}">${timeline(d).map((l, i) => lineHTML(l, i + 1)).join("")}${working(d) ? '<span class="cursor" aria-hidden="true"></span>' : ""}</div></div>`;
  }
  const ORDER = { failed: 0, running: 1 };
  function logTab(p, v) {
    const id = runOf(p), past = v?.deployments ?? [], url = `/api/deployments/${id}`, d = data(url);
    if (!id) return v ? `<p class="empty"><strong>아직 배포하지 않았습니다</strong>${can() ? "위의 배포 단추로 시작할 수 있습니다" : ""}</p>` : waiting(`/api/versions/${p.id}`);
    if (!d) return waiting(url);
    const results = d.results.map((r, i) => ({ r, i })).sort((a, b) => (ORDER[a.r.status] ?? 2) - (ORDER[b.r.status] ?? 2) || a.i - b.i).map(x => x.r);
    const item = r => { const st = RES[r.status] ?? [esc(r.status), ""], body = `<span class="dot ${st[1]}"></span><span class="mono nm2">${esc(r.name)}</span><span class="svc">${st[0]}</span><span class="ip">${r.stage}단계${r.started_at && r.finished_at ? `, <span class="mono">${took(r.started_at, r.finished_at)}</span>` : ""}</span><span class="via">${r.has_log ? "로그 보기" : ""}</span>`; return `<li>${r.has_log ? `<button type="button" data-act="raw" data-v="${r.id}" data-k="raw:${r.id}"${p.raw === r.id ? ' aria-current="true"' : ""}>${body}</button>` : `<div>${body}</div>`}</li>`; };
    return `<div class="log">${runActions(d)}${term(p, d)}
      ${d.retry_of || d.retried_by.length || d.excluded.length ? `<div class="rel">${d.retry_of ? `<p>${codeHTML(`배포 #${d.retry_of}`)}의 실패한 대상을 다시 배포했습니다 <button type="button" class="link" data-act="show-run" data-v="${d.retry_of}" data-k="rel:${d.retry_of}">열기</button></p>` : ""}${d.retried_by.map(n => `<p>${codeHTML(`배포 #${n}`)}에서 다시 배포했습니다 <button type="button" class="link" data-act="show-run" data-v="${n}" data-k="rel:${n}">열기</button></p>`).join("")}${d.excluded.length ? `<details><summary>다시 배포하지 않은 대상 ${d.excluded.length}대</summary><ul>${d.excluded.map(x => `<li>${codeHTML(x)}</li>`).join("")}</ul></details>` : ""}</div>` : ""}
      <div class="block"><h3>대상 <span class="mono">${d.results.length}대</span></h3><ul class="srv">${results.map(item).join("")}</ul></div>
      ${past.length > 1 ? `<div class="past"><h3>이 인증서의 배포</h3>${past.slice(0, 8).map(r => `<button type="button" data-act="run" data-v="${r.id}" data-k="past:${r.id}"${r.id === id ? ' aria-current="true"' : ""}><span class="dot ${DEP[r.status]?.[1] ?? ""}"></span><span class="mono">#${r.id}</span><span class="muted mono">${when(r.started_at)}</span><span>${DEP[r.status]?.[0] ?? esc(r.status)}</span></button>`).join("")}</div>` : ""}</div>`;
  }
  function certPanel(p, turn) {
    const v = version(p.id) ?? data(`/api/versions/${p.id}`), url = `/api/versions/${p.id}`, d = data(url);
    if (!v) return `<div class="p-head"><div class="p-top">${closeBtn("상세 패널")}</div><h2>인증서 #${p.id}</h2></div>${waiting(url)}`;
    const st = verState(v), body = p.tab === "log" ? logTab(p, d) : p.tab === "chain" ? (d ? chainTab(d) : waiting(url)) : infoTab(v, d);
    const other = running() ?? hub.s.held[0], mine = other && other.version_id === v.id;
    const main = !can() ? "" : mine ? `<button type="button" class="btn primary" data-act="show-run" data-v="${other.id}" data-k="deploy">${working(other) ? `<svg class="i spin" width="14" height="14" aria-hidden="true"><use href="#i-refresh"/></svg>배포 중` : "승인 확인"}</button>` : `<button type="button" class="btn primary" data-act="deploy" data-v="${v.id}" data-k="deploy">${icon("deploy", 14)}배포</button>`;
    return `<div class="p-head"><div class="p-top">${badge(VER[st])}${isBase(v) ? '<span class="base">기준</span>' : ""}${closeBtn("상세 패널")}</div>
        <h2 class="mono"><span class="muted">#${v.id}</span> ${esc(v.cn)}</h2>
        <p class="p-meta"><span class="mono">${ymd(v.not_after)}</span> 만료, <span class="mono">${dday(v.not_after)}</span></p>
        <div class="p-act${main ? "" : " one"}">${main}<button type="button" class="btn" data-act="chain" data-v="${v.id}" data-k="chain">${icon("download", 14)}체인 다운로드</button></div></div>
      ${tabs(TABS.cert, p.tab)}
      <div class="p-body${turn ? " turn" : ""}" id="p-body" role="tabpanel" aria-labelledby="tab-${p.tab}" data-scroll="cert:${p.id}:${p.tab}:${p.tab === "log" ? runOf(p) : ""}">${body}</div>`;
  }

  /* ---------- 상세 패널: 배포 시작 ---------- */
  function chosen(v, f) { return f.scope === "all" ? pool() : f.scope === "stale" ? stale(v) : pool().filter(t => f.picked.has(t.id)); }
  function deployLive(v, f) {
    const s = hub.s, list = chosen(v, f), d = data(`/api/versions/${v.id}`), out = [], stages = [...new Set(list.map(t => t.stage))].sort((a, b) => a - b), other = running() ?? s.held[0];
    const names = a => `<br><span class="mono">${a.slice(0, 6).map(t => esc(t.name)).join("<br>")}${a.length > 6 ? `<br>외 ${a.length - 6}대` : ""}</span>`;
    const uncovered = d ? list.filter(t => d.uncovered.includes(t.id)) : [], broken = list.filter(t => t.problems.length);
    let block = "";
    if (other) { block = "진행 중인 배포가 있습니다"; out.push(note("expiring", `${codeHTML(`배포 #${other.id}`)}이 ${working(other) ? "진행 중입니다" : "승인을 기다립니다"}. 끝나거나 중단한 뒤 새 배포를 시작할 수 있습니다.`)); }
    if (s.hub.stopping) { block = "허브가 종료되는 중입니다"; }
    if (gone(v.not_after)) out.push(note("failed", "이미 만료된 인증서입니다. 배포하면 접속하는 PC에 경고가 나옵니다."));
    if (!isBase(v) && s.latest_id) out.push(note("expiring", `가장 최근에 올린 인증서가 아닙니다. 기준은 <span class="mono">#${s.latest_id}</span>입니다. 지난 인증서로 되돌릴 때만 배포하세요.`));
    if (broken.length) { block ||= "규칙에 맞지 않는 대상이 있습니다"; out.push(note("failed", `설정이 허용 규칙에 맞지 않아 배포할 수 없는 대상이 ${broken.length}대 있습니다. 고치거나 배포에서 제외하세요.${names(broken)}`)); }
    if (uncovered.length) { block ||= "인증서에 없는 이름이 있습니다"; out.push(note("failed", `이 인증서에 이름이 없는 대상이 ${uncovered.length}대 있습니다. 빼고 고르거나 배포에서 제외하세요.${names(uncovered)}`)); }
    if (s.hub.simulate) out.push(note("", "시험 모드입니다. 서버에 접속하지 않고 성공으로만 기록합니다."));
    if (!list.length) block ||= pool().length ? "고른 서버가 없습니다" : "배포 대상이 없습니다";
    if (f.scope === "selected" && list.length > s.hub.max_selected) block ||= `한 번에 ${s.hub.max_selected}대까지 고를 수 있습니다`;
    const plan = stages.length ? `<div class="field"><span class="lab">진행 순서</span><ol class="plan">${stages.map((st, i) => { const n = list.filter(t => t.stage === st).length; return `<li><span class="mono">${st}단계</span><span>${n}대</span><span class="muted">${i === 0 || s.hub.batch === 1 ? "한 대씩" : `${s.hub.batch}대씩 동시에`}</span></li>${f.approval && i < stages.length - 1 ? '<li class="wait"><span></span><span>승인 대기</span></li>' : ""}`; }).join("")}</ol><span class="hint">한 대라도 실패하면 그 묶음에서 멈추고 나머지는 건너뜁니다</span></div>` : "";
    return { html: `${plan}${out.join("")}`, block, n: list.length };
  }
  function deployPanel(p) {
    const v = version(p.id) ?? data(`/api/versions/${p.id}`), f = p.form, all = pool(), rest = stale(v), stages = [...new Set(all.map(t => t.stage))].sort((a, b) => a - b), live = deployLive(v, f), un = data(`/api/versions/${p.id}`)?.uncovered ?? [];
    const opt = (k, text, n, hint, off) => `<label class="row${off ? " off" : ""}"><input type="radio" name="scope" value="${k}" data-k="scope:${k}"${f.scope === k ? " checked" : ""}${off ? " disabled" : ""}><span><b>${text}</b><small>${hint}</small></span><span class="mono">${n}</span></label>`;
    return `<div class="p-head"><div class="p-top"><h2>인증서 배포</h2>${closeBtn("배포 창")}</div><p class="p-meta"><span class="mono">#${v.id} ${esc(v.cn)}</span>, <span class="mono">${ymd(v.not_after)}</span> 만료</p></div>
      <form id="deploy" class="p-body form" novalidate data-scroll="deploy">
        <fieldset class="field"><legend>배포 범위</legend><div class="rows">
          ${opt("all", "배포 대상 전체", `${all.length}대`, "배포에 포함한 모든 서버", !all.length)}
          ${opt("stale", "이 인증서를 쓰지 않는 서버만", `${rest.length}대`, "마지막 점검 기준. 미점검과 접속 오류 포함", !rest.length)}
          ${opt("selected", "서버 고르기", f.picked.size ? `${f.picked.size}대` : "", "아래 목록에서 고른 서버만", !all.length)}</div></fieldset>
        <fieldset class="field" id="picks"${f.scope === "selected" ? "" : " hidden"}><legend>서버</legend><div class="checks tall" tabindex="-1" data-scroll="picks">${stages.map(st => { const group = all.filter(t => t.stage === st), on = group.every(t => f.picked.has(t.id)); return `<label class="group"><input type="checkbox" data-stage="${st}" data-k="stage:${st}"${on ? " checked" : ""}><b>${st}단계</b><span class="muted">${group.length}대</span></label>${group.map(t => `<label><input type="checkbox" name="target" value="${t.id}" data-k="pick:${t.id}"${f.picked.has(t.id) ? " checked" : ""}><span class="mono cut">${esc(t.name)}</span><span class="muted">${un.includes(t.id) ? '<span class="bad">이름 없음</span>' : serves(t, v) ? "적용됨" : t.version && t.state !== "error" ? `<span class="mono">#${t.version}</span>` : SRV[t.state][0]}</span></label>`).join("")}`; }).join("")}</div></fieldset>
        <label class="check"><input type="checkbox" name="approval" data-k="approval"${f.approval ? " checked" : ""}><span>단계마다 승인 받기<small>한 단계가 끝나면 멈추고, 확인한 뒤 다음 단계를 진행합니다</small></span></label>
        <div id="d-live" class="stack">${live.html}</div>
      </form>
      <div class="form-foot" id="p-foot">${deployFoot(live)}</div>`;
  }
  const deployFoot = live => `<button type="button" class="btn" data-act="cancel" data-k="cancel">취소</button><button type="submit" form="deploy" class="btn primary" data-k="go"${live.block ? ` disabled title="${esc(live.block)}"` : ""}>${live.n ? `${live.n}대에 배포 시작` : "배포 시작"}</button>`;

  /* ---------- 상세 패널: 업로드 ---------- */
  const fileField = (name, text, hint = "", accept = "") => `<label class="field"><span class="lab">${text}</span><input class="file" type="file" name="${name}"${accept ? ` accept="${accept}"` : ""}>${hint ? `<span class="hint">${hint}</span>` : ""}</label>`;
  function uploadPanel(p) {
    return `<div class="p-head"><div class="p-top"><h2>새 인증서 업로드</h2>${closeBtn("업로드 창")}</div><p class="p-meta">올리면 검증만 합니다. 배포는 내용을 확인한 뒤 따로 시작합니다</p></div>
      <form id="upload" class="p-body form" novalidate autocomplete="off">
        <div class="form-err" id="form-err" role="alert"></div>
        <fieldset class="field"><legend>파일 형식</legend><div class="opts"><label><input type="radio" name="how" value="pem"${p.how === "pem" ? " checked" : ""}><span>PEM (인증서와 키)</span></label><label><input type="radio" name="how" value="pfx"${p.how === "pfx" ? " checked" : ""}><span>PFX (.pfx, .p12)</span></label></div></fieldset>
        <div class="stack" data-how="pem"${p.how === "pem" ? "" : " hidden"}>${fileField("cert", "인증서", "서버 인증서만 있거나 중간 인증서까지 든 fullchain")}${fileField("key", "개인키")}${fileField("chain", "중간 인증서 (선택)", "인증서 파일에 이미 들어 있으면 비워 두세요")}</div>
        <div class="stack" data-how="pfx"${p.how === "pfx" ? "" : " hidden"}>${fileField("pfx", "PFX 파일", "", ".pfx,.p12")}</div>
        <label class="field"><span class="lab">암호</span><input class="in" type="password" name="password" autocomplete="new-password"><span class="hint">개인키나 PFX에 암호가 걸려 있을 때만</span></label>
        <div class="field"><span class="lab">확인하는 것</span><ul class="plain"><li>개인키와 인증서가 짝인지, RSA 2048비트 이상 또는 ECDSA인지</li><li>만료, 체인 순서와 서명, CA 인증서가 아닌지</li><li>앞 인증서와 SAN이 다르면 경고합니다</li></ul></div>
      </form>
      <div class="form-foot"><button type="button" class="btn" data-act="cancel" data-k="cancel">취소</button><button type="submit" form="upload" class="btn primary" data-k="go">업로드하고 검증</button></div>`;
  }

  /* ---------- 상세 패널: 배포 대상 ---------- */
  function targetPanel(p, turn) {
    const t = target(p.id), url = `/api/targets/${p.id}`, d = data(url);
    if (!t) return `<div class="p-head"><div class="p-top">${closeBtn("상세 패널")}</div><h2>대상을 찾을 수 없습니다</h2><p class="p-meta">그사이 지워졌습니다</p></div>`;
    const v = t.version ? version(t.version) : null, iis = t.type === "iis", params = t.params;
    const info = () => `${t.problems.length ? `<section class="sec">${note("failed", `설정이 허용 규칙에 맞지 않아 배포할 수 없습니다.<br>${t.problems.map(codeHTML).join("<br>")}${t.enabled ? "<br>고치기 어려우면 배포에서 제외하세요. 그러면 다른 대상은 배포됩니다." : ""}`)}</section>` : ""}
      ${t.covered === false ? `<section class="sec">${note("expiring", `기준 인증서 <span class="mono">#${hub.s.latest_id}</span>에 이 이름이 없습니다. 이 대상이 들어간 배포는 시작되지 않습니다.`)}</section>` : ""}
      ${d?.alerts.length ? `<section class="sec"><h3>열린 알림 <span class="mono">${d.alerts.length}건</span></h3>${d.alerts.map(a => note("failed", `<b>${esc(a.label)}</b> <span class="mono muted">${when(a.first_seen)}</span><br>${codeHTML(a.message)}`)).join("")}</section>` : ""}
      <section class="sec"><h3>마지막 점검</h3><dl class="kv"><dt>시각</dt><dd class="mono">${t.checked_at ? when(t.checked_at) : "아직 점검하지 않았습니다"}</dd>
        ${t.error ? `<dt>접속 오류</dt><dd class="bad">${esc(t.error)}</dd>` : ""}
        <dt>인증서</dt><dd>${!t.fp ? "-" : v ? `<button type="button" class="link" data-act="open-cert" data-v="${v.id}" data-k="go-cert"><span class="mono">${esc(label(v))}</span></button>` : t.version ? `<span class="mono">#${t.version}</span>` : "모르는 인증서. 허브에 올린 적이 없습니다"}</dd>
        <dt>만료</dt><dd class="mono">${t.not_after ? `${ymd(t.not_after)}, ${dday(t.not_after)}` : "-"}</dd></dl>${t.error && t.fp ? '<p class="hint">접속하지 못해 인증서와 만료일은 마지막으로 본 값입니다</p>' : ""}</section>
      ${t.fp ? `<section class="sec"><h3>제공 인증서 지문 (SHA-256)${copyBtn(`tfp:${t.id}`, "지문")}</h3><p class="hex">${split(t.fp)}</p></section>` : ""}
      <section class="sec"><h3>배포 설정</h3><dl class="kv"><dt>단계</dt><dd>${esc(t.stage)}단계</dd><dt>접속 계정</dt><dd>${t.credential ? esc(t.credential) : "없음 (허브 기본 SSH)"}</dd>
        ${iis ? `<dt>IIS 사이트</dt><dd>${esc(params.iis_site ?? "-")}</dd><dt>PFX</dt><dd>${params.pfx_legacy ? "구형 암호화 (2016 이하)" : "기본"}</dd>` : t.type === "script" ? scriptFacts(params) : `<dt>인증서</dt><dd class="mono">${esc(params.cert_path ?? "-")}</dd><dt>개인키</dt><dd class="mono">${esc(params.key_path ?? "-")}</dd><dt>설정 검사</dt><dd class="mono">${esc(params.cert_test_cmd ?? "-")}</dd><dt>reload</dt><dd class="mono">${esc(params.cert_service ?? "-")}</dd>`}</dl></section>`;
    const log = () => !d ? waiting(url) : `<div class="past list">${d.history.map(h => { const st = RES[h.status] ?? [h.status, ""]; return `<button type="button" data-act="show-run" data-v="${h.deployment_id}" data-raw="${h.has_log ? h.result_id : ""}" data-k="hist:${h.result_id}"><span class="dot ${st[1]}"></span><span class="mono">배포 #${h.deployment_id}</span><span class="muted"><span class="mono">#${h.version_id}</span> <span class="mono">${when(h.at)}</span></span><span>${st[0]}</span></button>`; }).join("") || '<p class="empty">배포한 기록이 없습니다</p>'}
      ${d.history_total > d.history.length ? `<p class="hint">최근 ${d.history.length}건 / 전체 ${d.history_total}건</p>` : ""}${d.other_names ? `<p class="hint">이름이 다른 기록 ${d.other_names}건은 빠져 있습니다. 배포 기록에서 볼 수 있습니다</p>` : ""}</div>`;
    return `<div class="p-head"><div class="p-top">${badge(SRV[t.state])}${t.enabled ? "" : '<span class="why">배포에서 제외됨</span>'}${closeBtn("상세 패널")}</div>
        <h2 class="mono">${esc(t.name)}</h2><p class="p-meta"><span class="mono">${esc(t.host)}:${t.port}</span>, ${esc(TYPE[t.type] ?? t.type)}</p>
        ${can() ? `<div class="p-act"><button type="button" class="btn" data-act="edit-target" data-v="${t.id}" data-k="edit">${icon("edit", 14)}수정</button><button type="button" class="btn" data-act="enabled" data-v="${t.id}" data-k="toggle">${t.enabled ? "배포에서 제외" : "배포에 포함"}</button></div>` : ""}</div>
      ${tabs(TABS.target, p.tab)}
      <div class="p-body${turn ? " turn" : ""}" id="p-body" role="tabpanel" aria-labelledby="tab-${p.tab}" data-scroll="target:${p.id}:${p.tab}">${p.tab === "log" ? log() : info()}</div>`;
  }
  function scriptFacts(params) {
    const s = script(params.script), label = k => s?.params.find(p => p.name === k)?.label ?? k;
    return `<dt>스크립트</dt><dd>${s ? `<button type="button" class="link" data-act="open-script" data-v="${esc(s.name)}" data-k="go-script">${esc(s.title)}</button>` : `<span class="mono">${esc(params.script ?? "-")}</span>`}</dd>${Object.entries(params.values ?? {}).filter(([, v]) => v).map(([k, v]) => `<dt>${esc(label(k))}</dt><dd class="mono">${esc(v)}</dd>`).join("")}`;
  }

  /* ---------- 상세 패널: 배포 스크립트 ---------- */
  function scriptPanel(p) {
    const s = script(p.id);
    if (!s) return `<div class="p-head"><div class="p-top">${closeBtn("상세 패널")}</div><h2>${data("/api/scripts") ? "스크립트를 찾을 수 없습니다" : "불러오는 중입니다"}</h2><p class="p-meta mono">${esc(p.id)}</p></div>`;
    const using = hub.s.targets.filter(t => t.type === "script" && t.params.script === s.name), lines = s.content.replace(/\n+$/, "").split("\n");
    const rule = x => x.kind === "path" ? `${x.dirs.map(esc).join(", ")} 안${x.ext.length ? `, ${x.ext.map(esc).join(" ")}` : ""}` : x.kind === "choice" ? x.values.map(esc).join(", ") : x.kind === "secret" ? "접속 계정의 스크립트 암호" : "글자";
    return `<div class="p-head"><div class="p-top">${badge(usable(s))}${closeBtn("상세 패널")}</div><h2>${esc(s.title)}</h2><p class="p-meta mono">${esc(s.name)}</p></div>
      <div class="p-body" id="p-body" data-scroll="script:${esc(s.name)}">
        ${s.problem ? `<section class="sec">${note("failed", `${esc(s.problem)}<br>고칠 때까지 대상에서 고를 수 없고, 이 스크립트를 쓰는 대상에 배포할 수 없습니다.`)}</section>` : ""}
        <section class="sec"><h3>고치는 방법</h3><p class="plain">허브 서버에서 scripts/${esc(s.name)} 파일을 고쳐 저장하세요. 허브를 다시 켤 필요가 없고, 다음에 시작하는 배포부터 씁니다. 대상 서버에서 root로 도는 파일이라 화면에서는 고칠 수 없습니다.</p></section>
        <section class="sec"><h3>파일</h3><dl class="kv"><dt>고친 시각</dt><dd class="mono">${s.modified ? when(s.modified) : "-"}</dd><dt>SHA-256</dt><dd class="mono">${esc(s.sha256.slice(0, 16)) || "-"}</dd>
          <dt>쓰는 대상</dt><dd>${using.map(t => `<button type="button" class="link mono" data-act="go-target" data-v="${t.id}" data-k="using:${t.id}">${esc(t.name)}</button>`).join("<br>") || "없음"}</dd></dl></section>
        ${s.params.length ? `<section class="sec"><h3>대상마다 넣을 값</h3><dl class="kv wide">${s.params.map(x => `<dt class="mono">${esc(x.name)}</dt><dd>${esc(x.label)}<small>${rule(x)}${x.default ? `. 비우면 ${esc(x.default)}` : x.optional ? ". 비울 수 있음" : ""}</small></dd>`).join("")}</dl></section>` : ""}
        ${s.content ? `<section class="sec"><h3>내용</h3><div class="term"><div class="term-head"><span class="cut">${esc(s.name)}</span><span class="res">${lines.length}줄</span>${copyBtn(`script:${s.name}`, "스크립트")}</div><div class="term-out raw" tabindex="0" role="region" aria-label="스크립트 내용" data-k="script-text" data-scroll="script-text:${esc(s.name)}">${lines.map((l, i) => `<div class="ln raw lv-${/^\s*#/.test(l) ? "info" : "code"}" data-n="${i + 1}"><span>${esc(l) || " "}</span></div>`).join("")}</div></div></section>` : ""}
      </div>`;
  }

  const TYPE = { nginx: "nginx", apache: "Apache", iis: "IIS", script: "스크립트" };
  const area = kind => kind in { iis: 1, script: 1 } ? kind : "linux"; // 양식에서 유형마다 보이는 칸
  // 고른 스크립트가 선언한 값의 칸. 이름은 "p:이름" 이고, 보낼 때 script_params 하나로 묶는다
  function scriptFields(name, values = {}) {
    const s = hub.form.scripts.find(x => x.name === name);
    if (!s) return "";
    if (s.problem) return note("failed", `이 스크립트를 쓸 수 없습니다. ${esc(s.problem)}`);
    const one = x => {
      const now = values[x.name] || x.default, id = `p:${x.name}`, must = x.optional ? " (비울 수 있음)" : "";
      const pick = (list, empty) => `<select class="in" name="${id}">${empty}${now && !list.some(([v]) => v === now) ? `<option value="${esc(now)}" selected>${esc(now)} (목록에 없음)</option>` : ""}${list.map(([v, text]) => `<option value="${esc(v)}"${v === now ? " selected" : ""}>${esc(text)}</option>`).join("")}</select>`;
      const box = html => `<label class="field"><span class="lab">${esc(x.label)}${must}</span>${html}${x.help ? `<span class="hint">${esc(x.help)}</span>` : ""}</label>`;
      if (x.kind === "choice") return box(pick(x.values.map(v => [v, v]), x.default ? "" : '<option value="">고르세요</option>'));
      if (x.kind === "secret") {
        const names = hub.form.credentials.filter(c => c.kind === "script");
        return box(pick(names.map(c => [c.name, c.name]), `<option value="">${names.length ? x.optional ? "없음" : "고르세요" : "등록한 스크립트 암호가 없습니다"}</option>`)) + (names.length ? "" : '<span class="hint tight">관리자가 접속 계정에서 종류를 스크립트 암호로 골라 먼저 넣어야 합니다</span>');
      }
      return field(id, `${esc(x.label)}${must}`, now, { hint: [esc(x.help), x.kind === "path" ? `<span class="mono">${x.dirs.map(esc).join(", ")}</span> 안의 파일` : ""].filter(Boolean).join("<br>") });
    };
    return s.params.map(one).join("");
  }
  // 스크립트를 바꿔 고를 때 넣을 값: 이름이 같으면 비운 것까지 그대로 옮긴다. 새 스크립트가 받지 않는 값은 버린다
  function carried(name, kept, params = {}) {
    const s = hub.form.scripts.find(x => x.name === name), old = params.values ?? {}, secrets = hub.form.credentials.filter(c => c.kind === "script").map(c => c.name);
    const fits = (x, v) => v && (x.kind === "choice" ? x.values.includes(v) : x.kind !== "secret" || secrets.includes(v));
    return Object.fromEntries((s?.params ?? []).map(x => [x.name, kept[x.name] === "" ? "" : [kept[x.name], old[x.name]].find(v => fits(x, v)) ?? (name === params.script ? old[x.name] : "")]));
  }
  const field = (name, text, value, { hint = "", type = "text", extra = "", mono = true } = {}) => `<label class="field"><span class="lab">${text}</span><input class="in${mono ? " mono" : ""}" type="${type}" name="${name}" value="${esc(value)}" autocomplete="off" spellcheck="false"${extra}>${hint ? `<span class="hint">${hint}</span>` : ""}</label>`;
  function typeFields(kind, cred, cmd) { // 유형에 따라 고를 수 있는 접속 계정과 설정 검사 명령이 다르다
    if (kind === "script") cmd = "";
    const f = hub.form, need = kind === "iis" ? "winrm" : "ssh", names = f.credentials.filter(c => c.kind === need), known = f.test_cmds[kind] ?? [], basic = f.defaults[kind]?.cert_test_cmd;
    return {
      credential: `<option value="">${kind === "iis" ? "고르세요" : "없음 (허브 기본 SSH 설정)"}</option>${names.map(c => `<option value="${esc(c.name)}"${c.name === cred ? " selected" : ""}>${esc(c.name)} (${esc(c.username)})</option>`).join("")}`,
      cert_test_cmd: `<option value="">${esc(basic ?? "")} (기본값)</option>${cmd && !known.includes(cmd) ? `<option value="${esc(cmd)}" selected>${esc(cmd)} (허용 목록에 없음)</option>` : ""}${known.filter(c => c !== basic).map(c => `<option value="${esc(c)}"${c === cmd ? " selected" : ""}>${esc(c)}</option>`).join("")}`,
    };
  }
  function targetForm(p) {
    const t = p.id ? target(p.id) : null, f = hub.form, params = t?.params ?? {}, kind = t?.type in TYPE ? t.type : "nginx";
    const head = `<div class="p-head"><div class="p-top"><h2>${p.id ? "대상 수정" : "배포 대상 추가"}</h2>${closeBtn("양식")}</div>${t ? `<p class="p-meta mono">${esc(t.name)}</p>` : '<p class="p-meta">서버 설정이 아래 파일을 이미 쓰고 있어야 합니다</p>'}</div>`;
    if (!f || p.id && !t) return head + `<p class="empty">${esc(p.error ?? (f ? "대상을 찾을 수 없습니다" : "불러오는 중입니다"))}</p>`;
    const pick = typeFields(kind, t?.credential, params.cert_test_cmd);
    return `${head}<form id="target-form" class="p-body form" novalidate autocomplete="off" data-draft="target:${p.id ? `${p.id}:${esc(p.name)}` : "new"}">
        <div class="form-err" id="form-err" role="alert">${t?.problems.length ? note("failed", `지금 설정은 허용 규칙에 맞지 않습니다.<br>${t.problems.map(codeHTML).join("<br>")}`) : ""}</div>
        ${field("name", "이름 (접속하는 호스트 이름)", t?.name ?? "", { hint: t ? "이름을 바꾸면 새 대상으로 봅니다. 지난 점검 결과는 지워집니다" : "브라우저가 접속하는 이름. 점검할 때 SNI로 씁니다", extra: ' placeholder="app1.example.com"' })}
        <div class="pair">${field("host", "주소", t?.host ?? "", { extra: ' placeholder="비우면 이름을 씁니다"' })}${field("port", "포트", t?.port ?? 443, { type: "number", extra: ' min="1" max="65535"' })}</div>
        <fieldset class="field"><legend>유형</legend><div class="opts">${Object.entries(TYPE).map(([k, l]) => `<label><input type="radio" name="type" value="${k}"${k === kind ? " checked" : ""}><span>${l}</span></label>`).join("")}</div></fieldset>
        <div class="pair">${`<label class="field"><span class="lab">접속 계정</span><select class="in" name="credential">${pick.credential}</select></label>`}${field("stage", "단계", t?.stage ?? 1, { type: "number", extra: ' min="0" max="99"' })}</div>
        <span class="hint tight">낮은 단계부터 배포합니다. 가장 낮은 단계는 한 대씩 나가므로 시험 서버를 두세요</span>
        <div class="stack" data-for="linux"${area(kind) === "linux" ? "" : " hidden"}>
          ${field("cert_path", "인증서 경로 (fullchain)", params.cert_path ?? "", { extra: ' placeholder="/etc/nginx/ssl/site.fullchain.pem"' })}
          ${field("key_path", "개인키 경로", params.key_path ?? "", { extra: ' placeholder="/etc/nginx/ssl/site.key"', hint: `<details><summary>쓸 수 있는 경로</summary><span class="mono">${f.cert_dirs.map(esc).join("<br>")}</span><br>${f.path_rules.map(esc).join("<br>")}</details>` })}
          <label class="field"><span class="lab">설정 검사 명령</span><select class="in mono" name="cert_test_cmd">${pick.cert_test_cmd}</select></label>
          ${field("cert_service", "reload할 서비스", params.cert_service ?? "", { extra: ' list="services" placeholder="비우면 유형 기본값"' })}<datalist id="services">${[...new Set(Object.values(f.services).flat())].map(x => `<option value="${esc(x)}"></option>`).join("")}</datalist></div>
        <div class="stack" data-for="iis"${kind === "iis" ? "" : " hidden"}>${field("iis_site", "IIS 사이트 이름", params.iis_site ?? "", { mono: false, extra: ' placeholder="Default Web Site"' })}<label class="check"><input type="checkbox" name="pfx_legacy"${params.pfx_legacy ? " checked" : ""}><span>Windows Server 2016 이하<small>구형 PFX 암호화를 씁니다</small></span></label></div>
        <div class="stack" data-for="script"${kind === "script" ? "" : " hidden"}>
          <label class="field"><span class="lab">스크립트</span><select class="in" name="script"><option value="">고르세요</option>${params.script && !f.scripts.some(s => s.name === params.script) ? `<option value="${esc(params.script)}" selected>${esc(params.script)} (${f.scripts_problem ? "읽을 수 없음" : "폴더에 없음"})</option>` : ""}${f.scripts.map(s => `<option value="${esc(s.name)}"${s.name === params.script ? " selected" : ""}>${esc(s.title)}</option>`).join("")}</select><span class="hint">${f.scripts_problem ? `<span class="bad">${esc(f.scripts_problem)}</span>` : f.scripts.length ? "허브 서버의 scripts 폴더에 있는 파일입니다" : "허브 서버의 scripts 폴더에 .sh 파일이 없습니다"}</span></label>
          <div class="stack" id="script-fields">${scriptFields(params.script, params.values)}</div></div>
        <label class="check"><input type="checkbox" name="enabled"${!t || t.enabled ? " checked" : ""}><span>배포에 포함</span></label>
      </form><div class="form-foot" id="p-foot">${formFoot()}</div>`;
  }
  function csvPanel() {
    const f = hub.form;
    return `<div class="p-head"><div class="p-top"><h2>대상 CSV 가져오기</h2>${closeBtn("가져오기 창")}</div><p class="p-meta">같은 이름이 있으면 고치고, 없으면 추가합니다</p></div>
      <form id="csv-form" class="p-body form" novalidate><div class="form-err" id="form-err" role="alert"></div>${fileField("csv", "CSV 파일", "한 줄이라도 틀리면 아무것도 저장하지 않습니다. 1MB까지", ".csv")}
      ${f ? `<div class="field"><span class="lab">첫 줄 (열 이름)</span><p class="code">${f.csv_columns.map(esc).join(",<wbr>")}</p><span class="hint">credential에는 접속 계정의 이름을 적습니다</span></div>` : ""}</form>
      <div class="form-foot"><button type="button" class="btn" data-act="cancel" data-k="cancel">취소</button><button type="submit" form="csv-form" class="btn primary" data-k="go">가져오기</button></div>`;
  }

  /* ---------- 상세 패널: 접속 계정 ---------- */
  const credential = id => data("/api/credentials")?.rows.find(c => c.id === id);
  function credPanel(p) {
    const c = p.id ? credential(p.id) : null;
    if (p.id && !c) return `<div class="p-head"><div class="p-top">${closeBtn("양식")}</div><h2>접속 계정을 찾을 수 없습니다</h2></div>`;
    const ssh = !c || c.kind === "ssh";
    return `<div class="p-head"><div class="p-top"><h2>${c ? "접속 계정 고치기" : "접속 계정 추가"}</h2>${closeBtn("양식")}</div><p class="p-meta">${c ? `<span class="mono">${esc(c.name)}</span>, ${KIND[c.kind] ?? esc(c.kind)}, 대상 ${c.used}대가 사용` : "배포 대상에서 고를 수 있게 됩니다"}</p></div>
      <form id="cred-form" class="p-body form" novalidate autocomplete="off" data-draft="cred:${p.id ? `${p.id}:${esc(p.name)}` : "new"}"><div class="form-err" id="form-err" role="alert"></div>
        ${c ? "" : `${field("name", "이름", "", { extra: ' maxlength="64"', hint: "대상을 등록할 때 고르는 이름. 나중에 바꿀 수 없습니다" })}<fieldset class="field"><legend>종류</legend><div class="opts">${Object.entries(KIND).map(([k, l]) => `<label><input type="radio" name="kind" value="${k}"${k === "ssh" ? " checked" : ""}><span>${l}</span></label>`).join("")}</div></fieldset>`}
        ${c?.kind === "script" ? "" : field("username", "계정", c?.username ?? "", { extra: ' maxlength="128"', hint: "Windows 도메인 계정은 user@domain 형식" })}
        <label class="field"><span class="lab">${c ? "새 암호" : "암호"}</span><input class="in" type="password" name="secret" autocomplete="new-password"><span class="hint" data-kind-hint>${c ? "비우면 지금 암호를 그대로 둡니다" : SECRET_HINT.ssh}</span></label>
        ${c && ssh && c.has_secret ? '<label class="check"><input type="checkbox" name="clear_secret"><span>저장한 암호 지우기<small>암호 없는 sudo로 접속합니다</small></span></label>' : ""}
      </form><div class="form-foot" id="p-foot">${formFoot()}</div>`;
  }
  // 저장 양식의 아래 줄. 삭제는 한 번 더 묻는다
  function formFoot() {
    const p = state.panel, t = p.mode === "target-form" ? target(p.id) : null, c = p.mode === "cred" ? credential(p.id) : null, id = t ? `del-target:${t.id}` : c ? `del-cred:${c.id}` : "";
    if (id && state.ask === id) return askBox(id, `<span class="mono">${esc(p.name)}</span>을(를) 삭제합니다. 되돌릴 수 없습니다.${t ? " 배포 기록과 서버의 인증서는 그대로 남습니다." : ""}`, "삭제");
    return `${id ? `<button type="button" class="btn quiet" data-act="ask" data-v="${id}" data-k="ask:del"${c?.used ? ` disabled title="대상 ${c.used}대가 쓰고 있어 삭제할 수 없습니다"` : ""}>삭제</button>` : ""}<button type="button" class="btn" data-act="cancel" data-k="cancel">취소</button><button type="submit" form="${p.mode === "cred" ? "cred-form" : "target-form"}" class="btn primary" data-k="go">저장</button>`;
  }

  /* ---------- 패널 ---------- */
  const PANELS = { cert: certPanel, deploy: deployPanel, upload: uploadPanel, target: targetPanel, "target-form": targetForm, csv: csvPanel, cred: credPanel, script: scriptPanel };
  const LIVE = ["cert", "deploy", "target", "script"]; // 자료가 바뀌면 다시 그리는 패널. 적는 양식은 건드리지 않는다
  const NAMES = { cert: "인증서 상세", deploy: "인증서 배포", upload: "새 인증서 업로드", target: "배포 대상 상세", "target-form": "배포 대상 양식", csv: "CSV 가져오기", cred: "접속 계정 양식", script: "배포 스크립트 상세" };
  // 적다 만 양식. 사람이 바꾼 칸만 남긴다: 다시 열 때 나머지 칸은 그사이 바뀐 지금 설정으로 보인다
  const draftForm = () => $("#panel form[data-draft]");
  function formValues(form) {
    const out = {};
    for (const e of form.elements) if (e.name && !["password", "file"].includes(e.type) && (e.type !== "radio" || e.checked)) out[e.name] = e.type === "checkbox" ? e.checked : e.value;
    return out;
  }
  function keepDraft() { // 입력할 때만 부른다. 열고 닫을 때 부르면 취소한 내용이 되살아난다
    const f = draftForm(), p = state.panel; if (!f || !p?.base) return;
    const changed = Object.entries(formValues(f)).filter(([k, v]) => p.base[k] !== v);
    p.typed = true;
    if (changed.length) state.drafts[f.dataset.draft] = Object.fromEntries(changed); else dropDraft();
  }
  function dropDraft() { const f = draftForm(); if (f) delete state.drafts[f.dataset.draft]; }
  function fillDraft(p) {
    const f = draftForm(); if (!f) return;
    p.base = formValues(f);
    const d = state.drafts[f.dataset.draft]; if (!d) return;
    if (d.type) setType(f, d.type);
    if (d.kind) setKind(f, d.kind);
    const values = Object.entries(d).filter(([k]) => k.startsWith("p:")).map(([k, v]) => [k.slice(2), v]);
    if (d.script !== undefined || values.length) $("#script-fields", f).innerHTML = scriptFields(d.script ?? f.elements.script.value, { ...target(p.id)?.params.values, ...Object.fromEntries(values) });
    for (const e of f.elements) if (e.name in d) {
      if (e.type === "radio") e.checked = e.value === d[e.name]; else if (e.type === "checkbox") e.checked = d[e.name];
      else { e.value = d[e.name]; if (e.selectedIndex === -1) e.selectedIndex = 0; } // 그사이 지워진 항목이다
    }
    if (!p.typed) $("#form-err", f).insertAdjacentHTML("afterend", note("", "지난번에 적다 만 내용입니다. 취소를 누르면 지워집니다"));
  }
  function setKind(form, kind) {
    $("[data-kind-hint]", form).textContent = SECRET_HINT[kind];
    form.elements.username.closest("label").hidden = kind === "script";
  }
  function setType(form, kind) {
    // 접속 계정: 접속 방법이 같으면 고른 그대로 두고, 달라지면 저장된 것으로 돌아간다. 명령: 원래 유형이면 저장된 것
    const t = target(state.panel.id), win = k => k === "iis", same = win(form.dataset.type ?? t?.type) === win(kind);
    form.dataset.type = kind;
    const pick = typeFields(kind, same ? form.elements.credential.value : t?.credential, t?.type === kind ? t.params.cert_test_cmd : "");
    for (const [name, html] of Object.entries(pick)) form.elements[name].innerHTML = html;
    for (const b of $$("[data-for]", form)) b.hidden = b.dataset.for !== area(kind);
  }
  let lastPanel = "", clearTimer;
  const nearEnd = t => t.scrollHeight - t.scrollTop - t.clientHeight < 40;
  const panelKey = p => [p.mode, p.id, p.tab, p.mode === "cert" && p.tab === "log" ? runOf(p) : "", p.raw].join("/");
  function renderPanel() {
    const el = $("#panel"), p = state.panel;
    clearTimeout(clearTimer);
    $("#scrim").classList.toggle("on", !!p); el.classList.toggle("on", !!p); el.inert = !p;
    if (!p) { lastPanel = ""; delete thumbs.tabs; clearTimer = setTimeout(() => { el.innerHTML = ""; }, 400); return; } // 미끄러져 나가는 동안은 내용을 남긴다
    const key = panelKey(p), same = key === lastPanel, t0 = $("#term"), stick = !t0 || !same || nearEnd(t0), top = t0?.scrollTop;
    el.setAttribute("aria-label", NAMES[p.mode]);
    paint(el, PANELS[p.mode](p, lastPanel && !same));
    fillDraft(p);
    const t = $("#term"); if (t && !p.raw) t.scrollTop = stick ? t.scrollHeight : top;
    lastPanel = key;
  }
  function open(p, focus) {
    state.ask = null; userMenu(false);
    state.panel = p; renderPanel(); markSelected(); renderNotices(); reread();
    if (focus) $(focus, $("#panel"))?.focus({ preventScroll: true });
  }
  const keepTab = mode => state.panel?.mode === mode ? state.panel.tab : "info";
  // 행의 data-open: "cert:3", "run:5", "target:2", "cred:1"
  function openRow(what) {
    const kind = what.split(":", 1)[0], raw = what.slice(kind.length + 1), id = Number(raw);
    if (kind === "cert") open({ mode: "cert", id, tab: keepTab("cert") });
    if (kind === "target") open({ mode: "target", id, tab: keepTab("target") });
    if (kind === "cred") open({ mode: "cred", id, name: credential(id)?.name }, "[name=username], [name=secret]");
    if (kind === "script") open({ mode: "script", id: raw });
    if (kind === "run") openRun(id);
  }
  async function openRun(id, raw = null) {
    let d = hub.deps.get(id);
    if (!d) { try { d = await (await call(`/api/deployments/${id}`)).json(); } catch (e) { toast(e.message, { dot: "failed" }); return; } }
    open({ mode: "cert", id: d.version_id, tab: "log", run: id, raw });
  }
  function markSelected() {
    const p = state.panel, want = !p ? "" : p.mode === "deploy" ? `cert:${p.id}` : p.mode === "target-form" ? `target:${p.id}` : p.mode === "cert" && state.view === "deployments" ? `run:${runOf(p)}` : `${p.mode}:${p.id}`;
    for (const tr of $$("#view tr[data-open]")) {
      const on = tr.dataset.open === want; tr.classList.toggle("is-sel", on);
      const b = $("[aria-expanded]", tr); if (b) b.setAttribute("aria-expanded", on);
    }
  }
  // 승인 대기 줄은 그 배포를 보고 있으면 숨긴다. 줄만 다시 그려 목록은 건드리지 않는다
  function renderNotices() {
    const old = $("#notices"), html = notices();
    if (old) old.outerHTML = html; else if (html) $("#view").insertAdjacentHTML("afterbegin", html);
  }
  function closePanel() {
    const p = state.panel, inside = $("#panel").contains(document.activeElement), row = $("#view tr.is-sel [data-act=open]");
    if (!p) return;
    state.panel = null; state.ask = null; renderPanel(); markSelected(); renderNotices();
    if (inside) (row ?? $(`[data-k="${{ upload: "upload", csv: "csv", "target-form": "add-target", cred: "add-cred" }[p.mode]}"]`) ?? $("#view")).focus({ preventScroll: true });
  }

  /* ---------- 저절로 다시 그리기 ---------- */
  // 마우스를 누르고 있거나 글자를 골라 둔 동안은 미룬다. 누른 단추가 새로 그려지면 클릭이, 고른 글자는 선택이 사라진다
  let held = false, waitingFor = null;
  const selecting = () => { const s = getSelection(); return !s.isCollapsed && [$("#view"), $("#panel")].some(e => e.contains(s.anchorNode)); };
  function refresh(panel = false) {
    if (!hub.on) return; // 처음 그리는 것은 start() 가 한다. 주소의 #화면 과 남은 안내를 그때 읽는다
    if (held || selecting()) { waitingFor = { panel: panel || !!waitingFor?.panel }; return; }
    if (panel && LIVE.includes(state.panel?.mode)) renderPanel();
    renderView(); renderNav(); renderHealth(); markSelected();
    if (hub.s.me.name !== $(".who b")?.textContent) renderUser();
  }
  function release() {
    held = false;
    if (waitingFor && !selecting()) { const { panel } = waitingFor; waitingFor = null; setTimeout(refresh, 0, panel); }
  }
  addEventListener("pointerdown", () => { held = true; }, true);
  addEventListener("pointerup", release, true);
  addEventListener("pointercancel", release, true);
  addEventListener("blur", release); // 창이 포커스를 잃을 때만. 요소의 blur 는 창까지 올라오지 않는다
  document.addEventListener("selectionchange", () => { if (!held && waitingFor) release(); });

  /* ---------- 보내기 ---------- */
  const fail = e => toast(e.message, { dot: "failed" });
  // 단추 하나로 끝나는 일. 답이 올 때까지 다시 누를 수 없게 한다
  const sending = new Set();
  async function once(key, work) {
    if (sending.has(key)) return;
    sending.add(key);
    try { return await work(); } catch (e) { fail(e); } finally { sending.delete(key); }
  }
  const tell = (out, done) => toast(spoken(out) || done, { dot: out.ok ? "ok" : "failed" });
  // 양식: 틀리면 그 자리에 까닭을 보이고 적은 것은 그대로 둔다
  function formError(form, html) {
    const box = $("#form-err", form); box.innerHTML = html ? note("failed", html) : "";
    if (html) box.scrollIntoView({ block: "nearest" });
  }
  async function submit(form, path, fields, files, done) {
    const go = $('#panel [data-k="go"]'), text = go.innerHTML, mine = state.panel;
    if (go.getAttribute("aria-disabled") === "true") return;
    go.setAttribute("aria-disabled", "true"); go.innerHTML = `<svg class="i spin" width="14" height="14" aria-hidden="true"><use href="#i-refresh"/></svg>${text}`;
    try {
      const out = await send(path, fields, files);
      if (!out.ok) { if (state.panel === mine && form.isConnected && $("#form-err", form)) formError(form, codeHTML(spoken(out))); else toast(spoken(out), { dot: "failed" }); return; }
      delete state.drafts[form.dataset.draft];
      done(out, state.panel === mine);
    } catch (e) { if (form.isConnected && $("#form-err", form)) formError(form, codeHTML(e.message)); else fail(e); }
    finally { if (go.isConnected) { go.removeAttribute("aria-disabled"); go.innerHTML = text; } }
  }
  const numberIn = path => Number(path.match(/(\d+)$/)?.[1]);

  const SUBMIT = {
    upload(form) {
      const f = new FormData(form), how = f.get("how"), names = how === "pem" ? ["cert", "key", "chain"] : ["pfx"], fields = [["password", f.get("password")]], max = hub.s.hub.max_file;
      for (const n of names) { const file = f.get(n); if (file?.size > max) return formError(form, `${esc(file.name)}: 파일은 ${max / 1048576}MB까지입니다`); if (file?.name) fields.push([n, file]); }
      const missing = how === "pfx" ? (f.get("pfx").name ? "" : "PFX 파일을 고르세요") : !f.get("cert").name ? "인증서 파일을 고르세요" : !f.get("key").name ? "개인키 파일을 고르세요" : "";
      if (missing) { formError(form, missing); $(`[name=${how === "pfx" ? "pfx" : f.get("cert").name ? "key" : "cert"}]`, form).focus(); return; }
      formError(form, "");
      return submit(form, "/certs/upload", fields, true, (out, here) => {
        const id = numberIn(out.location), v = version(id);
        toast(`인증서 #${id} 검증 통과. ${v?.warnings.length ? `경고 ${v.warnings.length}건을 확인하세요` : "내용을 확인한 뒤 배포하세요"}`, { dot: v?.warnings.length ? "expiring" : "ok" });
        if (here) { goView("certs"); open({ mode: "cert", id, tab: "info" }, '[data-k="deploy"]'); }
      });
    },
    deploy(form) {
      const p = state.panel, v = version(p.id) ?? data(`/api/versions/${p.id}`), f = p.form, live = deployLive(v, f), fields = [["scope", f.scope]];
      if (live.block) return toast(live.block, { dot: "failed" });
      if (f.scope === "stale") fields.push(["stale_seen", live.n]);
      if (f.scope === "selected") for (const t of chosen(v, f)) fields.push(["target", `${t.id}:${t.name}`]);
      if (f.approval) fields.push(["stage_approval", "on"]);
      return submit(form, `/certs/${v.id}/deploy`, fields, false, (out, here) => { const id = numberIn(out.location); toast(`배포 #${id} 시작. ${live.n}대`, { run: here ? null : id }); if (here) open({ mode: "cert", id: v.id, tab: "log", run: id }, '[data-k="tab:log"]'); schedule(); });
    },
    retry(form) {
      const id = Number(form.dataset.v), f = state.retry, r = data(`/api/deployments/${id}`).retry, fields = [];
      if (f.skip || !r.runnable_failed) fields.push(["include_skipped", "on"]);
      if (f.approval) fields.push(["stage_approval", "on"]);
      return once(`retry:${id}`, async () => { const out = await send(`/deployments/${id}/retry`, fields); if (!out.ok) return tell(out); const n = numberIn(out.location); toast(spoken(out) || `배포 #${n} 시작`); await openRun(n); schedule(); });
    },
    "target-form"(form) {
      const p = state.panel, all = [...new FormData(form)], fields = all.filter(([k]) => !k.startsWith("p:"));
      const values = all.filter(([k, v]) => k.startsWith("p:") && v.trim()).map(([k, v]) => [k.slice(2), v.trim()]);
      if (values.some(([, v]) => v.includes(";"))) { formError(form, "스크립트에 넘기는 값에 ; 을 쓸 수 없습니다"); return; } // 허브가 값을 나누는 글자다
      fields.push(["script_params", values.map(v => v.join("=")).join(";")]);
      if (p.id) fields.push(["orig_name", p.name]); // 연 때의 이름. 그사이 이름이 바뀌었거나 다른 대상이 됐으면 허브가 거부한다
      const name = form.elements.name.value.trim();
      if (!name) { formError(form, "이름을 입력하세요"); form.elements.name.focus(); return; }
      return submit(form, p.id ? `/targets/${p.id}/edit` : "/targets/new", fields, false, (out, here) => { toast(`${name} 저장함${p.id ? "" : ". 점검하면 지금 쓰는 인증서가 보입니다"}`, { dot: "ok" }); const saved = hub.s.targets.find(x => x.name === name); if (here) saved ? open({ mode: "target", id: saved.id, tab: "info" }, '[data-k="edit"]') : closePanel(); });
    },
    "csv-form"(form) {
      const file = new FormData(form).get("csv");
      if (!file?.name) return formError(form, "CSV 파일을 고르세요");
      if (file.size > hub.s.hub.max_file) return formError(form, `파일은 ${hub.s.hub.max_file / 1048576}MB까지입니다`);
      return submit(form, "/targets/import", [["csv", file]], true, (out, here) => { tell(out); if (here) closePanel(); });
    },
    "cred-form"(form) {
      const p = state.panel, fields = [...new FormData(form)].filter(([k]) => k !== "clear_secret");
      if (p.id) fields.push(["name", p.name]);
      if (form.elements.clear_secret?.checked) fields.push(["clear_secret", "on"]);
      const name = p.name ?? form.elements.name.value.trim();
      return submit(form, p.id ? `/credentials/${p.id}/edit` : "/credentials/new", fields, false, (out, here) => { tell(out, `${name} 저장함`); if (here) closePanel(); reread(); });
    },
  };
  const DO = {
    cancel: id => once(`dep:${id}`, async () => tell(await send(`/deployments/${id}/cancel`))),
    continue: id => once(`dep:${id}`, async () => { const h = data(`/api/deployments/${id}`)?.hold; if (h) tell(await send(`/deployments/${id}/continue`, [["hold", h.token]])); }),
    "del-target": id => once(`t:${id}`, async () => { const p = state.panel, out = await send(`/targets/${id}/delete`, [["name", p.name]]); tell(out, `${p.name} 삭제함`); if (!out.ok) renderFoot(); else if (state.panel === p) { dropDraft(); closePanel(); } }),
    "del-cred": id => once(`c:${id}`, async () => { const p = state.panel, out = await send(`/credentials/${id}/delete`, [["name", p.name]]); tell(out, `${p.name} 삭제함`); if (!out.ok) renderFoot(); else if (state.panel === p) { dropDraft(); closePanel(); } reread(); }),
  };
  const renderFoot = () => { if ($("#p-foot")) paint($("#p-foot"), formFoot()); };
  const renderAsk = () => LIVE.includes(state.panel?.mode) ? renderPanel() : renderFoot();

  /* ---------- 동작 ---------- */
  function setQuery(v) { state.q = v; $("#q").value = v; syncSearch(); }
  function syncSearch() { const has = !!state.q; $("#q-clear").hidden = !has; $("#q-key").hidden = has; }
  function goView(v) { if (state.view === v) return; history.pushState(null, "", `#${v}`); route(true); }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); return true; }
    catch { // HTTP 로 연 화면에는 clipboard API 가 없다
      const t = document.createElement("textarea"), back = document.activeElement; t.value = text; t.className = "sr"; document.body.append(t); t.select();
      const ok = document.execCommand("copy"); t.remove(); back?.focus();
      return ok;
    }
  }
  function copyText(v) {
    const [what, raw] = v.split(":"), id = Number(raw), ver = version(id) ?? data(`/api/versions/${id}`), p = state.panel;
    if (what === "log") return ["로그", timeline(data(`/api/deployments/${runOf(p)}`)).map(l => `${ymd(l.at)} ${hms(l.at)} ${LV[l.lv].padEnd(4)} ${l.m}`).join("\n")];
    if (what === "raw") return ["로그", data(rawURL(p)) ?? ""];
    return { cn: () => [ver.cn, ver.cn], script: () => ["스크립트", script(raw).content], fp: () => ["지문", ver.fp], sha1: () => ["Windows 지문", data(`/api/versions/${id}`).thumb_sha1], serial: () => ["시리얼 번호", ver.serial], tfp: () => ["지문", target(id).fp] }[what]();
  }
  async function targetFormData() { // 고를 수 있는 접속 계정과 허용 목록. 열 때마다 새로 읽는다
    const p = state.panel;
    try { hub.form = await (await call("/api/target-form")).json(); } catch (e) { p.error = e.message; }
    if (state.panel === p) { renderPanel(); if (p.mode === "target-form") $("[name=name]", $("#panel"))?.focus({ preventScroll: true }); }
  }

  const ACT = {
    open: el => openRow(el.closest("[data-open]").dataset.open),
    view: el => openRow(el.dataset.v),
    "open-cert": el => { goView("certs"); open({ mode: "cert", id: Number(el.dataset.v), tab: "info" }, '[data-k="close"]'); },
    "open-script": el => { goView("scripts"); open({ mode: "script", id: el.dataset.v }, '[data-k="close"]'); },
    "go-target": el => { goView("targets"); open({ mode: "target", id: Number(el.dataset.v), tab: "info" }, '[data-k="close"]'); },
    close: () => closePanel(),
    cancel: () => { const p = state.panel; dropDraft(); if (p.mode === "deploy") open({ mode: "cert", id: p.id, tab: "info" }, '[data-k="deploy"]'); else if (p.mode === "target-form" && p.id && target(p.id)) open({ mode: "target", id: p.id, tab: "info" }, '[data-k="edit"]'); else closePanel(); },
    upload: () => open({ mode: "upload", how: "pem" }, "[name=cert]"),
    deploy: el => open({ mode: "deploy", id: Number(el.dataset.v), form: { scope: pool().length ? "all" : "selected", picked: new Set(), approval: hub.s.hub.approval } }, '[data-k="scope:all"]'),
    "add-target": () => { open({ mode: "target-form", id: null }, "[name=name]"); targetFormData(); },
    "edit-target": el => { const id = Number(el.dataset.v); open({ mode: "target-form", id, name: target(id)?.name }, "[name=name]"); targetFormData(); },
    csv: () => { open({ mode: "csv" }, "[name=csv]"); if (!hub.form) targetFormData(); },
    "add-cred": () => open({ mode: "cred", id: null }, "[name=name]"),
    enabled: el => { const t = target(Number(el.dataset.v)); return once(`t:${t.id}`, async () => {
      if (el.role === "switch") el.setAttribute("aria-checked", !t.enabled);
      try { const out = await send(`/targets/${t.id}/enabled`, [["name", t.name], ["enabled", t.enabled ? "0" : "1"]]); tell(out, `${t.name} 배포에${t.enabled ? "서 제외" : " 포함"}함`); } finally { setTimeout(refresh, 240, true); } // 스위치가 움직인 뒤 그린다. 거부됐으면 제자리로 돌아온다
    }); },
    "user-menu": () => userMenu($("#user-pop").hidden),
    filter: el => { state.seg[state.view] = el.dataset.v; renderView(); },
    sort: el => { const by = el.dataset.v; state.sort = { by, dir: state.sort.by === by ? -state.sort.dir : by === "id" || by === "on" ? -1 : 1 }; renderView(); },
    reset: () => { state.seg[state.view] = "all"; setQuery(""); renderView(); $("#q").focus(); },
    "clear-search": () => { setQuery(""); renderView(); $("#q").focus(); },
    more: () => once("more", async () => { const r = await (await call(`/api/deployments?page=${Math.floor(hub.deps.size / 50) + 1}`)).json(); for (const d of r.rows) if (!hub.deps.has(d.id)) hub.deps.set(d.id, d); renderView(); }),
    tab: el => { const p = state.panel; p.tab = el.dataset.v; p.raw = null; state.ask = null; renderPanel(); renderNotices(); $(`[data-k="tab:${el.dataset.v}"]`).focus(); markSelected(); reread(); },
    run: el => { Object.assign(state.panel, { run: Number(el.dataset.v), raw: null }); state.ask = null; renderPanel(); markSelected(); renderNotices(); reread(); },
    raw: el => { const p = state.panel, from = p.raw; p.run = runOf(p); p.raw = Number(el.dataset.v) || null; // 보는 동안 새 배포가 생겨도 이 배포의 로그에 머문다
      renderPanel(); reread(); if (!el.dataset.v) $(`[data-k="raw:${from}"]`)?.focus({ preventScroll: true }); else { $("#p-body").scrollTo({ top: 0 }); $('[data-k="raw:back"]').focus({ preventScroll: true }); } },
    "show-run": async el => { $("#toast").classList.remove("on"); await openRun(Number(el.dataset.v), Number(el.dataset.raw) || null); $('[data-k="tab:log"]')?.focus({ preventScroll: true }); },
    ask: el => { state.ask = el.dataset.v; renderAsk(); $('[data-k="ask-no"]')?.focus(); },
    "ask-no": () => { const [what] = state.ask.split(":"); state.ask = null; renderAsk(); $(`[data-k="ask:${what.startsWith("del") ? "del" : what}"]`)?.focus(); },
    "ask-yes": el => { const [what, id] = el.dataset.v.split(":"); state.ask = null; el.setAttribute("aria-disabled", "true"); return DO[what](Number(id))?.finally?.(() => { if (state.panel) { renderAsk(); if (document.activeElement === document.body) $('[data-k="tab:log"]')?.focus({ preventScroll: true }); } schedule(); }); },
    copy: async el => {
      const [name, text] = copyText(el.dataset.v);
      if (!await copy(text)) { toast("복사하지 못했습니다. 직접 선택해 복사하세요", { dot: "failed" }); return; }
      toast(`${name} 복사함`);
      const svg = $("use", el); el.classList.add("done"); svg.setAttribute("href", "#i-check");
      setTimeout(() => { el.classList.remove("done"); svg.setAttribute("href", "#i-copy"); }, 1400);
    },
    chain: el => once("chain", async () => {
      const r = await call(`/certs/${el.dataset.v}/fullchain.pem`), name = r.headers.get("content-disposition")?.match(/filename="([^"]+)"/)?.[1] ?? "fullchain.pem", url = URL.createObjectURL(await r.blob());
      Object.assign(document.createElement("a"), { href: url, download: name }).click(); setTimeout(() => URL.revokeObjectURL(url), 4000);
      toast(`${name} 저장`);
    }),
    scan: () => once("scan", async () => { const out = await send("/scan"); if (out.ok) { hub.scanAsked = Date.now(); toast("점검을 시작했습니다. 모든 대상에 접속해 확인합니다"); refresh(); } else tell(out); schedule(); }),
    "alert-test": () => once("alert-test", async () => { toast("시험 알림을 보내는 중입니다"); tell(await send("/alerts/test")); }),
  };

  document.addEventListener("click", e => {
    const el = e.target.closest("[data-act]");
    if (!e.target.closest("#user")) userMenu(false);
    if (el) { if (!el.disabled && el.getAttribute("aria-disabled") !== "true") ACT[el.dataset.act](el); return; }
    if (!hub.s || !getSelection().isCollapsed || e.target.closest("a, input, select, label, summary, button")) return;
    const tr = e.target.closest("#view tr[data-open]");
    if (tr) openRow(tr.dataset.open);
    else if (LIVE.includes(state.panel?.mode) && state.panel.mode !== "deploy" && e.target.closest("#view")) closePanel(); // 바깥 빈 곳. 적는 양식은 닫지 않는다
  });
  document.addEventListener("submit", e => {
    if (e.target.id === "logout") return; // 로그아웃만 보통 양식으로 보낸다
    e.preventDefault(); SUBMIT[e.target.id]?.(e.target);
  });
  document.addEventListener("input", e => {
    if (e.target.closest("#panel form[data-draft]")) keepDraft();
    if (e.target.id !== "q" || !hub.s) return;
    state.q = e.target.value; syncSearch(); renderView();
  });
  document.addEventListener("change", e => {
    const el = e.target, form = el.form, p = state.panel;
    if (form?.id === "deploy") {
      const f = p.form, all = pool();
      if (el.name === "scope") f.scope = el.value;
      if (el.name === "approval") f.approval = el.checked;
      if (el.name === "target") el.checked ? f.picked.add(Number(el.value)) : f.picked.delete(Number(el.value));
      if (el.dataset.stage) for (const t of all.filter(t => String(t.stage) === el.dataset.stage)) el.checked ? f.picked.add(t.id) : f.picked.delete(t.id);
      renderPanel();
    }
    if (form?.id === "retry") { state.retry[el.name] = el.checked; renderPanel(); }
    if (form?.id === "upload" && el.name === "how") { p.how = el.value; for (const b of $$("[data-how]", form)) b.hidden = b.dataset.how !== el.value; formError(form, ""); }
    if (form?.id === "target-form" && el.name === "type") { setType(form, el.value); keepDraft(); }
    if (form?.id === "target-form" && el.name === "script") {
      const kept = Object.fromEntries([...new FormData(form)].filter(([k]) => k.startsWith("p:")).map(([k, v]) => [k.slice(2), v]));
      $("#script-fields", form).innerHTML = scriptFields(el.value, carried(el.value, kept, target(p.id)?.params)); keepDraft();
    }
    if (form?.id === "cred-form" && el.name === "kind") setKind(form, el.value);
  });
  document.addEventListener("keydown", e => {
    if (e.isComposing || !hub.s) return;
    const typing = e.target.matches("input:not([type=radio]):not([type=checkbox]), textarea, select"), q = $("#q");
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.code === "KeyK" || lower(e.key) === "k") || e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); userMenu(false); q.focus(); q.select(); return; }
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const pop = $("#user-pop"), step = { ArrowDown: 1, ArrowUp: -1 }[e.key], side = { ArrowRight: 1, ArrowLeft: -1 }[e.key], rows = $$("#view tr[data-open] [data-act=open]");
    if (e.key === "Escape") {
      if (!pop.hidden) { userMenu(false); $(".env-btn").focus(); }
      else if (e.target === q && state.q) { setQuery(""); renderView(); }
      else if (state.ask) ACT["ask-no"]();
      else closePanel();
      return;
    }
    if (e.key === "Tab") {
      if (!pop.hidden) userMenu(false);
      if (!state.panel) return; // 인스펙터는 자기를 연 행 바로 다음 순서다
      const row = $("#view tr.is-sel [data-act=open]"), x = $('#panel [data-k="close"]'), to = !e.shiftKey && row && e.target === row ? x : e.shiftKey && e.target === x ? row : null;
      if (to) { e.preventDefault(); to.focus(); }
      return;
    }
    if (e.target === q && rows.length && (e.key === "Enter" || step === 1)) { e.preventDefault(); rows[0].focus(); if (e.key === "Enter") ACT.open(rows[0]); return; }
    if (step && e.target.closest("#user-pop")) { e.preventDefault(); const b = $$("[role=menuitem]", pop); b[(b.indexOf(e.target) + step + b.length) % b.length].focus(); return; }
    if (step && rows.includes(e.target)) {
      e.preventDefault(); const n = rows[rows.indexOf(e.target) + step];
      if (n) { n.focus(); if (["cert", "target"].includes(state.panel?.mode)) { const k = n.dataset.k; ACT.open(n); $(`#view [data-k="${CSS.escape(k)}"]`)?.focus(); } }
      return;
    }
    if (side && e.target.matches('[role="tab"]')) { e.preventDefault(); const list = TABS[state.panel.mode], i = list.findIndex(t => t[0] === state.panel.tab); ACT.tab($(`[data-k="tab:${list[(i + side + list.length) % list.length][0]}"]`)); }
  });
  // 패널 뒤로 가려진 자리에 포커스가 가면 패널을 닫는다. 다시 그리며 되돌리는 포커스는 relatedTarget 이 없다
  document.addEventListener("focusin", e => {
    if (!state.panel || !e.relatedTarget || !e.target.matches(".side *, .bar *, #view *")) return;
    const r = e.target.getBoundingClientRect(); if (r.left + r.width / 2 > innerWidth - $("#panel").offsetWidth) closePanel();
  });
  function route(stay = false) {
    const v = location.hash.slice(1), to = views().includes(v) ? v : "certs", changed = state.view !== to;
    if (changed) { if (stay !== true) closePanel(); state.view = to; setQuery(""); }
    renderNav(); renderView();
    if (changed) { $("#view").scrollTop = 0; $("#view .scroll")?.scrollTo(0, 0); reread(); }
  }
  addEventListener("hashchange", () => { if (hub.s) route(); });
  addEventListener("resize", () => placeThumbs(document));
  document.fonts.ready.then(() => placeThumbs(document));
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); }); // 다른 탭에서 다시 로그인하고 돌아온 때도 여기서 풀린다

  // 날이 바뀌면 남은 날을 다시 센다 (자료가 그대로면 저절로는 다시 그리지 않는다)
  let hour = "";
  setInterval(() => { const h = hms(now()).slice(0, 2); if (hub.s && hour && h !== hour) refresh(true); hour = h; }, 3e4);

  function start() {
    hub.on = true;
    const v = location.hash.slice(1); if (views().includes(v)) state.view = v;
    renderUser(); renderNav(); renderView(); renderHealth(); reread();
    const said = JSON.parse(document.body.dataset.flashes || "[]"); // 기존 화면이나 로그인에서 남긴 안내
    if (said.length) toast(said.map(m => m[1]).join(" "), { dot: said.some(m => m[0] === "error") ? "failed" : "" });
  }
  $("#view").innerHTML = '<p class="empty">불러오는 중입니다</p>';
  tick().then(() => { if (!hub.s) { $("#view").innerHTML = hub.out ? '<p class="empty"><strong>로그인이 끝났습니다</strong><a class="btn small" href="/login">다시 로그인</a></p>' : '<p class="empty"><strong>허브가 응답하지 않습니다</strong>잠시 뒤 저절로 다시 시도합니다</p>'; renderHealth(); } });
})();
