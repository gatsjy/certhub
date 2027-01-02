/* 서버: 목록과 옆 상세, 추가와 수정, CSV 가져오기.
   목록은 배포 단계로 묶는다. 묶음의 서버가 함께 쓰는 인증서와 만료는 묶음 머리에 한 번만 적고, 줄에는 거기서 벗어난 것만 적는다.
   거르기와 정렬은 모두 주소의 ?이름= 에 있다. 그래서 상세를 열고 닫거나 수정하고 돌아와도 그대로다.
   문구: 상태는 이름씨로 짧게. 문장은 되돌릴 수 없는 일의 결과와, 적는 형식과 오류를 고치는 법에만 쓴다. */
import { $, $$, ACT, CHANGE, DO, KIND, SUBMIT, TYPE, RES, askBox, askButton, asking, base, byName, can, care, certLink, certOf, closed, copyButton, data, dot, dropDraft, empty, errorText, esc,
  every, expired, expiry, fillForm, formError, formValues, fpHTML, fullName, go, gone, gone404, hl, holdOf, hub, icon, isAdmin, keepDraft, kind, left, leftText, live, load, lower, meta, names, note,
  once4state, path, polite, pool, refresh, render, reread, say, sayWhen, scanButton, send, short, SOON, spoken, st, stages, startDraft, state, submit, suffix, target, tell,
  time, toast, view, waiting, want, ymd } from "./console-core.js";

// wide 보다 좁으면 상세가 목록 옆이 아니라 온 화면이다. small 은 표가 줄마다 접히는 폭이다
const wide = matchMedia("(min-width: 1100px)"), small = matchMedia("(max-width: 720px)");
for (const m of [wide, small]) m.addEventListener("change", refresh);
const ui = state.ui.targets = { pick: null, job: null, done: null, facets: false, form: null, csv: null, shown: 0 };

/* ---------- 주소 ---------- */
const tail = r => { const q = r.query.toString(); return q ? `?${q}` : ""; };
const listHref = r => `#targets${tail(r)}`;
const oneHref = (id, r, more = "") => `#targets/${id}${more}${tail(r)}`;
const num = id => `<span class="mono">#${id}</span>`;
const fold = icon("down") + icon("up"); // 접히는 글의 제목 끝. 펼치면 뒤의 것만 보인다
const depLink = (id, k = "dep") => `<a href="#deployments/${id}" data-k="${k}:${id}">배포 #${id}</a>`;

/* ---------- 배포에서 이 서버 ---------- */
// 배포 자료에서 그 서버의 줄. 번호와 이름이 모두 같아야 같은 서버다 (deployer._exclusion)
const indexed = new WeakMap();
function resultOf(d, t) {
  const dep = d && data(`/api/deployments/${d.id}`); if (!dep) return null;
  if (!indexed.has(dep)) indexed.set(dep, new Map(dep.results.filter(x => x.target_id).map(x => [x.target_id, x])));
  const x = indexed.get(dep).get(t.id); return x?.name === t.name ? x : null;
}
const inLive = t => { const d = live(), x = resultOf(d, t); return x ? { d, x, held: d.status === "held" } : null; };
const isNext = t => { const l = inLive(t); return !!l && l.x.status === "pending"; };

// 점검에서 확인한 인증서. 배포도 끝나면 이 값을 함께 고친다 (deployer)
const used = t => ({ fp: t.fp, id: t.version, end: t.not_after });

/* ---------- 거르기와 정렬 ---------- */
// 상태의 이름은 core 의 kind() 와 같다. care 는 확인 필요 전체, out 은 "배포 제외" 거르기와 같다
const OLD = { error: "down", mismatch: "other", match: "new", unknown: "none" }; // 전의 콘솔과 기존 화면의 이름
const STATES = { care: "확인 필요", new: KIND.new[0], old: KIND.old[0], rule: KIND.rule[0], down: KIND.down[0], other: KIND.other[0], expired: "만료", bare: KIND.bare[0], none: KIND.none[0] };
const ORDER = ["rule", "down", "other", "expired", "bare", "none", "old", "new", "out"]; // 급한 것부터
const SORT = { stage: "단계순", name: "이름순", state: "상태순", expiry: "만료순", checked: "점검 오래된 순" };
const BACK = { name: "이름 역순", state: "상태 역순", expiry: "만료 늦은 순", checked: "최근 점검 순" };
const careWhy = t => once4state("targets:care", () => new Map(care().map(c => [c.t.id, c.why]))).get(t.id);
// 그 서버의 처지 하나: 확인할 까닭이 있으면 그것, 없으면 인증서 상태
const stateOf = t => careWhy(t) ?? kind(t);
const stateName = s => s === "out" ? KIND.out[0] : s === "bare" && !hub.s.versions.length ? "등록된 인증서 없음" : STATES[s];
function asked(r) {
  const q = k => r.q(k).trim(), s = Object.hasOwn(OLD, q("state")) ? OLD[q("state")] : q("state");
  return { state: Object.hasOwn(STATES, s) ? s : "", stage: /^\d{1,9}$/.test(q("stage")) ? q("stage") : "", type: Object.hasOwn(TYPE, q("type")) ? q("type") : "", enabled: s === "out" ? "0" : /^[01]$/.test(q("enabled")) ? q("enabled") : "",
    cred: q("cred"), q: q("q"), sort: /^(stage|-?(name|state|expiry|checked))$/.test(q("sort")) ? q("sort") : "stage" };
}
// 찾는 글자는 화면에 없는 것(경로, 명령, 스크립트)에서도 찾는다. 띄어 쓰면 모두 든 것만
const words = t => lower([t.name, `${t.host}:${t.port}`, TYPE[t.type], t.credential, `${t.stage}단계`, stateName(stateOf(t)), ...Object.values(t.params).flatMap(v => typeof v === "object" ? Object.values(v) : v === true ? [] : v)].join(" "));
const PASS = {
  state: (t, f) => !f.state || (f.state === "care" ? careWhy(t) !== undefined : f.state === "expired" ? !t.problems.length && !t.error && expired(t) && (t.enabled || f.enabled === "0") : kind(t, f.enabled !== "0") === f.state && (f.state !== "bare" || hub.s.versions.length > 0)),
  stage: (t, f) => !f.stage || String(t.stage) === f.stage,
  type: (t, f) => !f.type || t.type === f.type,
  enabled: (t, f) => !f.enabled || t.enabled === (f.enabled === "1"),
  cred: (t, f) => !f.cred || (t.credential ?? NO_CRED) === f.cred,
  q: (t, f) => !f.q || lower(f.q).split(/\s+/).every(w => words(t).includes(w)),
};
const NO_CRED = "-"; // 접속 계정을 고르지 않은 서버
const sift = (f, skip) => hub.s.targets.filter(t => Object.keys(PASS).every(k => k === skip || PASS[k](t, f)));
function filterTo(r, f, change) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...f, ...change })) if (v && !(k === "sort" && v === "stage")) q.set(k, v);
  const s = q.toString();
  return `#${r.path}${s ? `?${s}` : ""}`;
}
const filterHref = (r, f, change) => esc(filterTo(r, f, change));
const NONE = Object.fromEntries(Object.keys(PASS).map(k => [k, ""]));
const by = f => f.sort.replace("-", "");
function sorted(list, sort) {
  const down = sort[0] === "-", what = sort.replace("-", "");
  const key = { stage: t => t.stage, name: () => 0, state: t => ORDER.indexOf(stateOf(t)), expiry: t => used(t).end ? ymd(used(t).end) : "", checked: t => t.checked_at ?? "" }[what];
  return [...list].sort((a, b) => {
    const x = key(a), y = key(b), c = what === "name" ? byName(a, b) : x < y ? -1 : x > y ? 1 : 0;
    if (what === "expiry" && !x !== !y) return x ? -1 : 1; // 만료일을 모르는 서버는 어느 쪽으로 세워도 끝에
    return (down ? -c : c) || a.stage - b.stage || byName(a, b);
  });
}
CHANGE["target-filter"] = el => { const r = state.route; go(filterTo(r, asked(r), { [el.dataset.v]: el.value }), { replace: true }); };
ACT["target-sort"] = el => { const r = state.route; go(filterTo(r, asked(r), { sort: el.dataset.v }), { replace: true }); };
ACT["target-facets"] = () => { ui.facets = !ui.facets; render(); };

/* ---------- 머리와 거르기 ---------- */
// 마지막 점검은 가장 오래된 점검 시각이다. 배포한 서버는 배포 때 시각이 바뀌므로 가장 늦은 것을 적으면 실제보다 새것으로 보인다
function top(r) {
  const all = hub.s.targets, last = (pool().length ? pool() : all).map(t => t.checked_at).filter(Boolean).sort()[0], auto = hub.s.hub.scan_interval;
  return `<header class="lead"><h1>서버</h1><p>${meta(`${all.length}대`, pool().length ? "" : "배포 대상 없음", last ? `마지막 점검 ${time(last, "say")}` : "점검 기록 없음", `자동 점검 ${auto ? every(auto) : "꺼짐"}`, scanButton("지금 점검", "link sv-now"))}</p>
    ${can() ? `<p class="acts"><a class="btn" href="#targets/import" data-k="import">CSV 가져오기</a><a class="btn" href="${esc(`#targets/new${tail(r)}`)}" data-k="new">서버 추가</a></p>` : ""}</header>`;
}
const option = (v, text, on) => `<option value="${esc(v)}"${on ? " selected" : ""}>${esc(text)}</option>`;
// 수는 다른 거르기를 건 채로 그것을 골랐을 때의 대수다
function tools(r, f) {
  const all = hub.s.targets, count = (name, v) => sift(f, name).filter(t => PASS[name](t, { ...f, [name]: v })).length;
  const tab = (k, text) => { const n = count("state", k), on = f.state === k; return !k || n || on ? `<a href="${filterHref(r, f, { state: k })}" data-replace data-k="f:state:${k}"${on ? ' aria-current="true"' : ""}>${text} <span>${n}<span class="sr">대</span></span></a>` : ""; };
  const pick = (name, text, options) => `<select data-change="target-filter" data-v="${name}" data-k="f:${name}" aria-label="${text}"${f[name] ? ' class="on"' : ""}>${option("", text)}${options.map(([v, label]) => option(v, `${label} (${count(name, v)})`, f[name] === v)).join("")}</select>`;
  const creds = [...new Set(all.map(t => t.credential))].sort((a, b) => !a - !b || String(a).localeCompare(b)).map(c => [c ?? NO_CRED, c ?? "계정 없음"]);
  if (f.cred && !creds.some(([v]) => v === f.cred)) creds.push([f.cred, f.cred]);
  const ns = stages(all).map(String); if (f.stage && !ns.includes(f.stage)) ns.push(f.stage);
  const n = ["stage", "type", "cred", "enabled"].filter(k => f[k]).length, on = n || f.state || f.q, hits = sift(f).length;
  return `<nav class="picks sv-tabs" aria-label="상태">${tab("", "전체")}${Object.entries(STATES).map(([k, v]) => tab(k, v)).join("")}</nav>
    <div class="sv-tools${ui.facets ? " sv-open" : ""}" role="search" aria-label="서버 거르기"><label class="sr" for="sv-q">서버 검색</label><input type="search" id="sv-q" data-q="q" value="${esc(r.q("q"))}" placeholder="이름, 주소, 계정, 경로" autocomplete="off" spellcheck="false" maxlength="120">
      <button type="button" class="btn sv-toggle" data-act="target-facets" data-k="facets" aria-expanded="${ui.facets}" aria-controls="sv-filters">필터${n ? ` ${n}` : ""}${icon(ui.facets ? "up" : "down")}</button>
      <div class="sv-filters" id="sv-filters">${pick("stage", "단계", ns.map(s => [s, `${s}단계`]))}${pick("type", "유형", Object.entries(TYPE).filter(([k]) => k === f.type || all.some(t => t.type === k)))}${pick("cred", "접속 계정", creds)}${pick("enabled", "배포 여부", [["1", "배포 대상"], ["0", KIND.out[0]]])}</div>
      ${on ? `<a class="link sv-clear" href="${filterHref(r, f, NONE)}" data-replace data-k="clear">필터 해제</a>` : ""}<span class="sr" data-count>${on ? `${all.length}대 중 ${hits}대` : `전체 ${all.length}대`}</span>
      <div class="sv-end"><select data-change="target-filter" data-v="sort" data-k="sort" aria-label="정렬">${Object.entries(SORT).map(([v, text]) => option(v, text, v === f.sort)).join("")}${BACK[by(f)] ? option(`-${by(f)}`, BACK[by(f)], f.sort[0] === "-") : "<option hidden disabled></option>"}</select>${can() && !ui.pick ? '<button type="button" class="btn" data-act="target-picking" data-k="picking">여러 대 선택</button>' : ""}</div></div>`;
}

/* ---------- 표 ---------- */
// 이름에는 공통 꼬리를 적지 않는다 (머리글에 한 번)
const shown = (t, f) => { const s = short(t.name); return f.q && lower(s).includes(lower(f.q)) ? hl(s, f.q) : esc(s); };
const certText = c => meta(c.id ? num(c.id) : c.fp ? "미등록 인증서" : "", expiry(c.end));
// 상태와 내용. 정상이면 둘 다 빈 글자다. same: 묶음 머리나 다른 칸이 이미 인증서를 말했다
function line(t, same) {
  const l = inLive(t), why = careWhy(t), c = used(t), k = kind(t, false);
  if (l?.x.status === "running") return [st("run", KIND.run[0]), `배포 #${l.d.id}`];
  if (!t.enabled) return [st("out", KIND.out[0]), ["rule", "down", "other"].includes(k) ? KIND[k][0] : same ? "" : certText(c)];
  if (why) return [st(why, STATES[why]), { rule: () => esc(polite(t.problems[0])), down: () => errorText(t.error), other: () => same === "cell" ? "" : expiry(c.end), expired: () => same === "cell" ? "" : certText(c), bare: () => same ? "" : certText(c), none: () => "" }[why]()];
  return same || !c.fp ? ["", ""] : [st(k, stateName(k)), certText(c)];
}
// 묶음의 서버가 함께 쓰는 인증서: 접속되는 서버의 절반이 넘는 것
function common(list) {
  const n = new Map(); for (const t of list) { const { fp } = used(t); if (fp && !t.error) n.set(fp, [...n.get(fp) ?? [], t]); }
  const best = [...n.values()].sort((a, b) => b.length - a.length)[0];
  return best && best.length * 2 > list.length ? { ...used(best[0]), kind: kind(best.find(t => t.enabled) ?? best[0], false) } : null;
}
const sortHead = (key, text) => ({ key, text });
const COL = {
  name: [sortHead("name", "서버")], stage: [sortHead("stage", "단계"), t => `${esc(t.stage)}단계`], addr: ["주소", t => `<span class="mono">${esc(t.host)}${t.port === 443 ? "" : `:${esc(t.port)}`}</span>`], type: ["유형", t => esc(TYPE[t.type] ?? t.type)], cred: ["접속 계정", t => esc(t.credential ?? "")],
  checked: [sortHead("checked", "점검"), t => time(t.checked_at, "say")], cert: ["인증서", t => { const c = used(t); return c.id ? num(c.id) : c.fp ? "미등록" : ""; }], expiry: [sortHead("expiry", "만료"), t => expiry(used(t).end)], state: [sortHead("state", "상태")], note: ["내용"],
};
// 정렬마다의 칸: [넓을 때, 1100px 아래, 상세가 옆에 열렸을 때, 줄이 접히는 폭]. 빠진 칸은 상세에 있다.
// 묶는 정렬(단계, 상태, 만료)에서는 인증서와 만료를 묶음 머리에 적으므로 칸을 두지 않는다
const COLS = Object.fromEntries(Object.entries({
  stage: ["name addr type cred state note", "name addr type state note", "name type state note", "name state note"],
  expiry: ["name addr type cred state note", "name addr type state note", "name type state note", "name state note"],
  state: ["name stage addr type cred note", "name stage addr type note", "name stage note", "name stage note"],
  name: ["name stage type cert expiry state note", "name stage cert expiry state note", "name cert expiry state", "name state note"],
  checked: ["name stage checked cert expiry state note", "name stage checked cert expiry state", "name checked cert state", "name checked state note"],
}).map(([k, v]) => [k, v.map(x => x.split(" "))]));
const colsOf = f => COLS[by(f)][small.matches ? 3 : !wide.matches ? 1 : state.route.params.id ? 2 : 0];

function row(t, r, f, c) {
  const on = r.params.id === t.id, at = esc(oneHref(t.id, r)), cols = colsOf(f), [word, text] = line(t, cols.includes("cert") ? "cell" : !!c && used(t).fp === c.fp);
  const name = ui.pick ? `<label><input type="checkbox" value="${t.id}" data-change="target-pick" data-k="pick:${t.id}"${ui.pick.get(t.id) === t.name ? " checked" : ""}><span class="mono">${shown(t, f)}</span></label>`
    : `<a class="mono" data-row href="${at}" data-k="open:${t.id}" aria-expanded="${on}"${on ? ' data-replace aria-controls="detail"' : ""}>${shown(t, f)}</a>`;
  const cell = k => k === "name" ? "" : `<td class="w-${k}">${k === "state" ? word : k === "note" ? text : COL[k][1](t)}</td>`;
  return `<tr class="${[on ? "on" : "", t.enabled ? "" : "out"].join(" ").trim()}" data-k="t:${t.id}"${ui.pick || on ? "" : ` data-href="${at}"`}><th scope="row" class="w-name" title="${esc(t.name)}">${name}</th>${cols.map(cell).join("")}</tr>`;
}
// 묶음의 머리: 왼쪽에 단계와 대수, 오른쪽에 함께 쓰는 인증서
function group(key, list, f, c) {
  const n = k => list.filter(k).length, fresh = n(t => t.enabled && !t.error && kind(t) === "new"), bad = n(t => careWhy(t) !== undefined), out = n(t => !t.enabled), d = live(), what = by(f);
  const title = what === "stage" ? `${key}단계` : what === "state" ? stateName(key) : key ? `${dot(list[0] && used(list[0]).end)} 만료` : "만료일 없음";
  const facts = meta(`${list.length}대`, what === "expiry" && key ? leftText(used(list[0]).end) : "", what !== "state" && fresh && fresh < list.length ? `최신 ${fresh}` : "", what !== "state" && bad && bad < list.length ? `확인 필요 ${bad}` : "", what !== "state" && out && out < list.length ? `제외 ${out}` : "",
    what === "stage" && d?.status === "held" && holdOf(d.id)?.next === key ? `<a href="#deployments/${d.id}" data-k="gate">배포 #${d.id} 승인 대기</a>` : "");
  const cert = c ? meta(c.id ? `${{ new: "최신 인증서", old: "이전 인증서" }[c.kind] ?? "인증서"} ${num(c.id)}` : "미등록 인증서", what === "expiry" ? "" : expiry(c.end)) : "", all = ui.pick && list.every(t => ui.pick.get(t.id) === t.name);
  return `<tr class="grp" data-k="head"><th scope="rowgroup" colspan="${colsOf(f).length}"><div>${ui.pick ? `<label><input type="checkbox" value="${list.map(t => t.id).join(" ")}" data-change="target-pick" data-k="pickall"${all ? " checked" : ""}><b>${title}</b><span class="sr"> 모두 선택</span></label>` : `<b>${title}</b>`}<p class="facts-l">${facts}</p>${cert ? `<p class="cert">${cert}</p>` : ""}</div></th></tr>`;
}
function rows(list, r, f) {
  const key = { stage: t => t.stage, state: stateOf, expiry: t => used(t).end ? ymd(used(t).end) : "" }[by(f)], parts = new Map();
  if (!key) return `<tbody data-k="g:">${list.map(t => row(t, r, f, null)).join("")}</tbody>`;
  for (const t of list) parts.set(key(t), [...parts.get(key(t)) ?? [], t]);
  return [...parts].map(([k, part]) => { const c = common(part); return `<tbody data-k="g:${k}">${group(k, part, f, c)}${part.map(t => row(t, r, f, c)).join("")}</tbody>`; }).join("");
}
function head(f) {
  const down = f.sort[0] === "-", now1 = by(f);
  const th = k => { const [h] = COL[k], on = h.key === now1; return !h.key ? `<th scope="col" class="w-${k}">${h}</th>` : `<th scope="col" class="w-${k}"${on ? ` aria-sort="${down ? "descending" : "ascending"}"` : ""}><button type="button" class="sort" data-act="target-sort" data-v="${on && !down && h.key !== "stage" ? `-${h.key}` : h.key}" data-k="sort:${h.key}">${h.text}${on ? icon(down ? "down" : "up") : ""}</button>${k === "name" && suffix() ? ` <span class="mono">${esc(suffix())}</span>` : ""}</th>`; };
  return `<thead class="stick"><tr>${colsOf(f).map(th).join("")}</tr></thead>`;
}
function list(r, f) {
  const out = sorted(sift(f), f.sort), wider = f.q && !out.length ? sift({ ...NONE, q: f.q }).length : 0;
  // 상태 거르기는 배포 대상만 센다. 제외한 서버에도 같은 상태가 있으면 알려 준다
  const apart = f.state && f.state !== "care" && !f.enabled ? sift({ ...f, enabled: "0" }).length : 0, apartHref = filterHref(r, f, { enabled: "0" });
  const none = apart ? [`배포 대상 중 ${STATES[f.state]} 없음`, `배포 제외 서버 중 ${STATES[f.state]} ${apart}대`, `<a class="btn" href="${apartHref}" data-replace data-k="apart">배포 제외 ${apart}대 보기</a>`]
    : wider ? ["검색 결과 없음", `다른 필터를 해제하면 ${wider}대`, `<a class="btn" href="${filterHref(r, { ...NONE, q: f.q, sort: f.sort }, {})}" data-replace data-k="wider">${wider}대 보기</a>`] : [f.q ? "검색 결과 없음" : "조건에 맞는 서버 없음", "", `<a class="btn" href="${filterHref(r, f, NONE)}" data-replace data-k="wider">필터 해제</a>`];
  return `${out.length ? `<table class="tbl by-${by(f)}${ui.pick ? " picking" : ""}" aria-label="서버 목록">${head(f)}${rows(out, r, f)}</table>${apart ? `<p class="under">배포 제외 서버 ${apart}대 별도 <a class="link" href="${apartHref}" data-replace data-k="apart">보기</a></p>` : ""}` : empty(...none)}${ui.pick || ui.job || ui.done ? bar(out) : ""}`;
}
function screen(r) {
  const f = asked(r), id = r.params.id, t = id ? target(id) : null;
  if (id && !wide.matches) return t ? `<div class="sv-page">${detail(r, t, "h1")}</div>` : gone404("서버 없음", esc(listHref(r)), "서버 목록");
  if (!hub.s.targets.length) return `<header class="lead"><h1>서버</h1></header>${empty("등록된 서버 없음", can() ? "등록 항목: 이름, 주소, 인증서 경로(IIS는 사이트 이름)" : "운영자나 관리자가 등록", can() ? '<a class="btn main" href="#targets/new" data-k="new">서버 추가</a><a class="btn" href="#targets/import" data-k="import">CSV 가져오기</a>' : "")}`;
  return `<div class="sv">${top(r)}${tools(r, f)}<div class="${id ? "beside" : ""}"><div class="sv-list">${list(r, f)}</div>
    ${id ? `<aside id="detail" aria-labelledby="detail-h">${t ? detail(r, t, "h2") : `<header><h2 id="detail-h">서버 없음</h2><a class="btn small" href="${esc(listHref(r))}" data-k="close">닫기</a><p>${meta(`번호 ${id}`, "삭제되었거나 잘못된 주소")}</p></header>`}</aside>` : ""}</div></div>`;
}

/* ---------- 여러 대 선택 ---------- */
// 고를 때 본 이름을 함께 기억한다. 그사이 이름이 바뀌었거나 지워진 서버는 빠진다
const picked = () => hub.s.targets.filter(t => ui.pick?.get(t.id) === t.name);
ACT["target-picking"] = () => { ui.pick = new Map(); ui.done = null; render(); $('.sv-list [data-change="target-pick"]')?.focus({ preventScroll: true }); say("서버 선택. 아래 줄에서 배포 제외 또는 제외 해제"); };
ACT["target-pick-off"] = () => { ui.pick = null; ui.done = null; render(); $('[data-k="picking"]')?.focus({ preventScroll: true }); };
ACT["target-pick-clear"] = () => { ui.pick = new Map(); render(); };
ACT["target-pick-all"] = () => { for (const t of sift(asked(state.route))) ui.pick.set(t.id, t.name); render(); };
CHANGE["target-pick"] = el => {
  for (const id of el.value.split(" ").map(Number)) if (el.checked && target(id)) ui.pick.set(id, target(id).name); else ui.pick.delete(id);
  ui.done = null; state.ask = null; render();
};
const skipNote = list => { // 진행하거나 승인을 기다리는 배포에서 아직 차례가 오지 않은 서버
  const n = list.filter(isNext).length, d = live(); if (!n) return "";
  return `${d.status === "held" ? "승인 대기 중인" : "진행 중인"} 배포 #${d.id}에서도 ${list.length > 1 ? `${n}대가 ` : ""}제외됩니다.`;
};
const SET = ["배포 제외", "제외 해제"];
function bar(shownList) {
  const job = ui.job, done = ui.done, got = ui.pick ? picked() : [], off = closed(), dock = html => `<div class="dock sv-bar" data-k="bar">${html}</div>`;
  if (job) return dock(`<p class="say"><b>${SET[job.on ? 1 : 0]} 중</b> <span class="mute">${job.n}/${job.total}</span></p><button type="button" class="btn end" data-act="target-job-stop" data-k="stop"${job.stop ? ' aria-disabled="true"' : ""}>${job.stop ? "중단 중" : "중단"}</button>`);
  const result = done ? `${done.ok && !done.bad.length && !done.rest.length ? `<p class="say"><b>${done.ok}대 ${SET[done.on ? 1 : 0]} 완료</b></p>` : ""}${done.bad.length ? note("fail", `${done.ok ? `${done.ok}대 완료, ` : ""}${done.bad.length}대 실패<ul>${done.bad.map(([name, why]) => `<li><span class="mono">${esc(short(name))}</span> ${esc(why)}</li>`).join("")}</ul>`) : ""}${done.rest.length ? note("warn", `${done.ok && !done.bad.length ? `${done.ok}대 완료, ` : ""}${done.rest.length}대 중단: <span class="mono">${done.rest.map(n => esc(short(n))).join(", ")}</span>`) : ""}` : "";
  for (const on of [0, 1]) {
    const key = `targets-set:${on}`; if (!asking(key)) continue;
    const list = got.filter(t => t.enabled !== !!on), same = got.length - list.length, ruled = list.filter(t => t.problems.length).length, next = on ? list.filter(isNext).length : 0;
    return dock(askBox({ key, token: token(got), cls: "", yes: `${list.length}대 ${SET[on]}`, title: `${list.length}대 ${SET[on]}`,
      body: `<p class="sv-names mono" tabindex="0" role="group" aria-label="대상 서버">${names(list, 300)}</p><p>${on ? `다음 배포부터 새 인증서가 배포됩니다.${next ? ` 배포 #${live().id}에 남은 ${next}대는 이번 배포부터입니다.` : ""}` : `해제 전까지 새 인증서가 배포되지 않습니다. ${skipNote(list)}`}</p>${on && ruled ? `<p class="bad">설정 오류 ${ruled}대는 해제 불가</p>` : ""}${same ? `<p class="mute">이미 ${on ? "배포 대상인" : "제외된"} ${same}대는 그대로</p>` : ""}` }));
  }
  if (!ui.pick) return dock(`${result}<button type="button" class="btn end" data-act="target-pick-off" data-k="off">닫기</button>`);
  const hidden = got.filter(t => !shownList.includes(t)).length, lost = ui.pick.size - got.length, set = on => { const n = got.filter(t => t.enabled !== !!on).length; return askButton({ key: `targets-set:${on}`, token: token(got), text: SET[on], off: off || !n ? "sv-bar-why" : "" }); };
  const facts = meta(hidden && `필터 밖 ${hidden}대 포함`, lost && `삭제되거나 이름이 바뀐 ${lost}대 제외`, off ? off : got.length && got.every(t => t.enabled) ? "모두 배포 대상" : got.length && got.every(t => !t.enabled) ? "모두 배포 제외" : "");
  return dock(`${result}<p class="say" aria-live="polite"><b>${got.length ? `${got.length}대 선택` : "서버 선택"}</b> <span class="mute" id="sv-bar-why">${facts}</span></p>
    <p class="acts links"><button type="button" class="link" data-act="target-pick-all" data-k="all">${shownList.length}대 모두 선택</button>${got.length ? '<button type="button" class="link" data-act="target-pick-clear" data-k="none">선택 해제</button>' : ""}</p><p class="acts">${set(0)}${set(1)}<button type="button" class="btn" data-act="target-pick-off" data-k="off">닫기</button></p>`);
}
const token = list => list.map(t => `${t.id}:${t.name}:${t.enabled ? 1 : 0}`).join("|");
ACT["target-job-stop"] = () => { if (ui.job) { ui.job.stop = true; render(); } };
// 허브에는 한 대씩 바꾸는 길뿐이다. 차례로 보내고, 거부된 것은 까닭과 함께 남긴다. 허브가 답하지 않으면 거기서 멈춘다
DO["targets-set"] = async raw => {
  const on = raw === "1", list = picked().filter(t => t.enabled !== on).map(t => [t.id, t.name]), job = ui.job = { on, total: list.length, n: 0, stop: false }, bad = [];
  const hold = () => { if ([document.body, $("#view")].includes(document.activeElement)) $(".sv-bar button")?.focus({ preventScroll: true }); }; // 누른 단추가 사라져도 포커스는 막대에 남는다
  let ok = 0, at = 0; state.ask = null; render(); hold();
  for (; at < list.length && !job.stop; at++) {
    const [id, name] = list[at];
    try { const out = await send(`/targets/${id}/enabled`, [["name", name], ["enabled", on ? "1" : "0"]]); if (out.ok) ok++; else bad.push([name, spoken(out), id]); }
    catch (e) { bad.push([name, e.message, id]); if (!e.status || e.status === 401) { at++; break; } }
    job.n = at + 1; refresh();
  }
  const rest = list.slice(at); ui.job = null; ui.done = { on, ok, bad, rest: rest.map(x => x[1]) };
  ui.pick = new Map([...bad.map(([name, , id]) => [id, name]), ...rest]); // 못 바꾼 것만 고른 채로 둔다
  if (!ui.pick.size) ui.pick = null;
  refresh(); hold();
  const text = `${ok}대 ${SET[on ? 1 : 0]} 완료${bad.length ? `, ${bad.length}대 실패` : ""}`;
  if (/^targets(\/\d+)?$/.test(state.route.path)) say(text); else toast(text, { kind: bad.length ? "fail" : "ok", link: ["#targets", "서버 목록"] });
};

/* ---------- 상세 ---------- */
// 상태 한 줄과, 지금 볼 사실: 걸려 있는 배포, 배포 뒤에 바뀐 것, 마지막 배포의 실패
function verdict(t, d) {
  const l = inLive(t), under = kind(t, false), k = t.enabled ? careWhy(t) ?? under : !t.error && expired(t) && under !== "rule" ? "expired" : under, past = d?.history ?? [], out = [];
  const since = t.error && d?.alerts.find(a => a.label === KIND.down[0])?.first_seen, run = l?.x.status === "running";
  out.push(run ? meta(st("run", KIND.run[0]), depLink(l.d.id), `인증서 ${num(l.d.version_id)}`) : meta(t.enabled ? "" : st("out", KIND.out[0]), st(k, stateName(k)), t.error ? errorText(t.error) : "", since ? `${sayWhen(since)} 발생` : ""));
  if (l?.x.status === "pending") out.push(t.enabled && !t.problems.length ? meta(depLink(l.d.id), `${l.x.stage}단계 ${holdOf(l.d.id)?.next === l.x.stage ? "승인 대기" : "대기"}`, `인증서 ${num(l.d.version_id)}`) : meta(depLink(l.d.id), "미배포 예정"));
  const done = past.find(h => h.status === "success" && h.fp_after && h.at), tried = past.find(h => ["success", "failed"].includes(h.status));
  if (done && !t.error && t.fp && t.version === null && done.fp_after !== t.fp) out.push(`${depLink(done.deployment_id)} 이후 변경됨`);
  if (tried?.status === "failed" && !run && used(t).id !== tried.version_id) out.push(meta(`<span class="bad">배포 #${tried.deployment_id} 실패</span>`, tried.at ? sayWhen(tried.at) : "", `<a href="#deployments/${tried.deployment_id}${tried.has_log ? `/log/${tried.result_id}` : ""}" data-k="failed">${tried.has_log ? "로그 보기" : "배포 보기"}</a>`));
  return out.map((p, i) => `<p${i ? "" : ' class="first"'}>${p}</p>`).join("");
}
// 상황이 이미 풀려 다음 점검에서 닫힐 알림인가
const settled = (a, t, d) => !t.error && !!t.fp && (a.label === KIND.down[0] || (/만료/.test(a.label) ? left(used(t).end) > SOON : d.history.find(h => h.status === "success" && h.fp_after)?.fp_after === used(t).fp));
const fact = (dt, dd) => dd ? `<dt>${dt}</dt><dd>${dd}</dd>` : "";
const mono = v => v ? `<code>${esc(v)}</code>` : "";
function settings(t) {
  const p = t.params, s = t.type === "script" ? data("/api/scripts")?.rows.find(x => x.name === p.script) : null, missing = '<span class="mute">미입력</span>';
  if (t.type === "iis") return fact("IIS 사이트", p.iis_site ? esc(p.iis_site) : missing) + fact("PFX 형식", p.pfx_legacy ? "이전 형식 (Windows Server 2016 이하)" : "기본");
  if (t.type === "script") return fact("스크립트", !p.script ? missing : s ? `<a href="#scripts/${encodeURIComponent(s.name)}">${esc(s.title)}</a><br>${mono(s.name)}` : mono(p.script))
    + Object.entries(p.values ?? {}).filter(([, v]) => v).map(([k, v]) => { const x = s?.params.find(x => x.name === k); return fact(esc(x?.label ?? k), x?.kind === "secret" ? `접속 계정 ${esc(v)}의 암호` : x?.kind === "path" || v[0] === "/" ? path(v) : esc(v)); }).join("");
  return fact("인증서 경로", p.cert_path ? path(p.cert_path) : missing) + fact("개인키 경로", p.key_path ? path(p.key_path) : missing) + fact("설정 검사", mono(p.cert_test_cmd) || missing) + fact("서비스", mono(p.cert_service) || missing);
}
// 이 서버에 배포할 인증서. 배포가 걸려 있거나, 접속되지 않거나, 이미 쓰고 있으면 없다
const offer = t => { const w = want(t); return can() && t.enabled && !t.problems.length && !t.error && !live() && w && !gone(w.not_after) && used(t).fp !== w.fp ? w : null; };
// 이 서버만 고른 채로 배포 준비를 연다. 고른 서버는 배포 준비 화면이 state.ui.prep[인증서 번호].picked 에서 읽는다
ACT["target-deploy"] = el => {
  const [id, v] = el.dataset.v.split(":").map(Number), t = target(id); if (!t) return;
  (state.ui.prep ??= {})[v] = { picked: new Map([[t.id, t.name]]), find: "", said: "", at: null, scope: null };
  go(`#certs/${v}/deploy?scope=selected`);
};
const PAST = 6;
function history(t, d) {
  const line = x => { const [word, m] = RES[x.status] ?? [esc(x.status), ""], href = `#deployments/${x.deployment_id}${x.has_log ? `/log/${x.result_id}` : ""}`; return `<tr data-k="h:${x.result_id}" data-href="${href}"><th scope="row"><a class="mono" href="${href}" data-k="past:${x.result_id}">#${x.deployment_id}</a></th><td>${x.status === "success" ? word : st(m, word)}</td><td>${num(x.version_id)}</td><td class="mute">${time(x.at)}</td></tr>`; };
  const table = (list, label) => `<table class="tbl sv-past" aria-label="${label}"><thead><tr><th scope="col">배포</th><th scope="col">결과</th><th scope="col">인증서</th><th scope="col">시각</th></tr></thead><tbody>${list.map(line).join("")}</tbody></table>`;
  const old = d.history.slice(PAST), rest = d.history_total - PAST;
  return `${d.history.length ? table(d.history.slice(0, PAST), "배포 기록") : '<p class="mute">배포 기록 없음</p>'}${old.length ? `<details class="sv-more" data-k="older"><summary>이전 기록 ${rest}건${fold}</summary>${table(old, "이전 배포 기록")}${d.history_total > d.history.length ? `<p class="under">최근 ${d.history.length}건까지 표시</p>` : ""}</details>` : ""}${d.other_names ? `<p class="under">이전 이름의 기록 ${d.other_names}건 <a class="link" href="#deployments" data-k="others">배포 목록</a></p>` : ""}`;
}
function detail(r, t, h) {
  const url = `/api/targets/${t.id}`, d = data(url)?.name === t.name ? data(url) : null, b = base(), off = closed(), c = used(t), v = certOf(c.fp), w = offer(t), key = `target-set:${t.id}:${t.enabled ? 0 : 1}`, one = { key, token: `${t.enabled ? 1 : 0}:${t.name}` };
  const close = `href="${esc(listHref(r))}" data-k="close"`, alerts = (d?.alerts ?? []).filter(a => !(t.error && a.label === KIND.down[0])), stuck = !t.enabled && t.problems.length, l = inLive(t);
  const change = !can() ? "" : asking(key) ? askBox({ ...one, cls: "", yes: SET[t.enabled ? 0 : 1], title: t.enabled ? "이 서버를 배포에서 제외" : "이 서버의 배포 제외 해제",
    body: t.enabled ? `해제 전까지 새 인증서가 배포되지 않습니다.${c.end && !gone(c.end) ? ` 현재 인증서는 ${dot(c.end)} 만료.` : ""} ${skipNote([t])}` : l?.x.status === "pending" ? `배포 #${l.d.id} ${l.x.stage}단계부터 배포됩니다.` : "다음 배포부터 새 인증서가 배포됩니다." })
    : `<p class="acts">${w ? `<button type="button" class="btn${["old", "other", "expired"].includes(stateOf(t)) ? " main" : ""}" data-act="target-deploy" data-v="${t.id}:${w.id}" data-k="deploy"${off ? ' aria-disabled="true" aria-describedby="sv-off"' : ""}>#${w.id} 배포 준비</button>` : ""}<a class="btn" href="${esc(oneHref(t.id, r, "/edit"))}" data-k="edit">설정 수정</a>${askButton({ ...one, text: SET[t.enabled ? 0 : 1], off: off || stuck ? "sv-off" : "" })}</p>${off || stuck ? `<p class="under" id="sv-off">${off ?? "설정 오류를 고친 뒤 해제 가능"}</p>` : ""}`;
  const facts = meta(`<span class="mono">${esc(t.host)}:${esc(t.port)}</span>`, esc(TYPE[t.type] ?? t.type), `${esc(t.stage)}단계`);
  return `${h === "h1" ? `<header class="lead"><p class="crumb"><a ${close}>서버</a></p><h1 id="detail-h">${fullName(t.name)}</h1><p>${facts}</p></header>` : `<header><h2 id="detail-h">${fullName(t.name)}</h2><a class="btn small" ${close}>닫기</a><p>${facts}</p></header>`}
    <div class="sv-say">${verdict(t, d)}${t.error ? `<p class="sv-raw"><span class="sr">오류 원문 </span><code>${esc(t.error)}</code></p>` : ""}</div>
    ${t.problems.length ? `<div class="sv-note" data-k="rule">${note("fail", `설정 오류로 배포 불가<ul>${t.problems.map(x => `<li>${esc(polite(x))}</li>`).join("")}</ul>${t.enabled ? "<p>고치거나 제외하기 전까지 이 서버가 포함된 배포는 시작되지 않습니다.</p>" : ""}`)}</div>` : ""}
    ${t.covered === false ? `<div class="sv-note" data-k="bare">${note("warn", `최신 인증서 ${certLink(b.id)}에 이 서버 이름 없음.${t.enabled ? ` 이 서버가 포함되면 #${b.id} 배포가 시작되지 않습니다.` : ""}`)}</div>` : ""}
    ${change ? `<div class="sv-act" data-k="act">${change}</div>` : ""}
    <section data-k="cert"><h3>${t.error ? "마지막 확인 인증서" : "사용 인증서"}</h3><dl class="facts">${fact("인증서", !c.fp ? '<span class="mute">확인 안 됨</span>' : v ? `<a href="#certs/${v.id}" data-k="cert-go"><span class="mono">#${v.id} ${esc(v.cn)}</span></a>` : c.id === null ? "미등록 인증서" : num(c.id))}${fact("만료", expiry(c.end))}${fact(t.error ? "접속 시도" : "점검", `${t.checked_at ? time(t.checked_at, "say") : '<span class="mute">없음</span>'}${can() ? ` ${scanButton("전체 점검", "link sv-scan", "scan-one")}` : ""}`)}
      ${b && c.id !== b.id ? fact("최신 인증서", `${certLink(b.id)}${t.covered === false ? "" : ` <span class="mute">${dot(b.not_after)} 만료</span>`}`) : ""}${alerts.length ? fact("알림", alerts.map(a => `<span class="sv-alert">${esc(a.label)} <span class="mute">${settled(a, t, d) ? "다음 점검에서 해제" : `${sayWhen(a.first_seen)} 발생`}</span></span>`).join("")) : ""}${c.fp ? fact("SHA-256", `${fpHTML(c.fp)} ${copyButton("SHA-256 지문", c.fp)}`) : ""}</dl></section>
    <section data-k="set"><h3>배포 설정</h3><dl class="facts">${fact("접속 계정", t.credential ? esc(t.credential) : t.type === "iis" ? '<span class="bad">없음</span>' : "허브 기본 SSH 설정")}${settings(t)}</dl></section>
    <section data-k="past"><h3>배포 기록</h3>${d ? history(t, d) : waiting(url)}</section>`;
}
DO["target-set"] = async (raw, seenAs) => {
  const [id, on] = raw.split(":"), name = seenAs.slice(2), out = await send(`/targets/${id}/enabled`, [["name", name], ["enabled", on]]);
  if (out.ok) toast(`${short(name)} ${on === "1" ? "배포 제외 해제" : "배포 제외"}`, { kind: "ok" }); else tell(out);
};

const reveal = id => { const e = $(`[data-k="open:${id}"]`)?.closest("tr"), b = e?.getBoundingClientRect(); if (b && (b.top < 160 || b.bottom > innerHeight)) e.scrollIntoView({ block: "center" }); };
const LIST = {
  nav: "targets", html: screen,
  title: r => r.params.id ? short(target(r.params.id)?.name ?? "서버") : "서버",
  needs: r => { const t = target(r.params.id), d = live(); return [t && `/api/targets/${t.id}`, d && `/api/deployments/${d.id}`, t?.type === "script" && can() && "/api/scripts"]; },
  key: r => wide.matches ? "targets" : r.path,
  back: r => r.params.id ? listHref(r) : null,
  follow: r => wide.matches && !!r.params.id,
  // 상세를 열어도 포커스는 그 줄에 둔다: 바로 ↑↓ 로 옆 서버를 볼 수 있고, Tab 을 누르면 상세로 들어간다. 닫으면 열었던 줄로 돌아온다
  focus(r, from) {
    const id = r.params.id, was = Number(from.match(/^targets\/(\d+)$/)?.[1]), row = n => $(`[data-k="open:${n}"]`) ? `[data-k="open:${n}"]` : null;
    if (state.ui.arrow) return null;
    if (id) return wide.matches ? row(id) ?? "#detail h2" : null;
    if (was && !wide.matches) queueMicrotask(() => reveal(was));
    return was ? row(was) ?? "h1" : null;
  },
  after(root, r, fresh) {
    const id = r.params.id, side = $("#detail", root);
    if (side && ui.shown !== id) side.scrollTop = 0;
    if (fresh && side) queueMicrotask(() => reveal(id)); // 다른 화면이나 주소로 바로 왔을 때
    ui.shown = id;
  },
};
view("targets", LIST);
view("targets/:id", LIST);
// 줄과 옆 상세를 Tab 으로 잇는다. 그 사이의 다른 줄을 지나지 않는다
document.addEventListener("keydown", e => {
  const id = state.route?.def === LIST || state.route?.def.html === screen ? state.route.params.id : null;
  if (e.key !== "Tab" || e.ctrlKey || e.altKey || e.metaKey || !id || !wide.matches) return;
  const row = $(`[data-k="open:${id}"]`), first = $("#detail a, #detail button"); if (!row || !first) return;
  const to = !e.shiftKey && e.target === row ? first : e.shiftKey && e.target === first ? row : null;
  if (to) { e.preventDefault(); to.focus(); }
});

/* ---------- 추가와 수정 ---------- */
const FORM = "/api/target-form"; // 고를 수 있는 접속 계정, 허용된 폴더와 명령. 양식을 열 때마다 새로 읽는다
const area = k => k === "iis" || k === "script" ? k : "linux"; // 유형마다 보이는 칸
const shape = t => JSON.stringify([t.name, t.host, t.port, t.type, t.stage, t.enabled, t.credential, t.params]);
// 이번에 연 양식. 연 때의 이름과 설정을 기억해, 그사이 다른 사람이 바꾼 것을 알아챈다
function opened(r) {
  if (ui.form?.r !== r) { const t = target(r.params.id); ui.form = { r, id: r.params.id, name: t?.name, was: t && shape(t), old: t && items(t) }; hub.data.delete(FORM); }
  return ui.form;
}
// 견줄 항목: {칸 이름: [항목, 값]}. 칸 이름은 양식과 같다
const ITEM = { host: "주소", port: "포트", type: "유형", stage: "단계", enabled: "배포", credential: "접속 계정", cert_path: "인증서 경로", key_path: "개인키 경로", cert_test_cmd: "설정 검사 명령", cert_service: "서비스 이름", iis_site: "IIS 사이트 이름", pfx_legacy: "PFX 이전 형식", script: "스크립트" };
const spell = (k, v) => k === "type" ? TYPE[v] ?? v : k === "enabled" ? v ? "배포 대상" : KIND.out[0] : k === "pfx_legacy" ? v ? "사용" : "사용 안 함" : String(v ?? "");
const items = t => ({ ...Object.fromEntries(Object.keys(ITEM).map(k => [k, spell(k, k in t ? t[k] : t.params[k])])), ...Object.fromEntries(Object.entries(t.params.values ?? {}).map(([k, v]) => [`p:${k}`, String(v)])) });
const itemName = k => ITEM[k] ?? data("/api/target-form")?.scripts.flatMap(s => s.params).find(x => `p:${x.name}` === k)?.label ?? k.slice(2);
const moved = t => { const now1 = items(t), was = ui.form.old; return [...new Set([...Object.keys(was), ...Object.keys(now1)])].filter(k => (was[k] ?? "") !== (now1[k] ?? "")).map(k => ({ k, was: was[k] ?? "", now: now1[k] ?? "" })); };
const blank = v => v ? esc(v) : '<span class="mute">빈 칸</span>';

const field = (name, label, control, { must = "", help = "", cls = "" } = {}) => `<div class="field ${cls}" data-f="${esc(name)}"><label for="tf-${esc(name)}">${label}${must ? ` <span class="mute">${must}</span>` : ""}</label>${control}${help ? `<p class="help" id="tf-${esc(name)}-h">${help}</p>` : ""}</div>`;
const input = (name, value, extra = "", help = true) => `<input id="tf-${esc(name)}" name="${esc(name)}" value="${esc(value)}" autocomplete="off" spellcheck="false"${help ? ` aria-describedby="tf-${esc(name)}-h"` : ""} ${/type=/.test(extra) ? "" : 'type="text" '}${extra}>`;
const select = (name, options, extra = "", help = true) => `<select id="tf-${esc(name)}" name="${esc(name)}"${help ? ` aria-describedby="tf-${esc(name)}-h"` : ""} ${extra}>${options}</select>`;

// 유형에 따라 고를 수 있는 접속 계정과 설정 검사 명령이 다르다. 저장된 명령이 허용 목록에 없어도 보인다.
// cred 가 undefined 면 아직 정하지 않은 것이다: 계정이 하나뿐이면 그것을 미리 고른다
function typeFields(k, cred, cmd) {
  const f = data(FORM), known = f.test_cmds[k] ?? [], basic = f.defaults[k]?.cert_test_cmd, creds = f.credentials.filter(c => c.kind === (k === "iis" ? "winrm" : "ssh"));
  if (k === "script") cmd = "";
  if (cred === undefined && creds.length === 1) cred = creds[0].name;
  return {
    credential: option("", k === "iis" ? "선택" : "허브 기본 SSH 설정") + creds.map(c => option(c.name, `${c.name} (${c.username})`, c.name === cred)).join(""),
    cert_test_cmd: option("", `${basic ?? ""} (기본)`) + (cmd && !known.includes(cmd) ? option(cmd, `${cmd} (허용 목록에 없음)`, true) : "") + known.filter(c => c !== basic).map(c => option(c, c, c === cmd)).join(""),
  };
}
const credHelp = k => k !== "iis" || data(FORM).credentials.some(c => c.kind === "winrm") ? "" : `등록된 Windows 계정 없음. ${isAdmin() ? '<a href="#credentials/new">접속 계정 추가</a>' : "관리자가 접속 계정 추가 필요"}`;
const serviceHelp = k => `인증서 교체 후 reload할 서비스. 비우면 <code>${esc(data(FORM).defaults[k]?.cert_service ?? "")}</code>`;
// 고른 스크립트가 받겠다고 선언한 값의 칸. 이름은 "p:이름" 이고, 보낼 때 script_params 하나로 묶는다
function scriptFields(name, values = {}) {
  const f = data(FORM), s = f.scripts.find(x => x.name === name);
  if (!s) return "";
  if (s.problem) return note("fail", `사용할 수 없는 스크립트. ${esc(polite(s.problem))}`);
  if (!s.enabled) return note("fail", "사용 안 함으로 설정된 스크립트. 다른 스크립트를 선택하세요.");
  return s.params.map(x => {
    let v = values[x.name] || x.default; const id = `p:${x.name}`, must = x.optional ? "선택" : x.default ? "" : "필수";
    const pick = (list, first) => select(id, first + (v && !list.includes(v) ? option(v, `${v} (목록에 없음)`, true) : "") + list.map(o => option(o, o, o === v)).join(""));
    if (x.kind === "choice") return field(id, esc(x.label), pick(x.values, x.default ? "" : option("", "선택")), { must, help: esc(x.help) });
    if (x.kind === "secret") {
      const list = f.credentials.filter(c => c.kind === "script").map(c => c.name);
      if (!v && !x.optional && list.length === 1 && !ui.form.id) v = list[0];
      return field(id, esc(x.label), pick(list, option("", list.length ? x.optional ? "없음" : "선택" : "등록된 스크립트 암호 없음")), { must, help: [esc(x.help), list.length ? "접속 계정에 등록된 스크립트 암호" : isAdmin() ? '<a href="#credentials/new">스크립트 암호 추가</a>' : "관리자가 스크립트 암호 추가 필요"].filter(Boolean).join(". ") });
    }
    return field(id, esc(x.label), input(id, v, x.kind === "path" ? 'class="mono"' : ""), { must, help: [esc(x.help), x.kind === "path" ? `허용 폴더 <code>${x.dirs.map(esc).join("</code> <code>")}</code>${x.ext.length ? `<br>확장자 <code>${x.ext.map(esc).join("</code> <code>")}</code>` : ""}` : ""].filter(Boolean).join("<br>") });
  }).join("");
}
// 스크립트를 바꿔 고를 때 넣을 값: 이름이 같으면 비운 것까지 그대로 옮긴다. 새 스크립트가 받지 않는 값은 버린다
function carried(name, kept, params = {}) {
  const f = data(FORM), s = f.scripts.find(x => x.name === name), old = params.values ?? {}, secrets = f.credentials.filter(c => c.kind === "script").map(c => c.name);
  const fits = (x, v) => v && (x.kind === "choice" ? x.values.includes(v) : x.kind !== "secret" || secrets.includes(v));
  return Object.fromEntries((s?.params ?? []).map(x => [x.name, kept[x.name] === "" ? "" : [kept[x.name], old[x.name]].find(v => fits(x, v)) ?? (name === params.script ? old[x.name] : "")]));
}
function setType(form, k) {
  // 접속 계정: 접속 방법이 같으면 고른 그대로 두고, 달라지면 저장된 것으로 돌아간다. 명령: 원래 유형이면 저장된 것
  const t = target(ui.form.id), win = x => x === "iis", same = win(form.dataset.type ?? t?.type) === win(k);
  form.dataset.type = k;
  for (const [name, html] of Object.entries(typeFields(k, same ? form.elements.credential.value : t && win(t.type) === win(k) ? t.credential : undefined, t?.type === k ? t.params.cert_test_cmd : ""))) form.elements[name].innerHTML = html;
  for (const b of $$("[data-for]", form)) b.hidden = b.dataset.for !== area(k);
  $("#tf-credential-h", form).innerHTML = credHelp(k); if (area(k) === "linux") $("#tf-cert_service-h", form).innerHTML = serviceHelp(k);
}
CHANGE["target-type"] = el => { setType(el.form, el.value); keepDraft(el.form); };
const given = form => Object.fromEntries([...new FormData(form)].filter(([k]) => k.startsWith("p:")).map(([k, v]) => [k.slice(2), v]));
CHANGE["target-script"] = el => { $("#script-fields", el.form).innerHTML = scriptFields(el.value, carried(el.value, given(el.form), target(ui.form.id)?.params)); keepDraft(el.form); };
ACT["target-stage"] = el => { const e = $("#tf-stage"); e.value = el.dataset.v; keepDraft(e.form); e.focus(); };

function formHTML(t, f) {
  const p = t?.params ?? {}, k = Object.hasOwn(TYPE, t?.type) ? t.type : "nginx", o = ui.form, pick = typeFields(k, t ? t.credential : undefined, p.cert_test_cmd), all = hub.s.targets, held = t && inLive(t)?.x.status === "pending";
  const part = (title, fields) => `<section class="sec"><h2>${title}</h2><div class="form">${fields}</div></section>`, show = x => area(k) === x ? "" : " hidden";
  const key = `target:${o.id ? `${o.id}:${esc(o.name)}` : "new"}`;
  return `<form id="target-form" class="tf" novalidate autocomplete="off" data-keep="${key}" data-draft="${key}">
    ${part("접속", `${field("name", "이름", input("name", t?.name ?? "", 'maxlength="253"'), { must: "필수", help: t ? `이름, 주소, 포트를 바꾸면 점검 결과가 지워집니다${held ? `. 이름을 바꾸면 배포 #${live().id}에서도 제외됩니다` : ""}` : "브라우저로 접속하는 도메인. 예: app1.example.com" })}
      <div class="tf-pair">${field("host", "주소", input("host", t?.host ?? "", 'maxlength="253"'), { help: "비우면 이름으로 접속" })}${field("port", "포트", input("port", t?.port ?? 443, 'type="number" min="1" max="65535"', false))}</div>
      <fieldset class="field" data-f="type"><legend class="lab">유형</legend><div class="tf-types">${Object.entries(TYPE).map(([v, text]) => `<label class="check"><input type="radio" name="type" value="${v}" data-change="target-type"${v === k ? " checked" : ""} aria-describedby="tf-type-h"><span>${text}</span></label>`).join("")}</div><p class="help" id="tf-type-h">스크립트: Tomcat, HAProxy 등 그 밖의 Linux 서버</p></fieldset>
      <div class="field" data-f="credential"><label for="tf-credential">접속 계정</label>${select("credential", pick.credential)}<p class="help" id="tf-credential-h">${credHelp(k)}</p></div>`)}
    ${part(`<span data-for="linux"${show("linux")}>인증서 경로</span><span data-for="iis"${show("iis")}>IIS 사이트</span><span data-for="script"${show("script")}>배포 스크립트</span>`, `
      <div class="form" data-for="linux"${show("linux")}>
        ${field("cert_path", "인증서 경로", input("cert_path", p.cert_path ?? "", 'class="mono"'), { must: "필수", help: "웹서버 설정에 지정된 fullchain 파일. 예: <code>/etc/nginx/ssl/site.fullchain.pem</code>" })}
        ${field("key_path", "개인키 경로", input("key_path", p.key_path ?? "", 'class="mono"'), { must: "필수", help: "예: <code>/etc/nginx/ssl/site.key</code>" })}
        <details class="tf-rules" data-k="rules"><summary>허용 폴더와 경로 규칙${fold}</summary><ul class="mono">${f.cert_dirs.map(x => `<li>${esc(x)}</li>`).join("")}</ul><ul>${f.path_rules.map(x => `<li>${esc(polite(x).replace(/·/g, ", "))}</li>`).join("")}</ul></details>
        ${field("cert_test_cmd", "설정 검사 명령", select("cert_test_cmd", pick.cert_test_cmd, 'class="mono"'), { help: "교체 후 실행. 실패하면 이전 인증서로 복구" })}
        ${field("cert_service", "서비스 이름", input("cert_service", p.cert_service ?? "", 'class="mono" list="tf-services"'), { help: serviceHelp(area(k) === "linux" ? k : "nginx") })}<datalist id="tf-services">${[...new Set(Object.values(f.services).flat())].map(x => `<option value="${esc(x)}"></option>`).join("")}</datalist></div>
      <div class="form" data-for="iis"${show("iis")}>${field("iis_site", "IIS 사이트 이름", input("iis_site", p.iis_site ?? ""), { must: "필수", help: "IIS 관리자에 표시된 이름. 이 사이트의 HTTPS 바인딩에 연결. 예: Default Web Site" })}
        <div class="field"><label class="check"><input type="checkbox" name="pfx_legacy"${p.pfx_legacy ? " checked" : ""} aria-describedby="tf-pfx-h"><span>Windows Server 2016 이하</span></label><p class="help in" id="tf-pfx-h">이전 형식으로 암호화한 PFX 사용</p></div></div>
      <div class="form" data-for="script"${show("script")}>
        ${field("script", "스크립트", select("script", option("", "선택") + (p.script && !f.scripts.some(s => s.name === p.script) ? option(p.script, `${p.script} (${f.scripts_problem ? "읽을 수 없음" : "폴더에 없음"})`, true) : "") + f.scripts.filter(s => s.enabled || s.name === p.script).map(s => option(s.name, `${s.title} (${s.enabled ? s.name : "사용 안 함"})`, s.name === p.script)).join(""), 'data-change="target-script"'), { must: "필수", help: f.scripts_problem ? `<span class="bad">${esc(polite(f.scripts_problem))}</span>` : f.scripts.length ? "허브의 scripts 폴더에 있는 파일" : "허브의 scripts 폴더에 .sh 파일 없음" })}
        <div class="form" id="script-fields">${scriptFields(p.script, p.values)}</div></div>`)}
    ${part("배포", `<div class="field" data-f="stage"><label for="tf-stage">단계</label>${input("stage", t?.stage ?? 1, 'type="number" min="0" max="99"')}<p class="help" id="tf-stage-h">0~99, 낮은 단계부터 배포. 가장 낮은 단계는 한 대씩 배포하므로 시험 서버용</p>
        ${all.length ? `<ul class="tf-stages" aria-label="단계별 서버">${stages(all).map(n => { const list = all.filter(x => x.stage === n); return `<li><button type="button" class="link" data-act="target-stage" data-v="${n}">${n}단계</button><span>${list.length}대</span><span class="mute mono clip">${list.slice(0, 4).map(x => esc(short(x.name))).join(", ")}</span></li>`; }).join("")}</ul>` : ""}</div>
      <div class="field"><label class="check"><input type="checkbox" name="enabled"${!t || t.enabled ? " checked" : ""} aria-describedby="tf-enabled-h"><span>배포 대상</span></label><p class="help in" id="tf-enabled-h">해제하면 모든 배포에서 제외</p></div>`)}
    <div class="form-err" id="tf-err" role="alert"></div>
  </form>`;
}
function formScreen(r) {
  const o = opened(r), id = o.id, t = id ? target(id) : null, f = data(FORM), back = id ? oneHref(id, r) : listHref(r), off = closed(), del = `target-del:${id}`, over = `target-save:${id}`;
  if (id && o.name === undefined) return gone404("서버 없음", esc(listHref(r)), "서버 목록");
  const top = `<header class="lead"><p class="crumb"><a href="${esc(listHref(r))}" data-k="list">서버</a>${id ? ` / <a href="${esc(back)}" data-k="one" class="mono">${esc(short(o.name))}</a>` : ""}</p><h1>${id ? "서버 설정 수정" : "서버 추가"}</h1></header>`;
  if (!f) return `<div class="sv-form">${top}${waiting(FORM)}</div>`;
  const lost = id && t?.name !== o.name, link = (act, text) => `<button type="button" class="link" data-act="${act}" data-k="${act}">${text}</button>`, diff = id && !lost && o.was !== shape(t) ? moved(t) : [];
  const news = lost ? note("fail", t ? `다른 사용자가 이름 변경: <span class="mono">${esc(t.name)}</span>. 이 내용은 저장할 수 없습니다.` : "삭제된 서버. 이 내용은 저장할 수 없습니다.", t ? link("target-reopen", "현재 설정 불러오기") : "")
    : asking(over) ? "" : diff.length ? note("warn", `다른 사용자가 변경: ${diff.map(x => `${esc(itemName(x.k))} ${blank(x.was)} → <b>${blank(x.now)}</b>`).join(", ")}`, link("target-merge", "변경된 값 반영"))
    : o.draft ? note("info", o.merged ? "변경된 값 반영됨, 내 입력은 유지" : "저장하지 않은 입력 복원됨", link("target-reopen", "지우기")) : "";
  const l = t && inLive(t), ask = id && asking(del) ? askBox({ key: del, token: o.name, cls: "danger", title: `<span class="mono">${esc(short(o.name))}</span> 삭제`, yes: "서버 삭제", body: `되돌릴 수 없습니다. 배포 기록과 서버에 설치된 인증서는 남습니다.${l?.x.status === "pending" ? ` 배포 #${l.d.id}에서도 제외됩니다.` : ""}` })
    : id && asking(over) && t ? askBox({ key: over, token: shape(t), cls: "", title: `입력하는 동안 변경된 항목 ${o.clash.length}개`, yes: "내 입력으로 저장",
      body: `<table class="tbl tf-clash"><thead><tr><th scope="col">항목</th><th scope="col">변경된 값</th><th scope="col">내 입력</th></tr></thead><tbody>${o.clash.map(x => `<tr><th scope="row">${esc(itemName(x.k))}</th><td data-l="변경된 값">${blank(x.now)}</td><td data-l="내 입력">${blank(x.mine)}</td></tr>`).join("")}</tbody></table><p>저장하면 변경된 값이 내 입력으로 바뀝니다. ${link("target-merge", "변경된 값 반영")}</p>` }) : "";
  return `<div class="sv-form">${top}<div class="tf-news" data-k="news">${news}</div>${formHTML(t, f)}
    <div class="tf-foot" data-k="foot">${ask || `<p class="acts"><button type="submit" form="target-form" class="btn main" data-k="save"${off || o.saving || lost ? ` aria-disabled="true"${off ? ' aria-describedby="tf-off"' : ""}` : ""}>${o.saving ? "저장 중" : id ? "저장" : "서버 추가"}</button><a class="btn" href="${esc(back)}" data-act="target-cancel" data-k="cancel">취소</a>${id && !lost ? `<span class="tf-del">${askButton({ key: del, token: o.name, text: "서버 삭제", cls: "stop", off: off ? "tf-off" : "" })}</span>` : ""}</p>${off ? `<p class="under" id="tf-off">${off}</p>` : ""}`}</div></div>`;
}
// 양식을 지금 설정으로 다시 연다. reopen 은 적은 것을 버리고, merge 는 내가 바꾼 칸만 다시 채운다 (startDraft 가 기억한 것)
const again = () => { $("#target-form")?.remove(); ui.form = null; state.ask = null; render(); reread(); $("h1").tabIndex = -1; $("h1").focus(); };
ACT["target-reopen"] = () => { dropDraft($("#target-form")?.dataset.draft); again(); };
ACT["target-merge"] = () => { keepDraft($("#target-form")); again(); if (ui.form) { ui.form.merged = true; render(); } };
ACT["target-cancel"] = (el, e) => { e.preventDefault(); dropDraft($("#target-form")?.dataset.draft); go(el.getAttribute("href")); };

// 허브의 까닭은 "항목: 까닭" 꼴이다. 그 항목의 칸을 찾아 바로 밑에 적는다
const LABEL = { "이름": "name", "주소": "host", "포트": "port", "유형": "type", "단계": "stage", "접속 계정": "credential", "인증서 경로": "cert_path", "개인키 경로": "key_path", "서비스 이름": "cert_service", "설정 검사 명령": "cert_test_cmd", "IIS 사이트": "iis_site", "스크립트": "script", "스크립트 값": "script" };
function fieldOf(form, text) {
  const head = text.split(":", 1)[0], x = form.elements.type.value === "script" && data(FORM).scripts.find(s => s.name === form.elements.script.value)?.params.find(p => p.label === head);
  return x ? `p:${x.name}` : LABEL[head] ?? (/^같은 이름/.test(text) ? "name" : /^접속 계정/.test(text) ? "credential" : /^IIS 사이트/.test(text) ? "iis_site" : null);
}
function clearAt(form, name) { for (const e of $$(".tf-err", form)) if (!name || e.parentNode.dataset.f === name) e.remove(); }
function errorAt(form, name, text) {
  const box = $(`[data-f="${CSS.escape(name)}"]`, form), e = form.elements[name]; if (!box) return;
  clearAt(form, name); box.insertAdjacentHTML("beforeend", `<p class="tf-err" id="err-${esc(name)}">${esc(text)}</p>`);
  if (e?.setAttribute) { e.setAttribute("aria-invalid", "true"); e.setAttribute("aria-errormessage", `err-${name}`); }
}
function missing(form) { // 비워 두면 허브가 거부하는 칸. 한꺼번에 알려 준다
  const k = form.elements.type.value, s = k === "script" && data(FORM).scripts.find(s => s.name === form.elements.script.value);
  const need = ["name", ...{ linux: ["cert_path", "key_path"], iis: ["iis_site"], script: ["script"] }[area(k)], ...s ? s.params.filter(p => !p.optional && !p.default).map(p => `p:${p.name}`) : []];
  return need.filter(n => form.elements[n] && !form.elements[n].value.trim());
}
// 저장하기 직전에 다시 읽는다. seen(내가 본 설정)과 다르면 보내지 않고, 바뀐 항목을 보이며 묻는다
async function save(form, seen) {
  const o = ui.form, r = state.route, all = [...new FormData(form)], fields = all.filter(([k]) => !k.startsWith("p:"));
  if (o.saving || closed()) return;
  clearAt(form); formError(form, "");
  const empties = missing(form);
  if (empties.length) { formError(form, `필수 항목 ${empties.length}개 입력 필요`, ...empties); for (const n of empties) errorAt(form, n, form.elements[n].matches("select") ? "선택하세요" : "입력하세요"); return; }
  const values = all.filter(([k, v]) => k.startsWith("p:") && v.trim()).map(([k, v]) => [k, v.trim()]), semi = values.find(([, v]) => v.includes(";"));
  if (semi) { formError(form, "저장 안 됨. 표시된 항목을 고치세요", semi[0]); errorAt(form, semi[0], "; 은 사용할 수 없습니다"); return; } // 허브가 값을 나누는 글자다
  if (o.id) {
    o.saving = true; render();
    try { await load(true); } finally { o.saving = false; }
    if (state.route !== r || ui.form !== o) return; // 그사이 화면을 떠났다
    const t = target(o.id); render();
    if (hub.out || hub.fails) return formError(form, hub.out ? "로그인 만료. 저장 안 됨" : "허브 응답 없음. 저장 안 됨");
    if (t?.name !== o.name) { $(".tf-news")?.scrollIntoView({ block: "center" }); return; }
    if (shape(t) !== seen) {
      const typed = formValues(form), mine = k => spell(k, k === "host" ? typed.host || typed.name : typed[k]);
      o.clash = moved(t).map(x => ({ ...x, mine: mine(x.k) }));
      setTimeout(() => { if (ui.form !== o) return; state.ask = { key: `target-save:${o.id}`, token: shape(t), at: performance.now() }; render(); $('[data-k="ask-no"]')?.focus(); $(".tf-foot")?.scrollIntoView({ block: "nearest" }); }); // 앞의 물음이 닫힌 뒤에 연다
      return;
    }
  }
  fields.push(["script_params", values.map(([k, v]) => `${k.slice(2)}=${v}`).join(";")]);
  if (o.id) fields.push(["orig_name", o.name]); // 연 때의 이름. 그사이 이름이 바뀌었거나 다른 서버가 됐으면 허브가 거부한다
  const name = form.elements.name.value.trim(), sent = submit(form, o.id ? `/targets/${o.id}/edit` : "/targets/new", fields, { done(out, here) {
    const t = hub.s.targets.find(x => x.name === name);
    toast(`${short(name)} ${o.id ? "설정 저장됨" : "추가됨"}`, { kind: "ok", link: here || !t ? null : [`#targets/${t.id}`, "서버 보기"] });
    if (here) { scrollTo(0, 0); go(t ? oneHref(t.id, r) : listHref(r), { replace: true }); }
  } });
  o.saving = true;
  try { await sent; } finally { o.saving = false; if (state.route === r) render(); }
  const text = form.isConnected ? $(".form-err", form).textContent.trim() : "", at = text && fieldOf(form, text);
  if (at) { formError(form, "저장 안 됨. 표시된 항목을 고치세요", at); errorAt(form, at, text.replace(/^[^:]{1,40}: /, "")); }
}
SUBMIT["target-form"] = form => save(form, ui.form.was);
DO["target-save"] = (id, seen) => { const form = $("#target-form"); if (!form || ui.form?.id !== Number(id)) return; state.ask = null; render(); return save(form, seen); };
DO["target-del"] = async (id, name) => {
  const r = state.route, out = await send(`/targets/${id}/delete`, [["name", name]]);
  if (!out.ok) return tell(out);
  toast(`${short(name)} 삭제됨`, { kind: "ok" }); dropDraft(`target:${id}:${name}`); if (state.route === r) go(listHref(r), { replace: true });
};
const FORMVIEW = {
  nav: "targets", roles: ["admin", "operator"], html: formScreen, needs: r => { const d = r.params.id && live(); return [FORM, d && `/api/deployments/${d.id}`]; },
  title: r => r.params.id ? `${short(target(r.params.id)?.name ?? "서버")} 설정 수정` : "서버 추가",
  back: () => null,
  after(root) {
    const form = $("#target-form", root), t = target(ui.form?.id); if (!form || form.dataset.ready) return;
    form.dataset.ready = "1";
    const d = startDraft(form);
    if (d) {
      if (d.type) setType(form, d.type);
      const values = Object.entries(d).filter(([k]) => k.startsWith("p:")).map(([k, v]) => [k.slice(2), v]);
      if (d.script !== undefined || values.length) $("#script-fields", form).innerHTML = scriptFields(d.script ?? form.elements.script.value, { ...t?.params.values, ...Object.fromEntries(values) });
      fillForm(form, d); ui.form.draft = true; render();
    }
    for (const p of t?.problems ?? []) { const text = polite(p), at = fieldOf(form, text); if (at) errorAt(form, at, text.replace(/^[^:]{1,40}: /, "")); else $(".form-err", form).innerHTML += note("fail", esc(text)); }
    form.addEventListener("input", e => { if (e.target.name) { clearAt(form, e.target.name); e.target.removeAttribute("aria-invalid"); e.target.removeAttribute("aria-errormessage"); } });
  },
};
view("targets/new", FORMVIEW);
view("targets/:id/edit", FORMVIEW);

/* ---------- CSV 가져오기 ---------- */
// 열: [설명, 필수인 유형]
const COLUMN = { name: ["이름. 같은 이름의 서버가 있으면 그 설정을 수정", "필수"], host: ["주소. 비우면 이름으로 접속", ""], port: ["포트. 비우면 443", ""], type: ["유형. nginx, apache, iis, script", "필수"], stage: ["단계 0~99. 비우면 1", ""], credential: ["접속 계정 이름", ""],
  cert_path: ["인증서 경로", "nginx, apache"], key_path: ["개인키 경로", "nginx, apache"], cert_service: ["서비스 이름. 비우면 유형별 기본값", ""], cert_test_cmd: ["설정 검사 명령. 비우면 유형별 기본값", ""], iis_site: ["IIS 사이트 이름", "iis"], pfx_legacy: ["Windows Server 2016 이하면 1", ""], script: ["스크립트 파일 이름", "script"], script_params: ["스크립트 값. 이름=값을 ;로 연결", ""] };
// 이 허브에 실제로 있는 계정과 스크립트로 만든 예. 그대로 저장해도 형식이 맞는다
function samples(f) {
  const cred = k => f.credentials.find(c => c.kind === k)?.name ?? "", s = f.scripts.find(x => !x.problem && x.enabled);
  const give = x => x.kind === "secret" ? cred("script") || "암호이름" : x.kind === "path" ? `${x.dirs[0]}site${x.ext[0] ?? ""}` : x.default || x.values[0] || "값";
  return [{ name: "web1.example.com", host: "10.0.1.11", port: 443, type: "nginx", stage: 1, credential: cred("ssh"), cert_path: "/etc/nginx/ssl/site.fullchain.pem", key_path: "/etc/nginx/ssl/site.key", cert_service: "nginx", cert_test_cmd: "nginx -t" },
    { name: "erp1.example.com", host: "10.0.2.21", port: 443, type: "iis", stage: 2, credential: cred("winrm"), iis_site: "Default Web Site", pfx_legacy: 0 },
    ...s ? [{ name: "was1.example.com", host: "10.0.3.31", port: 8443, type: "script", stage: 5, credential: cred("ssh"), script: s.name, script_params: s.params.filter(x => !x.optional).map(x => `${x.name}=${give(x)}`).join(";") }] : []];
}
function csvScreen(r) {
  if (ui.csv?.r !== r) ui.csv = { r, result: "" };
  const f = data(FORM), off = closed(), eg = f ? samples(f) : [], line = o => f.csv_columns.map(c => { const v = String(o[c] ?? ""); return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v; }).join(",");
  const first = f?.csv_columns.join(","), file = f ? [first, ...eg.map(line)].join("\r\n") + "\r\n" : "", wrap = s => esc(s).replace(/([,;/])/g, "$1<wbr>"), one = c => eg.find(x => x[c] !== undefined && x[c] !== "")?.[c] ?? "";
  return `<div class="sv-csv"><header class="lead"><p class="crumb"><a href="${esc(listHref(r))}" data-k="list">서버</a></p><h1>CSV 가져오기</h1><p>${meta("새 이름은 추가", "기존 이름은 설정 수정")}</p></header>
    ${ui.csv.result ? `<div class="csv-result" data-k="result" role="status">${note("ok", `<b>${esc(ui.csv.result)}</b>`, `<a class="btn small" href="#targets" data-k="tolist">서버 목록</a>${scanButton("지금 점검", "btn small")}`)}</div>` : ""}
    <form id="csv-form" class="form csv-form" novalidate data-keep="csv"><div class="field"><label for="csv">CSV 파일</label><input type="file" id="csv" name="csv" accept=".csv,text/csv" aria-describedby="csv-h"><p class="help" id="csv-h">최대 ${hub.s.hub.max_file / 1048576}MB. 오류가 한 줄이라도 있으면 전체가 저장되지 않습니다.<br>빈 칸은 기본값으로 저장되므로, 기존 서버도 모든 칸을 채우세요.</p></div>
      <div class="form-err" id="csv-err" role="alert"></div></form>
    <p class="acts"><button type="submit" form="csv-form" class="btn main" data-k="send"${off || ui.csv.sending ? ` aria-disabled="true"${off ? ' aria-describedby="csv-off"' : ""}` : ""}>${ui.csv.sending ? "가져오는 중" : "가져오기"}</button><a class="btn" href="${esc(listHref(r))}" data-k="cancel">취소</a></p>${off ? `<p class="under" id="csv-off">${off}</p>` : ""}
    <section class="sec"><header class="cap"><h2>파일 형식</h2><p class="mute">엑셀 저장 형식: CSV UTF-8 또는 CSV(쉼표로 분리)</p></header>
      ${!f ? waiting(FORM) : `<div class="csv-line"><p><b>첫 줄</b> ${copyButton("첫 줄", first)}</p><code>${wrap(first)}</code></div>
      <table class="tbl csv-cols" aria-label="CSV의 열"><thead><tr><th scope="col">열</th><th scope="col">설명</th><th scope="col">필수</th><th scope="col">예시</th></tr></thead><tbody>${f.csv_columns.map(c => `<tr data-k="c:${esc(c)}"><th scope="row"><code>${esc(c)}</code></th><td>${COLUMN[c]?.[0] ?? ""}</td><td>${COLUMN[c]?.[1] ?? ""}</td><td><code>${wrap(one(c))}</code></td></tr>`).join("")}</tbody></table>
      <details class="csv-eg" data-k="eg"><summary>유형별 예시${fold}</summary>${eg.map(x => `<div class="csv-line"><p><b>${esc(TYPE[x.type])}</b></p><code>${wrap(line(x))}</code></div>`).join("")}</details><p class="csv-copy">${copyButton("예시 CSV", file, "예시 파일 복사")}</p>`}</section></div>`;
}
SUBMIT["csv-form"] = async form => {
  const file = form.elements.csv.files[0], c = ui.csv, max = hub.s.hub.max_file;
  if (c.sending || closed()) return;
  c.result = "";
  if (!file) return formError(form, "CSV 파일을 선택하세요", "csv");
  if (file.size > max) return formError(form, `${max / 1048576}MB 이하 파일을 선택하세요`, "csv");
  // 엑셀에서 고쳐 저장하면 브라우저는 전에 고른 파일을 더 읽지 못한다. 보내다 실패하면 까닭을 알 수 없으므로 먼저 읽어 본다
  try { await file.arrayBuffer(); } catch { form.reset(); return formError(form, "선택한 뒤 파일이 변경됨. 다시 선택하세요", "csv"); }
  formError(form, "");
  const sent = submit(form, "/targets/import", [["csv", file]], { files: true, done(out, here) { const n = spoken(out).match(/추가 (\d+)대, 수정 (\d+)대/), text = !n ? spoken(out) : [+n[1] && `${n[1]}대 추가`, +n[2] && `${n[2]}대 수정`].filter(Boolean).join(", ") || "추가되거나 수정된 서버 없음"; if (here) { c.result = text; form.reset(); } else toast(text, { kind: "ok", link: ["#targets", "서버 목록"] }); } });
  c.sending = true;
  try { await sent; } finally { c.sending = false; if (state.route === c.r) render(); }
  if (c.result) return $(".csv-result")?.scrollIntoView({ block: "nearest" });
  const text = form.isConnected ? $(".form-err", form).textContent.trim() : "";
  if (text) formError(form, text.replace(/^가져오기 실패 \((.+?)\): /, "저장 안 됨. "), "csv");
};
view("targets/import", { nav: "targets", roles: ["admin", "operator"], title: () => "CSV 가져오기", needs: () => [FORM], html: csvScreen });
