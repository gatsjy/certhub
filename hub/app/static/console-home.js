/* 현황: 첫 화면. 새 인증서가 어디까지 갔고, 지금 할 일이 무엇인지.
   제목(headline) → 단계 표(stagesHTML) → 확인 필요, 최근 배포. 오른쪽 좁은 단에 만료 예정과 점검.
   단계 표는 지금 멈춰 있거나 도는 단계의 줄만 아래로 펼쳐, 판단에 필요한 사실과 단추 하나를 그 자리에 둔다.
   모든 대수는 배포에 포함한 서버(pool)만 센다. 새 인증서인지는 그 서버가 써야 할 것(want)과 견준다.
   승인은 여기서 하지 않는다. 배포 화면으로 보낸다.
   문구: 상태는 이름씨로 짧게. 풀어 쓴 설명은 되돌릴 수 없는 일 앞에만 둔다. */
import { $, DEP, SOON, base, can, cap, care, certOf, closed, data, days, dot, errorOf, errorText, esc, every, expired, expiry, gone, holdBlock, holdOf, hub, isAdmin, kind, left, leftText, live, meta, names, no, note, now, polite, pool, sayDay, sayWhen, scanButton, serves, short, stages, stale, state, sum, target, time, uniq, version, view, waited, want, working } from "./console-core.js";

const has = (r, ...s) => s.includes(r?.status);
const gather = (list, key) => { const m = new Map(); for (const x of list) { const k = key(x); if (m.has(k)) m.get(k).push(x); else m.set(k, [x]); } return m; };

/* ---------- 계산 ---------- */
// 결과까지 읽을 배포: 살아 있는 것, 없으면 실패하거나 허브 종료로 멈춘 마지막 배포
const watched = () => live() ?? hub.s.deployments.slice(0, 1).find(d => has(d, "failed", "interrupted")) ?? null;

function look() {
  const d = watched(), dep = d ? data(`/api/deployments/${d.id}`) ?? null : null, all = dep?.results ?? [], hold = d ? holdOf(d.id) : null, ver = d ? version(d.version_id) : null;
  const c = { d, dep, hold, ver, results: all, of: new Map(all.filter(r => r.target_id).map(r => [r.target_id, r])), phase: null, rest: [], groups: groups(), mine: -1 };
  const on = r => { const t = target(r.target_id); return t?.enabled && t.name === r.name ? t : null; }; // 허브는 지우거나, 제외하거나, 이름을 바꾼 서버를 건너뛴다
  if (hold) {
    c.phase = "held"; c.next = all.filter(r => has(r, "pending") && r.stage === hold.next); c.will = c.next.filter(on);
    c.count = dep ? c.will.length : hold.count; // hold.count 에는 그사이 제외하거나 지운 서버도 들어 있다
    const ruled = all.filter(r => has(r, "pending")).map(on).filter(t => t?.problems.length);
    c.block = holdBlock(hold)?.why ?? (ruled.length ? `설정이 규칙에 맞지 않는 서버가 있습니다 (${names(ruled, 4)}). 설정을 고치거나 배포에서 제외하면 이어 갈 수 있습니다` : null);
  } else if (d && working(d)) {
    const open = all.filter(r => has(r, "running")), wait = all.filter(r => has(r, "pending")), nos = l => l.map(r => r.stage);
    c.phase = d.status === "running" ? "run" : "stop";
    c.stage = open.length ? Math.min(...nos(open)) : wait.length ? Math.min(...nos(wait)) : all.length ? Math.max(...nos(all)) : null;
    c.now = all.filter(r => r.stage === c.stage); c.done = c.now.filter(r => has(r, "success", "failed", "skipped")).length;
    c.ahead = wait.length ? stages(wait).find(n => n > c.stage) : undefined;
  } else if (d) {
    // 이미 다시 배포해 풀렸으면 남은 서버가 없다. 그때는 실패로 보이지 않는다
    c.rest = all.filter(r => has(r, "failed", "skipped") && on(r) && !(ver && serves(on(r), ver)));
    const at = all.filter(r => has(r, d.status === "failed" ? "failed" : "success")).map(r => r.stage);
    if (c.rest.length) { c.phase = d.status; c.stage = at.length ? Math.max(...at) : d.status === "failed" ? Math.min(...c.rest.map(r => r.stage)) : -1; }
  }
  if (!c.phase) return { ...c, dep: null, results: [], of: new Map() };
  // 관문을 세울 묶음: 이 배포의 인증서를 쓰는 묶음. 지난 인증서로 되돌리는 배포면 이 배포의 서버가 가장 많은 묶음
  const own = c.groups.findIndex(g => g.v?.id === d.version_id), n = c.groups.map(g => g.on.filter(t => c.of.has(t.id)).length);
  return { ...c, mine: own >= 0 ? own : n.indexOf(Math.max(...n)) };
}
// 써야 할 인증서가 같은 서버끼리. 가장 최근 인증서의 묶음이 먼저, 맞는 인증서가 없는 서버는 끝
const groups = () => [...gather(hub.s.targets, t => want(t)?.id ?? 0)].map(([id, l]) => ({ id, v: version(id) ?? null, on: l.filter(t => t.enabled), out: l.filter(t => !t.enabled) })).filter(g => g.on.length).sort((a, b) => b.id - a.id);
// 판에서 한 칸의 상태. 배포가 도는 동안과 실패한 뒤에는 그 배포의 결과가 먼저다
function seat(t, c) {
  const r = t.enabled ? c.of.get(t.id) : null;
  return has(r, "running") ? "run" : has(r, "failed") && !(c.ver && serves(t, c.ver)) ? "fail" : kind(t);
}
const fresh = list => list.filter(t => kind(t) === "new").length;

// 쓰는 중인 인증서를 지문으로 묶어 만료가 이른 순서로. 접속이 안 되는 서버는 빼고, 기준 인증서는 쓰는 서버가 없어도 넣는다
function served() {
  const by = [...gather(pool().filter(t => !t.error && t.fp), t => t.fp)].map(([fp, list]) => ({ fp, v: certOf(fp), id: list[0].version, at: list[0].not_after, list })), b = base();
  if (b && !by.some(e => e.fp === b.fp)) by.push({ fp: b.fp, v: b, id: b.id, at: b.not_after, list: [] });
  return by.filter(e => e.at).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}
const near = t => !gone(t) && left(t) <= SOON;
// 그 서버들이 받을, 만료가 더 늦은 인증서의 번호. 있으면 배포로 풀리는 만료다
const newer = e => uniq(e.list.map(want).filter(w => w && Date.parse(w.not_after) > Date.parse(e.at)).map(w => w.id));

/* ---------- 말과 날짜 ---------- */
const TAG = { fail: "배포 실패", down: "접속 불가", other: "인증서 불일치", expired: "만료", rule: "설정 오류", bare: "인증서 없음", none: "미점검", run: "배포 중", old: "배포 전", new: "완료", out: "제외" };
const BAD = ["fail", "down", "other", "expired", "rule"];
const host = t => `<span class="mono">${esc(short(t.name))}</span>`;
const hosts = (list, max = 4) => `${list.slice(0, max).map(r => `<a class="mono" href="#targets/${r.target_id ?? r.id}">${esc(short(r.name))}</a>`).join(", ")}${list.length > max ? ` 외 ${list.length - max}대` : ""}`;

/* ---------- 제목 ----------
   위에서부터 처음 맞는 것 하나. 돌려주는 것: [제목, 아래 한 줄, 단추] */
const go = (href, text, main = true) => `<a class="btn${main ? " main" : ""}" href="${href}" data-k="main">${text}</a>`;
function headline(c) {
  const s = hub.s, on = pool(), d = c.d, soon = served();
  if (!s.targets.length || !s.versions.length) return ["첫 배포 준비", can() ? "아래 세 항목을 등록하면 배포를 시작할 수 있습니다." : "관리자나 운영자가 아래 세 항목을 등록해야 합니다.", ""];
  if (!on.length) return ["배포 대상 서버 없음", `등록된 서버 ${s.targets.length}대가 모두 제외 상태입니다.`, go("#targets", "서버 목록")];
  const old = soon.find(e => (near(e.at) || gone(e.at)) && newer(e).length), hurry = old ? `<span class="${gone(old.at) ? "bad" : ""}">${old.v ? `이전 인증서 #${old.id}` : "미등록 인증서"} ${gone(old.at) ? "만료" : `${dot(old.at)} 만료`}</span>` : "";
  const dep = x => meta(`<a href="#deployments/${x.id}">배포 #${x.id}</a>`, esc(x.started_by), `${sayWhen(x.started_at)} 시작`), count = (list, ok) => `${list.length}대 중 ${ok}대 완료`;
  if (c.phase) {
    // 이 배포의 인증서가 어디까지 갔나. 그 인증서를 써야 하는 서버만 센다
    const list = c.groups.find(x => x.id === d.version_id)?.on ?? on, got = c.ver ? list.filter(t => serves(t, c.ver)).length : 0;
    return [count(list, got), meta(dep(d), hurry), ""];
  }
  const late = on.filter(t => !t.error && expired(t));
  if (late.length) return [`만료된 인증서 사용 중 ${late.length}대`, names(late, 6), go("#targets?state=expired", "서버 보기")];
  const back = undone(); if (back) return back;
  const g = c.groups.find(x => x.v && x.on.some(t => kind(t) === "old"));
  if (g) {
    // 이름이 맞지 않아 허브가 거부할 서버가 섞여 있으면 대수를 약속하지 않는다
    const all = stale(g.v), mixed = all.some(t => want(t) !== g.v), last = s.deployments[0], cut = has(last, "cancelled") && last.version_id === g.id;
    return [count(g.on, fresh(g.on)), meta(cut ? `${dep(last)} 후 중단` : `인증서 #${g.id} 미배포 ${g.on.length - fresh(g.on)}대`, hurry), !can() ? "" : cut ? go(`#deployments/${last.id}`, `배포 #${last.id} 확인`) : go(`#certs/${g.id}/deploy?scope=stale`, mixed ? "배포 준비" : `${all.length}대 배포`)];
  }
  const end = soon.find(e => e.v && (near(e.at) || gone(e.at)) && !newer(e).length);
  if (end) return [gone(end.at) ? `인증서 #${end.id} 만료` : `인증서 #${end.id} 만료 ${days(end.at) ? `${days(end.at)}일 전` : "당일"}`, meta(esc(end.v.cn), dot(end.at), `사용 서버 ${end.list.length}대`, "교체 인증서 없음"), can() ? go("#certs/new", "인증서 등록") : ""];
  const ok = fresh(on), last = s.deployments[0];
  return [ok === on.length ? `서버 ${on.length}대 모두 최신` : count(on, ok), last ? meta(`<a href="#deployments/${last.id}">배포 #${last.id}</a>`, `${sayWhen(last.finished_at ?? last.started_at)} ${DEP[last.status][0]}`) : "", ""];
}
// 마지막 배포가 일부러 지난 인증서로 되돌린 것이면 새 인증서를 배포하라고 권하지 않는다.
// 배포한 뒤에 새 인증서를 올린 것은 되돌린 것이 아니다: 배포를 시작할 때 이미 더 새것이 있었는지를 본다
function undone() {
  const d = hub.s.deployments[0], v = has(d, "success") ? version(d.version_id) : null; if (!v) return null;
  const list = pool().filter(t => serves(t, v) && want(t)?.id > v.id && Date.parse(want(t).uploaded_at) < Date.parse(d.started_at)); if (!list.length) return null;
  return [`이전 인증서 #${v.id}로 복구됨`, meta(`<a href="#deployments/${d.id}">배포 #${d.id}</a>`, `${list.length}대`, `최신 인증서 ${fresh(pool())}대`), ""];
}

/* ---------- 단계 표 ---------- */
// 배포가 있으면 그 배포가 나눈 단계를, 없으면 서버에 적힌 단계를 따른다
const placed = (t, c) => c.of.get(t.id)?.stage ?? t.stage;
const mine = c => c.groups[Math.max(0, c.mine)];
function stageHTML(n, g, c) {
  const on = g.on.filter(t => placed(t, c) === n), here = new Set(on), out = g.out.filter(t => placed(t, c) === n).length, rs = c.results.filter(r => r.stage === n && here.has(target(r.target_id))), v = c.ver ?? g.v;
  const ok = v ? on.filter(t => serves(t, v)).length : 0, count = (...k) => rs.filter(r => has(r, ...k)).length, held = c.phase === "held" && n === c.hold.next, live1 = ["run", "stop"].includes(c.phase) && n === c.stage, broke = ["failed", "interrupted"].includes(c.phase) && n === c.stage;
  const bad = on.filter(t => !serves(t, v) && !["old", "new"].includes(kind(t))).length, at = rs.map(r => r.at ?? r.finished_at).filter(Boolean).sort();
  const word = count("failed") ? `<b class="bad">실패 ${count("failed")}</b>` : held ? `<b>${c.block ? "진행 불가" : "승인 대기"}</b>` : live1 ? `<b>${c.phase === "stop" ? "중단 중" : "배포 중"}</b>` : !on.length ? "제외" : ok === on.length ? "완료" : rs.length && count("pending") === rs.length ? "대기" : count("skipped") ? "미배포" : bad ? `확인 필요 ${bad}` : "배포 전";
  const when = held ? waited(c.hold.since) : at.length && !count("pending") && !count("skipped") ? sayWhen(at.at(-1)) : "", open = held ? heldHTML(c) : live1 ? runHTML(c) : broke ? brokeHTML(c) : "", pct = on.length ? ok / on.length * 100 : 0, now1 = on.filter(t => has(c.of.get(t.id), "running")).length / (on.length || 1) * 100;
  return `<li class="stage${open ? " open" : ""}" data-k="stage:${n}"${open ? ' aria-current="step"' : ""}><a class="row" href="#targets?stage=${n}" data-row data-k="stage-go:${n}"><span class="name">${n}단계</span><span class="track" aria-hidden="true">${pct ? `<i data-w="${pct.toFixed(1)}"></i>` : ""}${now1 ? `<i class="busy" data-w="${now1.toFixed(1)}"></i>` : ""}</span><span class="num"><b>${ok}</b><span class="mute">/${on.length}</span><span class="sr">대 완료</span></span><span class="state">${word}${out && on.length ? `<span class="sr">, 제외 ${out}대</span>` : ""}</span><span class="when mute">${when}</span></a>${open}</li>`;
}
function stagesHTML(c) {
  const g = mine(c), v = c.ver ?? g.v;
  return `<section class="stages" aria-labelledby="stages-h"><header class="cap"><h2 id="stages-h">단계별 진행</h2>${v ? `<p class="mute">인증서 <a href="#certs/${v.id}">#${v.id}</a> <span class="mono">${esc(v.cn)}</span></p>` : ""}</header>
    <ol>${stages([...g.on, ...g.out].map(t => ({ stage: placed(t, c) }))).map(n => stageHTML(n, g, c)).join("")}</ol></section>`;
}

/* ---------- 펼친 줄: 판단에 필요한 사실과 단추 하나 ---------- */
const openHTML = (rows, act, text = "") => `<div class="detail">${rows.length ? `<dl>${rows.map(([k, val, more = ""]) => `<div><dt>${k}</dt><dd>${val}${more ? `<span class="mute">${more}</span>` : ""}</dd></div>`).join("")}</dl>` : ""}<p class="act">${act}${text ? `<span class="mute">${text}</span>` : ""}</p></div>`;
const toDep = (c, text, main = true) => `<a class="btn${main ? " main" : ""}" href="#deployments/${c.d.id}" data-k="stage-act">${text}</a>`;
function heldHTML(c) {
  if (c.block) return openHTML([["사유", c.block]], toDep(c, `배포 #${c.d.id} 확인`, can()));
  return openHTML(checks(c), can() ? toDep(c, `${c.count}대 승인 검토`) : toDep(c, `배포 #${c.d.id} 보기`, false), can() ? "" : "운영자 승인 필요");
}
function runHTML(c) {
  const bad = c.now.filter(r => has(r, "failed")), busy = c.now.filter(r => has(r, "running"));
  return openHTML([["완료", `${c.done}/${c.now.length}대`], ...(busy.length ? [["진행 중", hosts(busy, 5)]] : []), ...(bad.length ? [["실패", hosts(bad), "진행 중인 서버까지 마친 뒤 중단"]] : []),
    ...(c.phase === "run" && !bad.length ? [["다음", c.ahead === undefined ? "마지막 단계" : `${c.ahead}단계`, c.ahead === undefined ? "" : c.d.stage_approval ? "승인 후 진행" : "자동 진행"]] : [])], toDep(c, "진행 상황 보기", false));
}
function brokeHTML(c) {
  const bad = c.rest.filter(r => has(r, "failed")), skip = c.rest.length - bad.length, again = c.dep.retry?.allowed && can();
  return openHTML([...bad.slice(0, 3).map(r => ["실패", hosts([r]), `${errorText2(r)}${r.has_log ? `<a href="#deployments/${c.d.id}/log/${r.id}" data-k="log:${r.id}"><span class="sr">${esc(short(r.name))} </span>로그 보기</a>` : ""}`]), ...(bad.length > 3 ? [["실패", `외 ${bad.length - 3}대`]] : []), ...(c.phase === "interrupted" ? [["사유", "허브 종료"]] : []), ...(skip ? [["미배포", `${skip}대`]] : [])],
    toDep(c, again ? "재배포 검토" : `배포 #${c.d.id} 보기`, again));
}
const errorText2 = r => { const e = target(r.target_id)?.error; return e ? `${errorText(e)} ` : ""; };
// 승인하기 전에 볼 것. 시험 모드에서는 서버에 접속하지 않으므로 서버의 형편이 결과를 바꾸지 않는다
function checks(c) {
  if (!c.dep) return [["사전 점검", errorOf(`/api/deployments/${c.d.id}`) ? "불러오지 못함" : "불러오는 중"]];
  const out = [], off = c.next.length - c.will.length, of = r => target(r.target_id);
  if (!hub.s.hub.simulate) {
    // 배포 뒤에 달라진 서버. 지문만 견준다: 허브가 배포할 때 점검 시각도 함께 고치므로 시각은 볼 까닭이 없다
    const moved = c.results.filter(r => has(r, "success") && r.fp_after && of(r)?.enabled && (of(r).error || of(r).fp !== r.fp_after)), lost = moved.filter(r => of(r).error), other = moved.filter(r => !of(r).error);
    const down = c.will.filter(r => of(r).error), blind = c.will.filter(r => !of(r).error && !of(r).fp);
    if (down.length) {
      const size = c.results.some(r => has(r, "success")) ? Math.max(1, hub.s.hub.batch) : 1, skip = c.hold.left - Math.min((Math.floor(c.next.indexOf(down[0]) / size) + 1) * size, c.next.length);
      out.push(["접속 불가", hosts(down), skip ? `승인 시 여기서 멈추고 ${skip}대 미배포` : "승인 시 배포 실패"]);
    }
    if (other.length) out.push(["인증서 불일치", hosts(other), "배포 후 변경됨"]);
    if (lost.length) out.push(["배포 후 접속 불가", hosts(lost)]);
    if (blind.length) out.push(["미점검", hosts(blind)]);
  }
  if (off) out.push(["배포 제외", `${off}대`]);
  return out.length || hub.s.hub.simulate ? out : [["사전 점검", "이상 없음"]];
}

/* ---------- 확인 필요 ---------- */
const DETAIL = {
  rule: t => esc(polite(t.problems[0])), down: t => errorText(t.error), other: t => `미등록 인증서${t.not_after ? `, ${dot(t.not_after)} 만료` : ""}`,
  expired: t => `${t.version ? `인증서 #${t.version}, ` : ""}${dot(t.not_after)} 만료`, bare: () => "도메인이 맞는 인증서 없음", none: () => "점검 기록 없음",
};
const ALERT = { down: "unreachable", other: "mismatch", expired: "target-expiry" };
const status = k => `<span class="${BAD.includes(k) ? "bad" : ""}">${TAG[k]}</span>`;
function careHTML() {
  const list = care(), known = new Set(list.map(x => x.t.id)), open = (data("/api/alerts")?.rows ?? []).filter(a => !a.resolved_at && a.target_id), first = ({ t, why }) => open.filter(a => a.target_id === t.id && a.kind === ALERT[why]).map(a => a.first_seen).sort()[0];
  const drift = uniq(open.filter(a => a.kind === "mismatch" && !known.has(a.target_id)).map(a => target(a.target_id))).filter(t => t?.enabled), out = hub.s.targets.filter(t => !t.enabled), late = out.filter(expired);
  const row = (k, href, name, cells) => `<tr data-k="care:${k}" data-href="${href}"><th scope="row"><a class="mono" data-row data-k="care-go:${k}" href="${href}">${name}</a></th>${cells.map(x => `<td>${x}</td>`).join("")}</tr>`, mute = x => `<span class="mute">${x}</span>`;
  const rows = list.length <= 8 ? list.map(x => { const at = first(x); return row(x.t.id, `#targets/${x.t.id}`, esc(short(x.t.name)), [status(x.why), DETAIL[x.why](x.t), mute(`${x.t.stage}단계`), at ? mute(sayDay(at)) : ""]); })
    : [...gather(list, x => x.why)].map(([why, l]) => row(why, `#targets?state=${why}`, `${l.length}대`, [status(why), names(l.map(x => x.t), 5), mute(`${stages(l.map(x => x.t)).join(", ")}단계`), ""])); // 많으면 까닭별로 묶는다
  const foot = [drift.length ? `마지막 배포와 다른 인증서: ${hosts(drift)}` : "", out.length ? `<a href="#targets?state=out">배포 제외 ${out.length}대</a>${late.length ? `, 이 중 ${late.length}대 인증서 만료` : ""}` : ""].filter(Boolean);
  return `<section class="sec" aria-labelledby="care-h">${cap("care-h", "확인 필요", list.length, list.length ? "#targets?state=care" : "")}
    ${list.length ? `<table class="tbl care" aria-labelledby="care-h"><thead><tr><th scope="col">서버</th><th scope="col">상태</th><th scope="col">내용</th><th scope="col">단계</th><th scope="col">발생</th></tr></thead><tbody>${rows.join("")}</tbody></table>` : '<p class="none">확인할 서버가 없습니다.</p>'}${foot.map(x => `<p class="under">${x}</p>`).join("")}</section>`;
}

/* ---------- 최근 배포 ---------- */
function recentHTML() {
  const list = hub.s.deployments.slice(0, 5); if (!list.length) return `<section class="sec" aria-labelledby="recent-h">${cap("recent-h", "최근 배포")}<p class="none">배포 기록이 없습니다.</p></section>`;
  const word = d => `<span class="${d.status === "failed" ? "bad" : d.status === "held" ? "near" : ""}">${d.status === "interrupted" ? "허브 종료로 중단" : d.status === "cancelling" ? "중단 중" : d.status === "cancelled" ? "중단" : DEP[d.status][0]}</span>`, tally = t => sum(Object.values(t).filter(Number.isFinite));
  return `<section class="sec" aria-labelledby="recent-h">${cap("recent-h", "최근 배포", 0, "#deployments")}
    <table class="tbl recent" aria-labelledby="recent-h"><thead><tr><th scope="col">배포</th><th scope="col">상태</th><th scope="col">인증서</th><th scope="col">성공</th><th scope="col">시작</th></tr></thead><tbody>${list.map(d => `<tr data-k="dep:${d.id}" data-href="#deployments/${d.id}"><th scope="row"><a class="mono" data-row data-k="dep-go:${d.id}" href="#deployments/${d.id}">#${d.id}</a></th><td>${word(d)}</td><td data-l="인증서"><span class="mono">#${d.version_id}</span></td><td><span class="only-s">성공 </span>${d.tally.success ?? 0}<span class="mute">/${tally(d.tally)}${d.tally.failed ? `, 실패 ${d.tally.failed}` : ""}</span></td><td><span class="mute">${time(d.started_at, "say")}</span></td></tr>`).join("")}</tbody></table></section>`;
}

/* ---------- 오른쪽 단: 만료 예정, 다른 인증서, 점검 ---------- */
function expiryHTML() {
  const all = served(), d = live(), urgent = e => near(e.at) || gone(e.at), list = all.filter((e, i) => i < 4 || urgent(e)), lost = pool().filter(t => t.error && t.not_after).length;
  const cure = e => { const ids = newer(e); return !e.list.length || !urgent(e) ? "" : !ids.length ? '<span class="bad">교체 인증서 없음</span>' : d && ids.includes(d.version_id) ? "교체 중" : `#${ids[0]}로 교체 가능`; };
  return `<section aria-labelledby="expiry-h">${cap("expiry-h", "만료 예정", 0, "#certs")}${list.length ? `<ul class="list">${list.map(e => `<li data-k="exp:${esc(e.fp)}"><div><p class="clip">${e.id ? `<a href="#certs/${e.id}">인증서 #${e.id}</a>` : "미등록 인증서"}</p><p class="mute clip">${meta(e.list.length === 1 ? host(e.list[0]) : e.list.length ? `${e.list.length}대` : "사용 서버 없음", cure(e))}</p></div><div class="end"><p class="${gone(e.at) ? "bad" : near(e.at) ? "near" : ""}">${leftText(e.at)}</p><p class="mute">${dot(e.at)}</p></div></li>`).join("")}</ul>` : '<p class="none">점검 기록이 없습니다.</p>'}${lost ? `<p class="under">접속 불가 ${lost}대 미포함</p>` : ""}</section>`;
}
// 도메인이 달라 다른 인증서를 써야 하는 서버들. 단계 표와 따로 센다
function othersHTML(c) {
  const list = c.groups.filter(g => g !== mine(c)); if (!list.length) return "";
  return `<section aria-labelledby="others-h">${cap("others-h", "다른 인증서")}<ul class="list">${list.map(g => `<li data-k="cert:${g.id}"><div><p class="clip">${g.v ? `<a href="#certs/${g.id}">인증서 #${g.id}</a>` : "인증서 없음"}</p><p class="mute clip">${g.v ? `<span class="mono">${esc(g.v.cn)}</span>` : hosts(g.on, 2)}</p></div><div class="end"><p>${g.v ? `${fresh(g.on)}/${g.on.length}` : `${g.on.length}대`}</p>${g.v && fresh(g.on) < g.on.length && !live() && can() ? `<p><a href="#certs/${g.id}/deploy?scope=stale">배포 준비</a></p>` : ""}</div></li>`).join("")}</ul></section>`;
}
// 이 숫자가 언제 것인가. 배포한 서버는 배포 때 시각이 바뀌므로 가장 늦은 것이 아니라 가장 이른 것을 적는다
function checkedHTML() {
  const at = pool().map(t => t.checked_at).filter(Boolean).sort()[0], min = hub.s.hub.scan_interval, al = data("/api/alerts"), why = can() ? closed() : null, lost = al?.rows.filter(a => !a.resolved_at && a.sent.some(x => x.error)).length, behind = min && at && now() - Date.parse(at) > 2 * min * 6e4;
  const rows = [["마지막 점검", at ? `<span class="${behind ? "bad" : ""}">${time(at, "say")}</span>` : "없음"], ["자동 점검", min ? every(min) : "꺼짐"], ...(can() && al ? [["외부 알림", lost ? `<a class="bad" href="#monitor">전송 실패 ${lost}건</a>` : al.channels.length ? "사용 중" : "꺼짐"]] : [])];
  return `<section aria-labelledby="checked-h">${cap("checked-h", "상태 점검")}<dl class="kv">${rows.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>${can() ? `<p class="scan">${scanButton("지금 점검", "btn small", "home-scan")}</p>` : ""}${why ? `<p class="under">${why}</p>` : ""}</section>`;
}

/* ---------- 처음 쓸 때: 접속 계정, 서버, 인증서 순서로 ---------- */
const starting = () => !hub.s.targets.length || !hub.s.versions.length;
function setupHTML() {
  const s = hub.s, creds = data("/api/target-form")?.credentials.length ?? 0, link = (href, text, main) => `<a class="btn${main ? " main" : ""}" href="${href}" data-k="setup:${href}">${text}</a>`;
  const list = [
    ["접속 계정", creds > 0 || s.targets.some(t => t.credential), creds ? `${creds}개` : "", "서버 접속에 사용할 계정", "Linux는 허브 SSH 공개키(secrets/ssh_key.pub)를 등록한 계정, Windows는 WinRM 계정", m => isAdmin() ? link("#credentials/new", "계정 추가", m) : '<span class="mute">관리자가 추가</span>'],
    ["서버", s.targets.length > 0, `${s.targets.length}대`, "인증서를 배포할 서버", "이름, 주소, 인증서 경로(IIS는 사이트 이름). 시험 서버는 0단계로 지정", m => link("#targets/import", "CSV 가져오기") + link("#targets/new", "서버 추가", m)],
    ["인증서", s.versions.length > 0, `${s.versions.length}개`, "배포할 새 인증서", "인증서, 개인키, 중간 인증서(PEM) 또는 PFX. 등록만으로는 서버에 배포되지 않음", m => link("#certs/new", "인증서 등록", m)],
  ], at = list.findIndex(x => !x[1]);
  return `<ol class="setup">${list.map(([name, done, n, what, need, act], i) => `<li class="${done ? "done" : i === at ? "now" : ""}" data-k="setup:${i}"${i === at ? ' aria-current="step"' : ""}><span class="no">${i + 1}</span><div><h2>${name}</h2><p>${what}</p>${done ? "" : `<p class="mute">${need}</p>`}</div><p class="act">${done ? `<span class="mute">${n || "등록됨"}</span>` : can() ? act(i === at) : ""}</p></li>`).join("")}</ol>`;
}

/* ---------- 화면 ---------- */
view("home", {
  nav: "home", title: () => live() ? `현황, ${DEP[live().status][0]}` : "현황",
  needs: () => [watched() && `/api/deployments/${watched().id}`, "/api/alerts", starting() && can() && "/api/target-form"],
  html: () => {
    const c = look(), [h1, facts, act] = headline(c), lost = c.d && errorOf(`/api/deployments/${c.d.id}`), top = `<header class="top"><div><h1>${h1}</h1>${facts ? `<p class="meta">${facts}</p>` : ""}</div>${act}</header>`;
    if (starting()) return `<div class="home one">${top}${setupHTML()}</div>`;
    if (!pool().length) return `<div class="home one">${top}${recentHTML()}</div>`;
    return `<div class="home"><div class="body">${top}${lost ? note("fail", `배포 #${c.d.id} 결과를 불러오지 못했습니다. ${esc(lost)}`) : ""}${stagesHTML(c)}${careHTML()}${recentHTML()}</div><aside aria-label="만료와 점검">${expiryHTML()}${othersHTML(c)}${checkedHTML()}</aside></div>`;
  },
});
