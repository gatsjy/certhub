/* certhub.knuh 관리 콘솔: 배포.
   #deployments                배포 목록 (?state= ?q=)
   #deployments/12             배포 한 건. ?stage=1 로 단계를 고른다. 고르지 않으면 지금 봐야 할 단계를 펼친다 (home)
   #deployments/12/log/221     같은 화면에서 서버 한 대의 결과와 실행 로그를 옆에 연다 (results[].id)
   배포 한 건은 현황과 같은 단계 표(.stages)다. 펼친 단계에 판단에 필요한 사실과 단추를 두고, 끝난 단계는 그 아래에 서버별 결과 표가 붙는다.
   승인, 중단, 재배포, 접속 불가 서버 제외를 여기서 보낸다. 판단은 허브가 다시 한다 (deployer.py). */
import { $, ACT, CHANGE, DEP, DO, RES, TYPE, askBox, askButton, asking, base, call, can, cap, certLink, certOf, chunk, closed, copyText, data, deployment, empty, errorOf, errorText, esc, expiry, fpShort, fullName, go, gone, gone404, hl, hm, hms, holdBlock, holdOf, hub, isSending, live, load, lower, meta, names, no, note, now, numberIn, once, orderHTML, polite, queryHref, render, riskCell, sayDay, sayWhen, scanButton, schedule, scopeText, send, short, spoken, st, stages, state, sum, tallyText, target, time, toast, took, uniq, version, view, waited, waiting, working, ymd } from "./console-core.js";

const api = id => `/api/deployments/${id}`, logURL = (id, rid) => `/deployments/${id}/log/${rid}`, NARROW = matchMedia("(max-width: 1099px)");
const count = (list, status) => list.filter(r => r.status === status).length;
const inStage = (d, s) => d.results.filter(r => r.stage === s);
const sim = () => hub.s.hub.simulate; // 시험 모드: 접속하지 않고 모두 성공으로 기록한다
const hubDown = () => hub.out || hub.fails > 1 ? closed() : null; // 중단은 허브가 종료되는 중에도 받는다
const mute = x => x ? `<span class="mute">${x}</span>` : "";
const byStage = list => stages(list).map(s => `${s}단계 ${list.filter(x => x.stage === s).length}대`).join(", ");

/* ---------- 목록 ---------- */
const FILTER = { live: ["진행 중", d => working(d) || d.status === "held"], success: ["성공", d => d.status === "success"], failed: ["실패", d => ["failed", "interrupted"].includes(d.status)], cancelled: ["중단", d => d.status === "cancelled"] };
const total = t => sum(Object.values(t));
const statusHTML = d => st(DEP[d.status]?.[1] ?? "none", DEP[d.status]?.[0] ?? esc(d.status));
const tallyHTML = t => `${mute("성공")} ${t.success ?? 0}${mute(`/${total(t)}`)}${t.failed ? mute(`, 실패 ${t.failed}`) : ""}`;

// 표 위의 한 줄: 승인을 기다리거나 도는 배포
function liveHTML(row) {
  const d = data(api(row.id)) ?? row, h = holdOf(row.id), held = d.status === "held", stuck = h && holdBlock(h), t = d.tally, end = total(t) - (t.pending ?? 0) - (t.running ?? 0);
  const facts = held && h ? [`<b>${stuck ? "진행 불가" : "승인 대기"} ${waited(h.since)}</b>`, `${h.next}단계 ${d.results ? inStage(d, h.next).filter(goes).length : h.count}대`] : [`<b>${DEP[d.status][0]}</b>`, `${end}/${total(t)}대 완료`, t.failed && `<span class="bad">실패 ${t.failed}대</span>`];
  return `<section class="sheet dp-live" data-k="live" data-href="#deployments/${d.id}" aria-label="진행 중인 배포"><p><a class="name" href="#deployments/${d.id}" data-row data-k="row:${d.id}">배포 #${d.id}</a>${meta(...facts)}</p>
    <a class="btn${held && !stuck && can() ? " main" : ""}" href="#deployments/${d.id}" data-k="live-go">${!held ? "진행 상황 보기" : stuck || !can() ? "배포 보기" : "승인 검토"}</a></section>`;
}

view("deployments", {
  nav: "deployments", title: () => "배포",
  needs: () => [live() && api(live().id)],
  html: r => {
    const all = [...hub.deps.values()].sort((a, b) => b.id - a.id), q = r.q("q").trim(), pick = FILTER[r.q("state")]?.[1] ?? (() => true), now1 = live(), b = base(), more = all.length < hub.s.deployments_total;
    const has = d => !q || [`#${d.id}`, `#${d.version_id}`, version(d.version_id)?.cn, d.started_by, scopeText(d), DEP[d.status]?.[0]].some(x => lower(x).includes(lower(q)));
    const found = all.filter(d => pick(d) && has(d)), top = now1 && found.find(d => d.id === now1.id), list = found.filter(d => d !== top);
    const row = d => `<tr data-k="d:${d.id}" data-href="#deployments/${d.id}"><th scope="row"><a class="mono" data-row data-k="row:${d.id}" href="#deployments/${d.id}"><span class="sr">배포 </span>${hl(`#${d.id}`, q)}</a></th>
      <td>${statusHTML(d)}</td><td><span class="mono">${hl(`#${d.version_id}`, q)}</span> <span class="mono mute">${hl(version(d.version_id)?.cn ?? "", q)}</span></td><td>${hl(scopeText(d), q)}</td><td>${tallyHTML(d.tally)}</td>
      <td>${hl(d.started_by, q)}</td><td>${mute(time(d.started_at))}</td><td class="num">${d.finished_at ? took(d.started_at, d.finished_at) : ""}</td></tr>`;
    return `<header class="lead"><h1>배포</h1>${can() && b && !now1 ? `<p class="acts"><a class="btn" href="#certs/${b.id}/deploy">인증서 #${b.id} 배포 준비</a></p>` : ""}</header>
      <div class="dp-list">${all.length ? `<div class="tools"><input type="search" data-q="q" data-k="q" aria-label="배포 검색" placeholder="번호, 인증서, 실행자" value="${esc(r.q("q"))}">
        <nav class="picks" aria-label="상태">${[["", "전체", () => true], ...Object.entries(FILTER).map(([k, [l, f]]) => [k, l, f])].map(([k, l, f]) => `<a data-replace data-k="f:${k}" href="${queryHref({ state: k }, r)}"${r.q("state") === k ? ' aria-current="true"' : ""}>${l} <span>${all.filter(f).length}</span></a>`).join("")}</nav>
        <span class="sr" data-count>${q || r.q("state") ? `${all.length}건 중 ${found.length}건` : `배포 ${found.length}건`}</span></div>` : ""}
      ${top ? liveHTML(top) : ""}
      ${list.length ? `<table class="tbl" aria-label="배포 기록"><thead class="stick"><tr><th scope="col">배포</th><th scope="col">상태</th><th scope="col">인증서</th><th scope="col">대상</th><th scope="col">결과</th><th scope="col">실행자</th><th scope="col">시작</th><th scope="col" class="num">소요 시간</th></tr></thead><tbody>${list.map(row).join("")}</tbody></table>`
        : top ? "" : all.length ? empty("검색 결과 없음", more ? `최근 ${all.length}건에서 검색함` : "", `<a class="btn" data-replace href="#deployments">조건 지우기</a>`)
        : empty("배포 기록 없음", "", can() ? `<a class="btn main" href="${b ? `#certs/${b.id}/deploy` : "#certs/new"}">${b ? `인증서 #${b.id} 배포 준비` : "인증서 등록"}</a>` : "")}
      ${more && all.length ? `<p class="under dp-more">전체 ${hub.s.deployments_total}건 중 최근 ${all.length}건 <button type="button" class="btn small" data-act="dp-more" data-k="more"${isSending("dp-more") ? ' aria-disabled="true"' : ""}>${isSending("dp-more") ? "불러오는 중" : "더 보기"}</button></p>` : ""}</div>`;
  },
});
ACT["dp-more"] = () => once("dp-more", async () => { const r = await (await call(`/api/deployments?page=${Math.floor(hub.deps.size / 50) + 1}`)).json(); for (const d of r.rows) if (!hub.deps.has(d.id)) hub.deps.set(d.id, d); });

/* ---------- 배포 한 건: 단계의 처지 ----------
   wait 승인 대기, run 배포 중, next 차례 전, done 끝남, fail 실패, part 도중에 멈춤, skip 모두 미배포 */
const unfinished = d => d.results.filter(r => ["pending", "running"].includes(r.status));
const ahead = d => { const left = unfinished(d).map(r => r.stage); return left.length ? Math.min(...left) : stages(d.results).at(-1); };
function phase(d, s) {
  const rs = inStage(d, s), n = k => count(rs, k);
  if (d.hold?.next === s) return "wait";
  if (working(d) && s === ahead(d)) return "run";
  if (n("failed")) return "fail";
  if (n("pending")) return "next";
  if (n("skipped") === rs.length) return "skip";
  return n("skipped") && ["cancelled", "interrupted", "failed"].includes(d.status) && !d.results.some(r => r.stage > s && r.status !== "skipped") ? "part" : "done";
}
// 고르지 않았을 때 펼칠 단계: 승인 대기, 배포 중, 실패, 멈춘 곳, 마지막
function home(d) {
  const all = stages(d.results), at = (...p) => all.find(s => p.includes(phase(d, s)));
  return at("wait") ?? at("run") ?? at("fail") ?? (d.status === "success" ? undefined : at("part", "skip")) ?? all.at(-1);
}
const resultAt = (d, r) => r.params.resultId ? d.results.find(x => x.id === r.params.resultId) ?? null : undefined;
function stageAt(d, r) {
  const q = r.q("stage"), s = resultAt(d, r)?.stage ?? (q === "" ? NaN : Number(q));
  return stages(d.results).includes(s) ? s : home(d);
}
const stageHref = (d, s) => `#deployments/${d.id}${s === home(d) ? "" : `?stage=${s}`}`; // 지금 봐야 할 단계는 번호를 적지 않는다: 단계가 넘어가면 화면도 따라간다
const resultHref = (d, x) => `#deployments/${d.id}/log/${x.id}`;

// 승인하면 실제로 나가는 서버인가: 그사이 지우거나 이름을 바꾸거나 배포에서 제외한 서버는 허브가 건너뛴다 (deployer._exclusion)
const goes = x => !!target(x.target_id)?.enabled;
const ruled = d => d.results.some(x => x.status === "pending" && goes(x) && target(x.target_id).problems.length); // 한 대라도 있으면 허브가 승인을 받지 않는다
// 표와 배포 순서에 넘길 서버. 지운 서버는 이름만 남는다
const server = x => ({ ...target(x.target_id), id: x.target_id ?? 0, name: x.name, x });
// 허브가 실제로 묶는 방법 (deployer._run): 배포의 가장 낮은 단계와, 한 대도 성공하지 못한 동안은 한 대씩. 제외한 서버도 묶음의 자리를 차지한다
function groups(d, s) {
  const rows = inStage(d, s).map(server), size = Math.max(1, hub.s.hub.batch);
  if (size === 1 || s === Math.min(...stages(d.results))) return { size: 1, list: chunk(rows, 1) };
  if (d.results.some(x => x.stage < s && x.status === "success")) return { size, list: chunk(rows, size) };
  const first = rows.findIndex(t => t.x.status === "success" || ["pending", "running"].includes(t.x.status) && goes(t.x)) + 1 || rows.length;
  return { size, list: [...chunk(rows.slice(0, first), 1), ...chunk(rows.slice(first), size)] };
}
// 배포에 성공했는데 지금 그 인증서를 쓰지 않는 서버. 더 새로운 배포가 있으면 그 배포가 바꾼 것일 수 있어 세지 않는다
const newest = d => !hub.s.deployments.some(x => x.id > d.id);
// 방금 끝난 서버는 서버 목록이 한 박자 늦게 온다. 배포 전 점검이 남아 있어도 15초 동안은 기다린다
const drifted = (d, x) => { const t = target(x.target_id), end = Date.parse(x.finished_at); return newest(d) && x.status === "success" && !!x.fp_after && !!t && (!!t.error || t.fp !== x.fp_after) && !(Date.parse(t.checked_at ?? 0) < end && now() - end < 15e3); };
// 마지막 점검이 배포보다 먼저인가: 그러면 "현재 인증서"는 배포 결과가 아니라 그 점검 때의 것이다
const early = x => { const t = target(x.target_id); return !!x.started_at && !!t?.checked_at && Date.parse(t.checked_at) < Date.parse(x.started_at); };
const nowHTML = t => !t?.host ? mute("삭제된 서버") : t.error ? st("down", errorText(t.error)) : !t.fp ? mute("미점검") : t.version !== null ? `<span class="mono">#${t.version}</span>` : st("other", "인증서 불일치");
const certNo = fp => !fp ? "" : certOf(fp) ? `#${certOf(fp).id}` : fpShort(fp);
const span = rs => { const a = rs.map(x => x.started_at).filter(Boolean).sort()[0], z = rs.map(x => x.finished_at).filter((t, i) => t && rs[i].started_at).sort().at(-1); return a ? [a, z] : null; };

/* ---------- 실행 로그 풀이 ---------- */
// Ansible 기록에서 단계를 읽는다: [{ name, st, why }]. 까닭은 실패한 줄의 stderr 나 msg 다. 허브 서버에서 하는 사전 검사는 이상이 없으면 한 줄로 줄인다
const RANK = { skipping: 1, ok: 2, changed: 3, fatal: 4 };
const STEP = { ok: "정상", changed: "변경", skipping: "생략", fatal: "실패", ignored: "실패 후 계속" };
function steps(raw) {
  const out = []; let cur = null, play = "";
  for (const line of raw.split("\n")) {
    const head = line.match(/^(PLAY|TASK|RUNNING HANDLER) \[(.+?)\]/);
    if (head) { if (head[1] === "PLAY") { play = head[2]; cur = null; } else out.push(cur = { name: head[2] === "Gathering Facts" ? "서버 정보 수집" : head[2].replace(/^[\w.]+ : /, ""), play, st: "", why: "", local: false }); continue; }
    if (!cur) continue;
    if (line.startsWith("...ignoring")) { cur.st = "ignored"; continue; }
    const m = line.match(/^(ok|changed|fatal|failed|skipping): \[([^\]]+)\](.*)$/); if (!m) continue;
    const s = m[1] === "failed" ? "fatal" : m[1]; cur.local = m[2] === "localhost";
    if ((RANK[s] ?? 0) >= (RANK[cur.st] ?? 0)) cur.st = s;
    if (s === "fatal") cur.why = reasonOf(m[3]);
  }
  return out.filter(s => s.st).reduce((a, s) => { const last = a.at(-1), calm = s.local && s.st !== "fatal"; if (calm && last?.play === s.play && last.local && last.st !== "fatal") return a; a.push(calm ? { ...s, name: s.play, st: "ok" } : s); return a; }, []);
}
function reasonOf(rest) {
  const body = rest.slice(rest.indexOf("=>") + 2).trim(); let j = {};
  try { j = JSON.parse(body); } catch { for (const k of ["stderr", "msg"]) { const m = body.match(new RegExp(`"${k}": "((?:[^"\\\\]|\\\\.)*)`)); if (m) j[k] = m[1].replace(/\\n/g, "\n").replace(/\\(.)/g, "$1"); } } // 가운데를 줄인 긴 줄
  const text = [j.stderr, j.msg, j.stdout].map(x => Array.isArray(x) ? x.join("\n") : x).find(x => typeof x === "string" && x.trim() && x !== "non-zero return code");
  return (text ?? body).trim();
}
// 실패한 까닭: 허브가 적은 말이 있으면 그것, 없으면 처음 실패한 단계 (뒤의 "배포 실패 처리"는 복구한 뒤 다시 실패로 적는 줄이다)
// lost 는 이전 인증서로 복구하지도 못한 것. 스크립트의 rollback 은 실패해도 Ansible 단계는 성공으로 남으므로 마지막 문구를 본다 (poc/roles/cert_script)
function failure(raw, t) {
  const list = steps(raw), bad = list.find(s => s.st === "fatal"), lines = raw.split("\n");
  const undo = bad ? list.slice(list.indexOf(bad) + 1).filter(s => /복구|되돌|rollback/i.test(s.name)) : [], lost = undo.some(s => s.st === "fatal") || /되돌리기\(rollback\)도 실패/.test(raw), back = !lost && undo.some(s => ["ok", "changed"].includes(s.st));
  const kept = !lost ? "" : raw.match(/바꾸기 전 파일은\s+대상의 (\S+)\s*에 남겼다/)?.[1] ?? (t?.params?.cert_path ? `${t.params.cert_path}.prev` : ""); // 바꾸기 전 파일이 남은 곳
  const at = lines.findIndex(l => /^\[허브|^실행 오류|^제한 시간|^\[simulate\]/.test(l) && !/^\[허브\] 스크립트 \S+ \(SHA/.test(l)), rest = lines.slice(at + 1), n = rest.findIndex(l => !l.startsWith("- "));
  const why = at >= 0 ? polite(lines.slice(at, at + 1 + (n < 0 ? rest.length : n)).join("\n").replace(/^\[(?:허브[^\]]*|simulate)\] /, "")) : bad ? uniq(bad.why.split("\n")).join("\n") : polite(lines.find(l => l.trim()) ?? "");
  return { step: bad?.name ?? "", why, back, lost, kept };
}
// 펼친 단계에는 까닭만: 경고가 앞에 길게 붙으면 오류 줄을 골라 두 줄까지
function brief(why) {
  const all = why.split("\n").filter(l => l.trim()), hot = all.filter(l => !/\bwarn(ing)?\b/i.test(l) && /emerg|error|fatal|fail|denied|cannot|invalid|refused|timed out|not found|실패|없|못/i.test(l)), pick = (all.length > 2 && hot.length ? hot : all).slice(0, 2).map(l => l.length > 220 ? `${l.slice(0, 219)}…` : l);
  return pick.join("\n");
}
const undoneHTML = f => !f ? "" : f.lost ? `<b class="bad">복구 실패. 서버 확인 필요</b>${f.kept ? ` 백업 <span class="mono">${esc(f.kept)}</span>` : ""}` : f.back ? "이전 인증서로 복구됨" : "";

/* ---------- 배포 한 건: 단계 표의 한 줄 ---------- */
function stageHTML(d, s, sel, body) {
  const rs = inStage(d, s), p = phase(d, s), n = k => count(rs, k), odd = rs.filter(x => drifted(d, x)).length, t = span(rs), held = holdOf(d.id), on = s === sel, pct = k => (n(k) / rs.length * 100).toFixed(1);
  const word = { wait: `<b>${held && holdBlock(held) || ruled(d) ? "진행 불가" : "승인 대기"}</b>`, run: `<b>${d.status === "cancelling" ? "중단 중" : unfinished(d).length ? "배포 중" : "마무리 중"}</b>`, next: "대기", skip: "미배포" }[p] ?? (n("failed") ? `<b class="bad">실패 ${n("failed")}</b>` : odd ? `확인 필요 ${odd}` : n("skipped") ? `미배포 ${n("skipped")}` : "완료");
  const when = p === "wait" ? waited(d.hold.since) : t?.[1] && !["run", "next"].includes(p) ? ymd(t[1]) === ymd(d.started_at) ? hm(t[1]) : sayWhen(t[1]) : "";
  return `<li class="stage${on ? " open" : ""}" data-k="stage:${s}"><a class="row" href="${stageHref(d, s)}" data-replace data-k="stage-go:${s}"${on ? ' aria-current="true"' : ""}><span class="name">${s}단계</span><span class="track" aria-hidden="true">${n("success") ? `<i data-w="${pct("success")}"></i>` : ""}${n("running") ? `<i class="busy" data-w="${pct("running")}"></i>` : ""}</span><span class="num"><b>${n("success")}</b><span class="mute">/${rs.length}</span><span class="sr">대 성공</span></span><span class="state">${word}</span><span class="when mute">${when}</span></a>${on ? body : ""}</li>`;
}
const stagesHTML = (d, sel, body) => `<section class="stages" aria-labelledby="dp-stages"><header class="cap"><h2 id="dp-stages">단계별 진행</h2><p class="mute">${tallyText(d.tally)}</p></header>
  <ol>${stages(d.results).map(s => stageHTML(d, s, sel, body)).join("")}</ol></section>`;

/* ---------- 펼친 단계의 조각 ---------- */
// rows: [이름, 값, 아래 한 줄, 오른쪽 단추]
const factsHTML = rows => rows.length ? `<dl>${rows.map(([k, val, more = "", act = ""], i) => `<div data-k="f:${k}:${i}"><dt>${k}</dt><dd${act ? ' class="with"' : ""}><div>${val}${mute(more)}</div>${act}</dd></div>`).join("")}</dl>` : "";
const head = (id, text, more = "") => `<header class="dp-h"><h3 id="${id}">${text}</h3>${more ? `<p class="mute">${more}</p>` : ""}</header>`;
const link = t => target(t.id)?.name === t.name ? `<a class="mono" href="#targets/${t.id}">${esc(short(t.name))}</a>` : `<span class="mono">${esc(short(t.name))}</span>`; // 지운 서버의 번호를 다른 서버가 받았을 수 있다
const inline = (list, max = 8) => `${list.slice(0, max).map(link).join(", ")}${list.length > max ? ` 외 ${list.length - max}대` : ""}`;
const lines = (list, more, max = 8) => `<ul class="dp-lines">${list.slice(0, max).map(t => `<li>${link(t)} ${mute(more(t))}</li>`).join("")}${list.length > max ? `<li class="mute">외 ${list.length - max}대</li>` : ""}</ul>`;
const hosts = (list, max = 6) => `<span class="mono">${list.slice(0, max).map(t => esc(short(t.name))).join(", ")}</span>${list.length > max ? ` 외 ${list.length - max}대` : ""}`; // 확인 상자 안에서는 링크 없이
const whyHTML = why => `<p class="dp-why${/[가-힣]/.test(why) ? "" : " mono"}">${esc(why)}</p>`; // 한글은 고정폭에서 띄어쓰기가 벌어진다
const offText = text => text ? `<p class="bad" id="dp-off">${esc(text)}</p>` : "";
// 확인 상자의 단추는 보낸 뒤 사라진다. 포커스를 첫 단추나 지금 펼친 단계로 돌려 둔다
const settle = (key, work) => work().finally(() => setTimeout(() => { if ([document.body, $("#view")].includes(document.activeElement)) ($(`[data-k="ask:${CSS.escape(key)}"]`) ?? $(".dp .stage.open .row") ?? $("#view h1"))?.focus({ preventScroll: true }); }));
// 보내기 바로 전에 허브에서 다시 읽는다
async function reread(id) {
  await load(true);
  if (hub.out || hub.fails) throw new Error("허브 상태를 확인하지 못해 보내지 않았습니다. 연결 복구 후 다시 시도하세요");
  return (await call(api(id))).json();
}
const here = id => state.route.params.id === Number(id) && state.route.path.startsWith("deployments/");
// 보낸 뒤에는 화면이 바뀌므로 제목이 보이게 맨 위로 올린다
const toTop = (id, out) => { if (out.ok && here(id)) scrollTo(0, 0); };

/* ---------- 승인 대기 ---------- */
const alertSince = t => data("/api/alerts")?.rows.find(a => a.target_id === t.id && a.kind === "unreachable" && !a.resolved_at)?.first_seen;
const oddHTML = (d, list) => lines(list.map(server), t => meta(t.error ? errorText(t.error) : t.version !== null ? `#${t.version}` : "미등록 인증서", early(t.x) ? `${sayWhen(t.checked_at)} 점검 기준` : "배포 후 변경됨"));

function checks(d, out, cut) {
  const v = d.version_id, did = d.results.filter(x => x.status === "success"), real = did.filter(x => x.fp_after), odd = did.filter(x => drifted(d, x)), rows = [];
  const rule = d.results.filter(x => x.status === "pending" && goes(x)).map(server).filter(t => t.problems.length), down = out.filter(t => t.error && !t.problems.length), blind = out.filter(t => !t.error && !t.fp);
  if (rule.length) rows.push(["설정 오류", lines(rule, t => esc(polite(t.problems[0]))), "", dropAsk(d, rule, "rule")]);
  if (down.length) rows.push(["접속 불가", lines(down, t => { const at = alertSince(t); return meta(errorText(t.error), at && `${sayDay(at)}부터`); }), "", sim() ? "" : dropAsk(d, down, "down")]);
  if (odd.length) rows.push(["인증서 불일치", oddHTML(d, odd)]);
  else if (real.length) rows.push(["이전 단계", `${real.length}대 모두 #${v} 사용`]);
  if (did.length > real.length) rows.push(["시험 모드", `${did.length - real.length}대 성공 기록`, "서버 변경 없음"]);
  if (!did.length) rows.push(["이전 단계", "성공한 서버 없음", "첫 성공까지 1대씩 배포"]);
  if (blind.length) rows.push(["미점검", inline(blind)]);
  if (cut.length) rows.push(["배포 제외", inline(cut), "이번 배포에서 미배포"]);
  const seen = new Set(did.map(x => target(x.target_id)?.type)), fresh = Object.entries(TYPE).map(([k, l]) => [l, out.filter(t => t.type === k && !seen.has(k)).length]).filter(([, n]) => n);
  if (did.length && fresh.length) rows.push(["첫 배포 유형", fresh.map(([l, n]) => `${l} ${n}대`).join(", ")]);
  // 복구하는 길: 이 서버들이 지금 쓰는 인증서를 다시 배포한다. 이미 새 인증서를 쓰는 서버는 복구할 것이 없다
  const same = out.filter(t => !t.error && t.version === v), old = out.filter(t => t.fp && t.version !== v), was = uniq(old.map(t => t.version).filter(n => n !== null)).map(n => [n, old.filter(t => t.version === n).length]).sort((a, b) => b[1] - a[1]);
  if (same.length) rows.push([`#${v} 사용 중`, same.length === out.length ? `${out.length}대 모두` : `${same.length}대`, "같은 인증서 재설치"]);
  if (!sim() && old.length) rows.push(["복구용 인증서", was.length ? was.slice(0, 2).map(([n]) => `<span class="mono">${certLink(n)}</span> ${expiry(version(n)?.not_after)}`).join(", ") : "없음", was.length ? "" : "현재 사용 중인 인증서가 허브에 미등록"]);
  return factsHTML(rows);
}
// 서버를 배포에서 제외한다. 이번 한 번만 건너뛰는 기능은 허브에 없다
function dropAsk(d, list, what) {
  if (!can()) return "";
  const key = `dep-drop:${d.id}:${what}`, token = list.map(t => t.id).join(), kept = isSending(key) && asking(key) ? state.ask.token.split(",").map(target).filter(Boolean) : list, off = closed();
  return asking(key) && !off ? askBox({ key, token, cls: "", title: `${kept.length}대 배포 제외`, yes: `${kept.length}대 제외`, body: `<p>${hosts(kept, 20)}</p><p>다시 대상에 넣을 때까지 이후 배포에서도 빠지고 현재 인증서를 유지합니다.</p>` })
    : askButton({ key, token, cls: what === "fail" ? "" : "small", text: what === "fail" ? `실패한 ${list.length}대 배포 제외` : `${list.length}대 배포 제외`, off: off ? "dp-off" : "" });
}
DO["dep-drop"] = (rest, token) => settle(`dep-drop:${rest}`, async () => {
  const failed = []; let done = 0;
  for (const t of token.split(",").map(target).filter(t => t?.enabled)) { const o = await send(`/targets/${t.id}/enabled`, [["name", t.name], ["enabled", "0"]]); if (o.ok) done++; else failed.push(spoken(o)); }
  toast(failed.length ? `${done}대 배포 제외, ${failed.length}대 실패. ${failed.join(" ")}` : `${done}대 배포 제외됨`, { kind: failed.length ? "fail" : "ok" });
});

// 중단하면 바뀐 채 남는 것과 바뀌지 않는 것
function stopAsk(d) {
  const key = `dep-stop:${d.id}`, token = d.hold?.token ?? d.status, off = hubDown(), did = d.results.filter(x => x.status === "success" && x.fp_after), tried = count(d.results, "success") - did.length, run = d.results.filter(x => x.status === "running"), rest = d.results.filter(x => x.status === "pending"), old = uniq(rest.map(x => target(x.target_id)?.version).filter(Boolean));
  if (!asking(key) || off) return askButton({ key, token, cls: "stop", text: "배포 중단", off: off ? "dp-off" : "" });
  const row = (k, n, more) => `<dt>${k}</dt><dd>${n}${mute(more)}</dd>`;
  return askBox({ key, token, cls: "danger", yes: "배포 중단", no: "닫기", title: `배포 #${d.id} 중단`, body: `<p>중단한 배포는 이어서 진행할 수 없습니다.</p><dl class="facts">
    ${row(`#${d.version_id} 유지`, `${did.length}대`, did.length ? hosts(did) : "")}${tried ? row("시험 모드", `${tried}대`, "서버 변경 없음") : ""}${run.length ? row("진행 중", `${run.length}대 완료 후 중단`, hosts(run)) : ""}
    ${row("미배포", meta(`${rest.length}대`, old.length === 1 && `현재 #${old[0]} ${expiry(version(old[0])?.not_after, "left")}`), rest.length ? hosts(rest) : "")}</dl>` });
}
DO["dep-stop"] = id => settle(`dep-stop:${id}`, async () => { const out = await send(`/deployments/${id}/cancel`); toTop(id, out); toast(!out.ok ? spoken(out) : deployment(id)?.status === "cancelling" ? "중단 요청됨. 진행 중인 서버까지 완료 후 중단" : `배포 #${id} 중단됨`, { kind: out.ok ? "" : "fail" }); });
// token 은 "승인 대기의 값|나갈 서버들". 둘 중 하나라도 달라지면 확인 상자가 닫힌다 (askBox)
const goToken = d => `${d.hold.token}|${inStage(d, d.hold.next).map(server).filter(t => goes(t.x)).map(t => t.id).join()}`;
DO["dep-go"] = (id, token) => settle(`dep-go:${id}`, async () => {
  const d = await reread(id);
  if (!d.hold || goToken(d) !== token) throw new Error("상태가 변경되어 승인하지 않았습니다. 내용을 확인하고 다시 시도하세요");
  const out = await send(`/deployments/${id}/continue`, [["hold", token.slice(0, token.lastIndexOf("|"))]]); toTop(id, out); toast(out.ok ? "승인됨. 배포 시작" : spoken(out), { kind: out.ok ? "ok" : "fail" });
});

const later = (d, s) => d.results.filter(x => x.status === "pending" && x.stage > s && goes(x));
// 이 단계가 끝난 뒤: [다음 단계, 넘어가는 방식]
function nextOf(d, s) {
  const list = later(d, s), n = list.length && Math.min(...list.map(x => x.stage));
  return !list.length ? ["마지막 단계", ""] : [`${n}단계 ${list.filter(x => x.stage === n).length}대`, d.stage_approval ? "승인 후 진행" : "자동 진행"];
}
const sizeText = g => g.size === 1 ? "1대씩" : g.list.length === 1 ? "한 번에" : g.list[0].length === 1 && g.list.length > 2 ? `첫 성공까지 1대씩, 이후 ${g.size}대씩` : `${g.size}대씩`;
const cutCell = t => ({ cls: "cut", flag: t.host ? "제외" : "삭제된 서버" });
const planHTML = (d, g, opt = {}) => `${head("dp-plan", "배포 순서", meta(sizeText(g), g.size > 1 && g.list.length > 1 && "실패 시 같은 차까지 배포 후 중단"))}${orderHTML(g.list, { size: g.size, cell: t => goes(t.x) ? riskCell(t) : cutCell(t), ...opt })}`;

function holdHTML(d) {
  const s = d.hold.next, all = inStage(d, s).map(server), out = all.filter(t => goes(t.x)), cut = all.filter(t => !goes(t.x)), g = groups(d, s), rest = later(d, s), v = d.version_id, stuck = holdOf(d.id) && holdBlock(holdOf(d.id));
  if (stuck) return `<div class="detail">${factsHTML([["사유", esc(stuck.why)]])}<div class="act">${can() ? stopAsk(d) : ""}${asking(`dep-stop:${d.id}`) ? "" : `<a class="btn" href="${stuck.next ? `#certs/${stuck.next.id}` : "#certs"}">${stuck.next ? `인증서 #${stuck.next.id} 보기` : "인증서 보기"}</a>`}${can() ? offText(hubDown()) : mute("운영자 중단 필요")}</div></div>`;
  const down = out.filter(t => t.error), failAt = sim() ? -1 : g.list.findIndex(b => b.some(t => goes(t.x) && t.error)), left = failAt < 0 ? 0 : g.list.slice(failAt + 1).flat().filter(t => goes(t.x)).length + rest.length;
  const first = failAt < 0 ? [] : g.list[failAt].filter(t => goes(t.x) && t.error), halt = left ? `${names(first, 3)} 실패 시 중단, 이후 ${left}대 미배포` : "", odd = d.results.filter(x => drifted(d, x));
  const key = `dep-go:${d.id}`, token = goToken(d), off = closed() ?? (ruled(d) ? "설정 오류 서버를 수정하거나 배포에서 제외해야 승인 가능" : null), ask = asking(key) && !off, stop = asking(`dep-stop:${d.id}`) && !hubDown(), [next, how] = nextOf(d, s), at = [...out, ...d.results.filter(x => x.status === "success").map(server)].map(t => t.checked_at).filter(Boolean).sort()[0];
  const what = out.length ? `${out.length}대 배포` : `${s}단계 없이 계속`, prev = d.hold.done === null ? "앞 단계" : `${d.hold.done}단계`;
  return `<div class="detail"><section aria-labelledby="dp-see">${head("dp-see", "사전 점검", `${meta(at ? `${sayWhen(at)} 점검` : "점검 기록 없음", hub.s.hub.scan_interval ? "" : "자동 점검 꺼짐")}${can() ? ` ${scanButton("지금 점검", "link", "scan-hold")}` : ""}`)}${checks(d, out, cut)}</section>
    <section aria-labelledby="dp-plan">${planHTML(d, g, { failAt, edge: halt })}</section>${can() ? "" : `<p class="act">${mute("운영자 승인 필요")}</p>`}</div>
    ${!can() ? "" : `<div class="dock">${stop ? "" : ask ? askBox({ key, token, cls: out.length ? "main" : "", title: out.length ? `${s}단계 ${out.length}대에 인증서 #${v} 배포` : `${s}단계 없이 계속`, yes: what, no: "취소",
        body: sim() ? "<p>시험 모드. 서버를 변경하지 않고 성공으로 기록합니다.</p>" : `${down.length || odd.length ? `<dl class="facts">${down.length ? `<dt>접속 불가</dt><dd>${hosts(down)}${mute(halt)}</dd>` : ""}${odd.length ? `<dt>인증서 불일치</dt><dd>${hosts(odd)}</dd>` : ""}</dl>` : ""}<p>${prev} 서버의 서비스가 정상인지 확인한 뒤 배포하세요.</p>` }) : `${askButton({ key, token, text: what, cls: out.length ? "main" : "", off: off ? "dp-off" : "" })}<p class="say mute">${meta(how ? `다음 ${next}` : next, how)}</p>`}
      ${ask ? "" : stopAsk(d)}${offText(off ?? hubDown())}</div>`}`;
}

/* ---------- 배포 중, 차례 전 ---------- */
// 화면 읽기 프로그램에 읽히는 진행 수는 10초에 한 번까지만 바꾼다. 화면의 수는 그대로 움직인다
const calm = { key: "", text: "", at: 0 };
function spaced(key, text) { if (calm.key !== key || now() - calm.at >= 1e4) Object.assign(calm, { key, text, at: now() }); return calm.text; }
function runHTML(d, s) {
  const rs = inStage(d, s), g = groups(d, s), at = g.list.findIndex(b => b.some(t => t.x.status === "running")), run = rs.filter(x => x.status === "running").map(server), end = rs.length - count(rs, "pending") - run.length, failed = rs.filter(x => x.status === "failed"), stopping = d.status === "cancelling", last = !unfinished(d).length, [next, how] = nextOf(d, s);
  const risky = failed.length || stopping || sim() ? -1 : g.list.findIndex(b => b.some(t => t.x.status === "pending" && goes(t.x) && t.error));
  const flag = t => ({ success: { cls: "ok", flag: t.x.has_log ? `<a href="${resultHref(d, t.x)}"><span class="sr">${esc(short(t.name))} 로그, </span>${took(t.x.started_at, t.x.finished_at)}</a>` : took(t.x.started_at, t.x.finished_at) }, failed: { cls: "bad", flag: "실패" }, running: { cls: "run", flag: "배포 중" }, skipped: cutCell(t) })[t.x.status] ?? (goes(t.x) ? riskCell(t) : cutCell(t));
  const rows = [...(run.length ? [["진행 중", inline(run)]] : []), ...failRows(d, failed), ...(last ? [] : [["다음", stopping || failed.length ? "중단" : next, stopping || failed.length ? "진행 중인 서버 완료 후" : how]])]; // 다 끝났으면 단계 줄이 "마무리 중"이라고 말한다
  return `<div class="detail">${rows.length ? factsHTML(rows) : ""}
    ${can() && !stopping && !last ? `<div class="act">${stopAsk(d)}${asking(`dep-stop:${d.id}`) || failed.length ? "" : mute("진행 중인 서버까지 완료 후 중단")}${offText(hubDown())}</div>` : ""}
    <section aria-labelledby="dp-plan">${planHTML(d, g, { running: at, failAt: risky, cell: flag })}</section><span data-count hidden>${spaced(`${d.id}:${s}`, `${s}단계 ${rs.length}대 중 ${end}대 완료`)}</span></div>`;
}
function nextHTML(d, s) {
  const g = groups(d, s), all = inStage(d, s).map(server), out = all.filter(t => goes(t.x)), down = out.filter(t => t.error && !t.problems.length), rule = out.filter(t => t.problems.length), blind = out.filter(t => !t.error && !t.fp), prev = stages(d.results).filter(x => x < s).at(-1);
  return `<div class="detail">${factsHTML([["시작", prev === undefined ? "대기" : `${prev}단계 완료 후 ${d.stage_approval ? "승인" : "자동 진행"}`], ...(rule.length ? [["설정 오류", inline(rule)]] : []), ...(down.length ? [["접속 불가", inline(down)]] : []), ...(blind.length ? [["미점검", inline(blind)]] : [])])}<section aria-labelledby="dp-plan">${planHTML(d, g)}</section></div>`;
}

/* ---------- 끝난 단계: 실패한 까닭과 남은 일 ---------- */
function failRows(d, list) {
  return [...list.slice(0, 8).map(x => {
    const t = target(x.target_id), raw = x.has_log ? data(logURL(d.id, x.id)) : null, f = raw ? failure(raw, t) : null, scan = can() && !working(d) ? ` ${scanButton("지금 점검", "link", `scan:${x.id}`)}` : "";
    const cur = !t ? "" : t.error ? `현재 ${errorText(t.error)}` : t.fp ? `현재 ${certOf(t.fp) ? `#${certOf(t.fp).id}` : "미등록 인증서"}` : "", when = cur && early(x) ? ` (마지막 점검 ${sayWhen(t.checked_at)} 기준)` : "";
    return ["실패", `<a class="mono" href="${resultHref(d, x)}">${esc(short(x.name))}</a>${f?.step ? ` ${esc(f.step)}` : ""}${f?.why ? whyHTML(brief(f.why)) : ""}`, `${meta(!x.has_log ? "로그 없음" : f ? undoneHTML(f) : esc(errorOf(logURL(d.id, x.id)) ?? "로그 불러오는 중"), cur + when, x.has_log && `<a href="${resultHref(d, x)}" data-k="log:${x.id}"><span class="sr">${esc(short(x.name))} </span>로그 보기</a>`)}${when ? scan : ""}`];
  }), ...(list.length > 8 ? [["실패", `외 ${list.length - 8}대`]] : [])];
}
// 허브의 문구 가운데 화면이 이미 말한 것을 뺀 나머지 (실행 오류, 강제 종료, 도중에 바뀐 서버)
const extra = d => polite((d.message ?? "")
  .replace(/^사용자가 중단했다\. 중단 요청 때 진행 중이던 묶음의 결과:\s*/, "")
  .replace(/배포 도중 대상 (\d+대)가 삭제.*?전체 배포로 보낼 것\.$/, "배포 중 변경되거나 제외된 서버 $1 미배포")
  .replace(/^허브 종료\([^)]*\)로 \d+단계에서 멈췄다\. 이미 플레이북을 시작한.*?다시 배포로 이어 갈 것\./, "")
  .replace(/^허브 종료가 시작돼 배포를 시작하지 않았다\..*$/, "시작 전 허브 종료")
  .replace(/^(?!.*재시작)[^.]*(?:멈췄다|중단했다)\.?\s*(?:(?:이후|나머지) 대상은 건너뛰었다\.?)?\s*/, ""));
// 재배포할 수 없는 까닭. 허브의 말이 가리키는 배포와 인증서를 바로 열 수 있게 한다
function whyNot(d) {
  const why = d.retry.reason ?? "", dep = why.match(/더 최근 배포\(#(\d+)\)/)?.[1], cert = Number(why.match(/(?:새|최신) 인증서\(버전 #(\d+)\)/)?.[1]);
  return dep ? `최근 배포 <a href="#deployments/${dep}">#${dep}</a>에서만 가능` : cert ? `최신 인증서 ${certLink(cert)} 등록됨. 인증서 ${certLink(d.version_id)} 화면에서 배포` : esc(polite(why));
}
// 재배포하면 나가는 서버와 단계 (deployer._retry_targets 와 같은 판단). 단계는 지금 설정의 것을 따른다
function retryPlan(d) {
  const r = d.retry, f = state.ui.retry?.id === d.id ? state.ui.retry : state.ui.retry = { id: d.id, skip: false, approval: hub.s.hub.approval }, both = r.runnable_failed > 0 && r.runnable_skipped > 0, skip = !r.runnable_failed || both && f.skip;
  const list = d.results.filter(x => (x.status === "failed" || skip && x.status === "skipped") && goes(x)).map(server), all = stages(list), first = list.filter(t => t.stage === all[0]).length;
  return { f, both, skip, n: list.length, all, first, list, token: `${skip ? 1 : 0}|${f.approval ? 1 : 0}|${list.map(t => `${t.id}.${t.stage}`).join()}`, text: f.approval && all.length > 1 ? `${all[0]}단계 ${first}대 재배포` : `${list.length}대 재배포` };
}
function retryHTML(d, main) {
  const r = d.retry, p = retryPlan(d), key = `dep-retry:${d.id}`, off = closed(), why = d.status === "cancelled" ? "중단 사유가 해소됐는지 확인한 뒤 배포하세요." : d.status === "interrupted" && r.failed ? "실패한 서버는 설치 도중 끊겼을 수 있으니 로그를 확인한 뒤 배포하세요." : r.runnable_failed ? "원인이 그대로면 같은 서버에서 다시 실패합니다." : "";
  const ask = asking(key) && !off ? askBox({ key, token: p.token, cls: "main", title: `${p.n}대에 인증서 #${d.version_id} 재배포`, yes: p.text, body: `<p>${p.all.length < 2 ? `${p.all[0]}단계` : p.f.approval ? `${p.all[0]}단계 ${p.first}대 배포 후 승인 대기, 남은 ${p.n - p.first}대` : `${byStage(p.list)} 순서로 자동 진행`}</p>${why ? `<p>${why}</p>` : ""}` }) : "";
  const check = (name, k, on, text) => `<label class="check"><input type="checkbox" data-change="${name}" data-k="retry:${k}"${on ? " checked" : ""}>${text}</label>`;
  const opts = `${p.both ? check("dp-skip", "skip", p.f.skip, `미배포 ${r.runnable_skipped}대 포함`) : ""}${p.all.length > 1 ? check("dp-approval", "approval", p.f.approval, "단계별 승인") : ""}`;
  return { ask, off, opts: opts ? `<div class="dp-opts">${opts}</div>` : "", button: askButton({ key, token: p.token, cls: main ? "main" : "", text: p.text, off: off ? "dp-off" : "" }) };
}
CHANGE["dp-skip"] = el => { state.ui.retry.skip = el.checked; render(); };
CHANGE["dp-approval"] = el => { state.ui.retry.approval = el.checked; render(); };
// 보내는 대수를 약속한 단추다. 다시 읽은 대상이 본 것과 다르면 보내지 않는다 (허브는 대수를 견주지 않는다)
DO["dep-retry"] = (id, token) => settle(`dep-retry:${id}`, async () => {
  const d = await reread(id), p = d.retry.allowed ? retryPlan(d) : null;
  if (p?.token !== token) throw new Error("재배포 대상이 변경되어 보내지 않았습니다. 내용을 확인하고 다시 시도하세요");
  const out = await send(`/deployments/${id}/retry`, [...(p.skip ? [["include_skipped", "on"]] : []), ...(p.f.approval ? [["stage_approval", "on"]] : [])]), n = numberIn(out.location);
  if (!out.ok) { toast(spoken(out), { kind: "fail" }); return; }
  const cut = spoken(out).match(/(\d+대)/)?.[1]; // 그사이 지우거나 제외한 서버는 허브가 뺀다
  toast(`배포 #${n} 시작${cut ? `. ${cut} 제외됨` : ""}`, { kind: "run", link: here(id) ? null : [`#deployments/${n}`, `배포 #${n} 보기`] }); if (here(id)) go(`#deployments/${n}`); schedule();
});
// 사람이 중단한 배포: 이미 바뀐 서버를 이전 인증서로 돌려놓는 길. 어느 서버를 고를지 넘기고 배포 준비 화면에서 확인한다
function undoOf(d) {
  if (d.status !== "cancelled" || !newest(d) || !can() || live()) return null;
  const list = d.results.filter(x => x.status === "success" && x.fp_before && x.fp_after && x.fp_before !== x.fp_after && goes(x) && !target(x.target_id).error && target(x.target_id).fp === x.fp_after), by = uniq(list.map(x => x.fp_before)).map(certOf).filter(v => v && !gone(v.not_after)).map(v => ({ v, list: list.filter(x => x.fp_before === v.fp) }));
  return by.sort((a, b) => b.list.length - a.list.length)[0] ?? null;
}
ACT["dp-undo"] = () => {
  const d = data(api(state.route.params.id)), u = d && undoOf(d); if (!u) return;
  const F = (state.ui.prep ??= {})[u.v.id] ??= { picked: new Map(), find: "", said: "", at: null, scope: null }; // 배포 준비 화면이 읽는 선택 서버 (console-certs.js 의 mem)
  F.picked = new Map(u.list.map(x => [x.target_id, x.name])); go(`#certs/${u.v.id}/deploy?scope=selected`);
};
// 끝난 단계를 펼쳤을 때. 남은 일(미배포, 재배포, 복구)은 지금 봐야 할 단계에서만 보인다
function endHTML(d, s) {
  const last = !working(d) && !d.hold && s === home(d), failed = (last ? d.results : inStage(d, s)).filter(x => x.status === "failed"), odd = inStage(d, s).filter(x => drifted(d, x)), rows = failRows(d, failed);
  if (odd.length) rows.push(["확인 필요", oddHTML(d, odd), "", odd.some(early) ? scanButton("지금 점검", "btn small", "scan-odd") : ""]);
  let act = "", opts = "";
  if (last) {
    const r = d.retry, cut = d.results.filter(x => x.status === "skipped"), did = d.results.filter(x => x.status === "success"), more = extra(d), undo = undoOf(d), again = d.retried_by.length > 0, ok = d.status === "success";
    if (d.status === "interrupted" || more) rows.push(["사유", more ? esc(more) : "허브 종료"]);
    if (d.status === "cancelled" && did.length) rows.push(["배포됨", `${did.length}대`, byStage(did)]);
    if (cut.length) rows.push(["미배포", `${cut.length}대`, ok ? "배포 중 제외되거나 변경됨" : stages(cut).length > 1 ? byStage(cut) : ""]);
    if (undo) rows.push(["복구용 인증서", `<span class="mono">${certLink(undo.v.id)}</span> ${expiry(undo.v.not_after)}`, undo.list.length < did.length ? `복구 제외 ${hosts(did.filter(x => !undo.list.includes(x)), 3)}` : ""]);
    for (const n of d.retried_by) { const x = deployment(n); rows.push(["재배포", `<a class="mono" href="#deployments/${n}">#${n}</a>${x ? ` ${DEP[x.status][0]}` : ""}`]); }
    // 이미 재배포했으면 다시 권하지 않는다
    if (!again && !ok && (r.failed || r.skipped)) {
      if (r.excluded.length) rows.push(["재배포 제외", `${r.excluded.length}대`, r.excluded.slice(0, 8).map(e => `<span class="mono">${esc(short(e.name))}</span> ${esc(e.why)}`).join(", ") + (r.excluded.length > 8 ? ` 외 ${r.excluded.length - 8}대` : "")]);
      if (!r.allowed) rows.push(["재배포", "불가", whyNot(d)]);
      else if (can()) {
        const R = retryHTML(d, !undo), bad = newest(d) ? failed.filter(goes).map(server) : [], drop = bad.length ? dropAsk(d, bad, "fail") : "", dropping = asking(`dep-drop:${d.id}:fail`) && !R.off;
        opts = undo || R.ask || dropping ? "" : R.opts;
        act = R.ask || (dropping ? drop : `${undo ? `<button type="button" class="btn main" data-act="dp-undo" data-k="undo">${undo.list.length}대 복구 검토</button>` : ""}${R.button}${drop}${undo ? R.opts : ""}${offText(R.off)}`);
      }
    } else if (undo) act = `<button type="button" class="btn main" data-act="dp-undo" data-k="undo">${undo.list.length}대 복구 검토</button>`;
  }
  return rows.length || act ? `<div class="detail">${factsHTML(rows)}${opts}${act ? `<div class="act">${act}</div>` : ""}</div>` : "";
}

/* ---------- 서버별 결과 ---------- */
const ORDER = { failed: 0, running: 1, success: 3, pending: 4, skipped: 5 };
function changeHTML(x) {
  if (x.status === "skipped" || x.status === "pending") return "";
  if (!x.fp_before && !x.fp_after) return mute(x.status === "success" ? "시험 모드" : "확인 불가");
  const a = certNo(x.fp_before) || "미확인", b = certNo(x.fp_after) || "미확인";
  return x.fp_before === x.fp_after ? `<span class="mono">${b}</span> ${mute("유지")}` : `<span class="mono">${a}<span class="sr">에서</span><span class="mute" aria-hidden="true"> → </span>${b}</span>`;
}
function resultsHTML(d, s, r) {
  const rs = inStage(d, s).map((x, i) => ({ x, i, o: drifted(d, x) ? 2 : ORDER[x.status] ?? 3 })).sort((a, b) => a.o - b.o || a.i - b.i).map(y => y.x), t = span(rs), open = r.params.resultId, old = rs.filter(early).map(x => target(x.target_id).checked_at).sort()[0], logs = rs.some(x => x.has_log);
  const row = x => `<tr data-k="r:${x.id}" data-href="${resultHref(d, x)}"${x.id === open ? ' class="on"' : ""}><th scope="row"><a class="mono" data-row data-k="row:${x.id}" href="${resultHref(d, x)}"${x.id === open ? ' aria-current="true"' : ""}>${esc(short(x.name))}</a></th>
    <td>${["skipped", "pending"].includes(x.status) ? mute(RES[x.status][0]) : st(RES[x.status][1], RES[x.status][0])}</td>${t ? `<td>${changeHTML(x)}</td>` : ""}<td data-l="현재">${nowHTML(server(x))}</td>${t ? `<td class="c-at">${mute(x.started_at ? time(x.started_at, "hms") : "")}</td><td class="c-took num">${x.started_at && x.finished_at ? took(x.started_at, x.finished_at) : ""}</td>` : ""}${logs ? `<td class="c-log num">${x.has_log ? `<a class="more" href="${resultHref(d, x)}"><span class="sr">${esc(short(x.name))} 로그 </span>보기</a>` : ""}</td>` : ""}</tr>`;
  return `<section class="sec" aria-labelledby="dp-rs"><header class="cap"><h2 id="dp-rs">${s}단계 서버 <span class="cnt-n">${rs.length}</span></h2><span data-count hidden>${s}단계 서버 ${rs.length}대</span>${t?.[1] ? `<p class="mute">${meta(`${hms(t[0])} 시작`, took(t[0], t[1]))}</p>` : ""}</header>
    <table class="tbl dp-rs" aria-labelledby="dp-rs"><thead class="stick"><tr><th scope="col">서버</th><th scope="col">결과</th>${t ? '<th scope="col">인증서</th>' : ""}<th scope="col">현재 인증서</th>${t ? '<th scope="col" class="c-at">시작</th><th scope="col" class="c-took num">소요 시간</th>' : ""}${logs ? '<th scope="col" class="c-log num">로그</th>' : ""}</tr></thead><tbody>${rs.map(row).join("")}</tbody></table>
    ${old ? `<p class="under">현재 인증서는 마지막 점검(${sayWhen(old)}) 기준 ${scanButton("지금 점검", "link", "scan-rs")}</p>` : ""}</section>`;
}

/* ---------- 서버 한 대: 결과, 지문, 단계, 로그 ---------- */
function oneHTML(d, x) {
  const shut = (s, cls) => `<a class="link ${cls}" href="${s}" data-k="${cls || "close"}">`;
  if (!x) return `<aside aria-labelledby="dp-one" data-k="one"><header><h2 id="dp-one">서버 기록 없음</h2>${shut(`#deployments/${d.id}`, "")}닫기</a></header><p class="mute">배포 #${d.id}에 없는 번호</p></aside>`;
  const u = logURL(d.id, x.id), raw = x.has_log ? data(u) : "", t = target(x.target_id), f = raw && x.status === "failed" ? failure(raw, t) : null, list = raw ? steps(raw) : [], text = raw ? raw.replace(/\n+$/, "").split("\n") : [];
  const fact = (k, v) => v ? `<dt>${k}</dt><dd>${v}</dd>` : "", fp = h => h ? `${certOf(h) ? `<span class="mono">${certLink(certOf(h).id)}</span>` : "미등록 인증서"} ${mute(fpShort(h))}` : "", at = t?.checked_at && mute(early(x) ? `마지막 점검(${sayWhen(t.checked_at)}) 기준` : `${sayWhen(t.checked_at)} 점검`);
  const said = { success: x.fp_after ? "" : "시험 모드, 서버 변경 없음", failed: meta(f?.step && esc(f.step), undoneHTML(f)), skipped: raw ? esc(polite(raw)) : "서버 변경 없음" }[x.status] ?? "";
  return `<aside aria-labelledby="dp-one" data-k="one"><header><h2 id="dp-one" class="dp-name">${fullName(x.name)}</h2>${shut(stageHref(d, x.stage), "")}닫기</a></header>
    <p>${st(RES[x.status][1], RES[x.status][0])}${said ? ` ${said}` : ""}</p>${f?.why ? whyHTML(f.why) : ""}
    <dl class="facts">${fact("배포 전", fp(x.fp_before))}${fact("배포 후", fp(x.fp_after) || (x.status === "failed" && x.started_at ? "확인 불가" : ""))}${fact("현재", t ? `${nowHTML(t)} ${at || ""}${early(x) || drifted(d, x) ? ` ${scanButton("지금 점검", "link", "scan-one")}` : ""}` : mute("삭제된 서버"))}${fact("시작", x.started_at ? time(x.started_at, "say") : "")}${fact("소요 시간", x.started_at && x.finished_at ? took(x.started_at, x.finished_at) : "")}</dl>
    ${t ? `<p><a class="link" href="#targets/${t.id}">서버 설정</a></p>` : ""}
    ${!x.has_log ? "" : raw === undefined ? waiting(u) : `${list.length ? `<h3>실행 단계</h3><ol class="dp-steps">${list.map(s => `<li><span>${esc(s.name)}</span><span class="${s.st === "fatal" ? "bad" : "mute"}">${STEP[s.st] ?? ""}</span></li>`).join("")}</ol>` : ""}
      <header class="dp-h"><h3>로그 ${mute(`${text.length}줄`)}</h3><button type="button" class="link" data-act="dp-copy" data-v="${x.id}" data-k="copy-raw"><span class="sr">로그 </span>복사</button></header><pre class="dp-log" tabindex="0" aria-label="${esc(x.name)} 로그">${text.map(l => `<span${rawLevel(l)}>${esc(l.replace(/ \*{4,}$/, "")) || " "}</span>`).join("")}</pre>`}</aside>`;
}
const rawLevel = l => /^(fatal|failed):|\bFAILED!|UNREACHABLE!|^ERROR|^\[허브 검증 실패\]|^실행 오류/.test(l) ? ' class="bad"' : /^(TASK|PLAY|RUNNING HANDLER)\b/.test(l) ? ' class="hd"' : "";

/* ---------- 진행 기록 ---------- */
// 허브가 남긴 결과 줄로 시간순 기록을 만든다
function timeline(d) {
  const out = [], add = (at, text, k = "") => at && out.push({ at: Date.parse(at), text, k }), cert = fp => certOf(fp) ? `#${certOf(fp).id}` : fp.slice(0, 11);
  add(d.started_at, `배포 #${d.id} 시작. 인증서 #${d.version_id}, 서버 ${d.results.length}대, ${d.started_by}`);
  for (const x of d.results) {
    if (x.status === "skipped") continue;
    add(x.started_at, `${short(x.name)} 시작 (${x.stage}단계)`);
    if (x.status === "success") add(x.finished_at, `${short(x.name)} 성공. ${x.fp_after ? `${cert(x.fp_after)} 확인` : "시험 모드"}`);
    if (x.status === "failed") add(x.finished_at, `${short(x.name)} 실패. ${x.fp_after ? `${cert(x.fp_after)} 사용 중` : "인증서 확인 불가"}`, "bad");
  }
  const end = d.finished_at ?? new Date(Math.max(...out.map(l => l.at))).toISOString(), cut = d.results.filter(x => x.status === "skipped");
  for (const s of stages(cut)) add(end, `${s}단계 ${cut.filter(x => x.stage === s).length}대 미배포`);
  if (d.hold) add(d.hold.since ?? end, `${d.hold.done === null ? "" : `${d.hold.done}단계 완료. `}${d.hold.next}단계 ${d.hold.count}대 승인 대기`);
  else if (extra(d)) add(end, extra(d));
  if (d.finished_at) add(d.finished_at, `${DEP[d.status]?.[0] ?? d.status}. ${tallyText(d.tally)}, ${took(d.started_at, d.finished_at)}`);
  return out.map((l, i) => ({ ...l, i })).sort((a, b) => a.at - b.at || a.i - b.i);
}
function recordHTML(d) {
  const list = timeline(d);
  return `<section class="sec dp-rec" aria-label="진행 기록"><details data-k="rec"><summary><h2>진행 기록 <span class="cnt-n">${list.length}</span></h2><span class="more"></span></summary>
    <p><button type="button" class="link" data-act="dp-copy" data-v="" data-k="copy-rec"><span class="sr">진행 기록 </span>복사</button></p><ol id="dp-log" class="dp-log" role="log" tabindex="0" aria-label="배포 #${d.id} 진행 기록">${list.map(l => `<li data-k="l:${esc(l.text)}"${l.k ? ` class="${l.k}"` : ""}><time>${hms(l.at)}</time> ${esc(l.text)}</li>`).join("")}</ol></details></section>`;
}
ACT["dp-copy"] = async el => {
  const d = data(api(state.route.params.id)), raw = el.dataset.v, text = raw ? data(logURL(d.id, raw)) : timeline(d).map(l => `${ymd(l.at)} ${hms(l.at)} ${l.text}`).join("\n"), ok = await copyText(text);
  toast(ok ? `${raw ? "로그" : "진행 기록"} 복사됨` : "복사하지 못했습니다. 글자를 직접 선택해 복사하세요", { kind: ok ? "ok" : "fail" });
};

/* ---------- 오른쪽 단: 같은 인증서의 다른 배포, 재배포에서 빠진 서버 ---------- */
function sideHTML(d) {
  const all = [...hub.deps.values()].filter(x => x.version_id === d.version_id && x.id !== d.id).sort((a, b) => b.id - a.id), v = version(d.version_id);
  const past = all.length ? `<section aria-labelledby="dp-past">${cap("dp-past", `인증서 #${d.version_id} 다른 배포`, 0, v ? `#certs/${v.id}` : "")}<ul class="list">${all.slice(0, 5).map(x => `<li data-k="past:${x.id}"><div><p><a class="mono" href="#deployments/${x.id}">#${x.id}</a></p><p class="mute">${sayWhen(x.started_at)}</p></div><div class="end"><p>${statusHTML(x)}</p><p class="mute">${x.tally.success ?? 0}/${total(x.tally)}</p></div></li>`).join("")}</ul></section>` : "";
  const left = d.excluded.length ? `<section aria-labelledby="dp-left">${cap("dp-left", "재배포 제외 서버", d.excluded.length)}<ul class="list">${d.excluded.map(x => { const [, name, why] = x.match(/^(\S+) \((.+)\)$/) ?? [, x, ""]; return `<li><p class="mono">${esc(short(name))}</p><p class="mute">${esc(polite(why)).replace("건너뜀", "미배포")}</p></li>`; }).join("")}</ul></section>` : "";
  return `<aside aria-label="관련 배포" data-k="side">${past}${left}</aside>`;
}

/* ---------- 배포 한 건: 화면 ---------- */
function metaHTML(d) {
  const v = version(d.version_id);
  // 가운뎃점을 앞 조각에 붙여, 줄이 바뀌어도 점이 줄 첫머리에 오지 않는다
  return [statusHTML(d), `인증서 ${v ? `<a href="#certs/${v.id}">#${v.id}</a>` : `#${d.version_id}`} <span class="mono">${esc(d.cn)}</span>`, `${d.retry_of ? `<a href="#deployments/${d.retry_of}">#${d.retry_of}</a> 재배포` : esc(scopeText(d))} ${d.results.length}대`, d.stage_approval ? "단계별 승인" : "자동 진행", esc(d.started_by), `${sayWhen(d.started_at)} 시작`, d.finished_at ? `${took(d.started_at, d.finished_at)} 소요` : ""].filter(Boolean).map((part, i, all) => `<span class="dp-m">${i < all.length - 1 ? meta(part, " ") : part}</span>`).join("");
}
const needs = r => {
  const id = r.params.id, d = data(api(id)); if (!d) return [api(id)];
  const s = stageAt(d, r), logs = [...d.results.filter(x => x.status === "failed" && (x.stage === s || s === home(d))).slice(0, 8).map(x => x.id), r.params.resultId];
  return [api(id), d.hold && "/api/alerts", ...uniq(logs).filter(n => d.results.find(x => x.id === n)?.has_log).map(n => logURL(id, n))];
};
function html(r) {
  const id = r.params.id, u = api(id), d = data(u), crumb = '<p class="crumb"><a href="#deployments">배포</a></p>';
  if (!d) return hub.data.get(u)?.status === 404 ? gone404(`배포 #${id} 없음`, "#deployments", "배포 목록") : `<header class="lead">${crumb}<h1>배포 #${id}</h1></header>${waiting(u)}`;
  const s = stageAt(d, r), p = phase(d, s), one = resultAt(d, r), live1 = ["wait", "run", "next"].includes(p), body = p === "wait" ? holdHTML(d) : p === "run" ? runHTML(d, s) : p === "next" ? nextHTML(d, s) : endHTML(d, s);
  return `<header class="lead dp-lead">${crumb}<h1>배포 #${id}</h1><p>${metaHTML(d)}</p></header>
    <div class="dp ${one === undefined ? "split" : "beside"}"><div class="dp-body">${d.results.length ? `${stagesHTML(d, s, body)}${live1 ? "" : resultsHTML(d, s, r)}` : note("warn", "대상 서버 없음")}${recordHTML(d)}</div>${one === undefined ? sideHTML(d) : oneHTML(d, one)}</div>`;
}
// 진행 기록은 새 줄이 오면 맨 아래를 따라간다. 위를 보고 있으면 그대로 둔다
const tall = new WeakMap();
function after(root) {
  const log = $("#dp-log", root); if (!log) return;
  if (!tall.has(log) || log.scrollTop + log.clientHeight > tall.get(log) - 24) log.scrollTop = log.scrollHeight;
  tall.set(log, log.scrollHeight);
}
const title = r => { const d = data(api(r.params.id)); return `배포 #${r.params.id}${d ? `, ${DEP[d.status]?.[0] ?? d.status}` : ""}`; };
const key = r => `deployments/${r.params.id}`;
// 좁은 화면에서는 서버 한 대가 표의 자리를 차지하므로 포커스를 옮긴다. 넓으면 줄에 그대로 둔다
const focus = (r, from) => {
  const same = from?.startsWith(key(r)), was = same && from.match(/\/log\/(\d+)$/)?.[1];
  return r.params.resultId ? !same || NARROW.matches ? "#dp-one" : null : was ? `[data-k="row:${was}"]` : null;
};
const shared = { nav: "deployments", title, needs, html, after, key, focus };
view("deployments/:id", shared);
view("deployments/:id/log/:resultId", { ...shared, back: r => { const d = data(api(r.params.id)), x = d && resultAt(d, r); return x ? stageHref(d, x.stage) : `#deployments/${r.params.id}`; }, follow: () => true });
