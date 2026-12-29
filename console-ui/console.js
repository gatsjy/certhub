/* certhub.knuh 관리 콘솔
   지금은 목업 데이터로 돈다. 실제 허브에 붙일 때는 아래 backend 의 함수 셋을 fetch / EventSource 로 바꾸면 된다.
   새로 고치면 처음 상태로 돌아간다. */
(() => {
  "use strict";

  /* ---------- 도구 ---------- */
  const DAY = 864e5;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = s => String(s).replace(/[&<>"']/g, c => ESC[c]);
  // 문장 속 도메인과 날짜도 고정폭으로 보인다
  const codeHTML = s => esc(s).replace(/[\w*-]+(?:\.[\w*-]+)+|\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2})?|ECDSA P-\d+|RSA \d+/g, '<span class="mono">$&</span>');
  const icon = (n, s = 16) => `<svg class="i" width="${s}" height="${s}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
  const pad = n => String(n).padStart(2, "0");
  const iso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const hm = d => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const hms = d => `${hm(d)}:${pad(d.getSeconds())}`;
  const startOfDay = d => new Date(d.getFullYear(), d.getMonth(), d.getDate());
  const addDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n, d.getHours(), d.getMinutes(), d.getSeconds());
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const span = min => min < 1 ? "곧" : min < 60 ? `${min}분 뒤` : min < 1440 ? `${Math.floor(min / 60)}시간 ${min % 60}분 뒤` : `${Math.floor(min / 1440)}일 뒤`;

  // 같은 이름이면 늘 같은 값이 나오는 난수. 시리얼과 지문 목업에 쓴다
  function hex(seed, bytes) {
    let h = 2166136261;
    for (const ch of seed) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
    const out = [];
    for (let i = 0; i < bytes; i++) {
      h = (h + 0x6D2B79F5) | 0;
      let t = Math.imul(h ^ (h >>> 15), 1 | h);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      out.push(((t ^ (t >>> 14)) >>> 0 & 255).toString(16).padStart(2, "0").toUpperCase());
    }
    out[0] = ((parseInt(out[0], 16) & 127) || 75).toString(16).padStart(2, "0").toUpperCase(); // 시리얼은 양수
    return out.join(":");
  }

  // 분 시 일 월 요일. *, */n, a-b, a,b 를 읽는다
  function nextCron(expr, from) {
    const lim = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 6]];
    const f = expr.split(" ").map((p, i) => {
      const set = new Set();
      for (const part of p.split(",")) {
        const [range, step] = part.split("/");
        const [a, b] = range === "*" ? lim[i] : range.split("-").map(Number);
        for (let v = a; v <= (b ?? a); v += Number(step || 1)) set.add(v);
      }
      return set;
    });
    const d = new Date(from); d.setSeconds(0, 0); d.setMinutes(d.getMinutes() + 1);
    for (let n = 0; n < 60 * 24 * 62; n++) {
      if (!f[3].has(d.getMonth() + 1) || !f[2].has(d.getDate()) || !f[4].has(d.getDay())) { d.setDate(d.getDate() + 1); d.setHours(0, 0); n += 60; continue; }
      if (f[1].has(d.getHours()) && f[0].has(d.getMinutes())) return d;
      d.setMinutes(d.getMinutes() + 1);
    }
    return null;
  }

  /* ---------- 목업 데이터 ---------- */
  const RENEW_CRON = "0 2 * * *";
  const NOW = new Date();
  const LAST_2AM = (() => { const d = startOfDay(NOW); d.setHours(2); return d <= NOW ? d : addDays(d, -1); })();
  const ENVS = { prod: { name: "Production", note: "운영망" }, internal: { name: "Internal", note: "개발망" } };
  const ME = { name: "admin", ip: "10.20.0.15" };

  const CAS = {
    acme: {
      name: "HANUL ACME CA 02", kind: "acme", type: "사내 ACME (step-ca)", endpoint: "https://ca.hanul.internal/acme/ops/directory", life: 90, sig: "ECDSA-SHA256",
      key: "ECDSA P-384", until: "2031-05-13", root: { name: "HANUL Root CA G2", key: "ECDSA P-384", until: "2044-05-08" },
    },
    adcs: {
      name: "HANUL Issuing CA 01", kind: "adcs", type: "사내 AD CS", endpoint: "pki01.ad.hanul.internal\\HANUL-ISSUING-CA01", life: 365, sig: "SHA256-RSA",
      key: "RSA 4096", until: "2032-09-20", root: { name: "HANUL Root CA G1", key: "RSA 4096", until: "2040-09-17" },
    },
    ext: {
      name: "Sectigo OV R36", full: "Sectigo Public Server Authentication CA OV R36", kind: "ext", type: "외부 CA (파일로 받음)", endpoint: "없음. CSR을 내보내고 발급받은 파일을 올림", life: 199, sig: "SHA384-RSA",
      key: "RSA 3072", until: "2036-03-21", root: { name: "Sectigo Public Server Authentication Root R46", key: "RSA 4096", until: "2046-03-21" },
    },
  };

  const HOOK = {
    nginx: "nginx -t && systemctl reload nginx",
    httpd: "apachectl configtest && systemctl reload httpd",
    haproxy: "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy",
    minio: "systemctl restart minio",
    iis: "Import-PfxCertificate; Set-WebBinding -Port 443",
    ldaps: "Import-PfxCertificate; ldifde -i -f renew-ldaps.ldf",
    swanctl: "swanctl --load-creds && systemctl reload nginx",
  };
  const srv = env => ([host, ip, svc, kind, port = 443]) => ({ env, host, ip, svc, kind, port, via: kind === "iis" || kind === "ldaps" ? "WinRM 5986" : "SSH 22", hook: HOOK[kind], ok: true, test: null });
  const SERVERS = Object.fromEntries([
    ...[
      ["lb-01", "10.20.10.11", "nginx 1.26", "nginx"], ["lb-02", "10.20.10.12", "nginx 1.26", "nginx"],
      ["web-01", "10.20.11.21", "nginx 1.24", "nginx"], ["web-02", "10.20.11.22", "nginx 1.24", "nginx"], ["web-03", "10.20.11.23", "Apache 2.4", "httpd"],
      ["sso-01", "10.20.12.31", "nginx 1.26", "nginx"], ["sso-02", "10.20.12.32", "nginx 1.26", "nginx"],
      ["vpn-gw-01", "10.20.40.5", "strongSwan 5.9", "swanctl"], ["ex-01", "10.20.30.11", "IIS 10", "iis"], ["ex-02", "10.20.30.12", "IIS 10", "iis"],
      ["erp-01", "10.20.31.41", "IIS 10", "iis"], ["erp-02", "10.20.31.42", "IIS 10", "iis"], ["dc-01", "10.20.1.10", "AD LDAPS", "ldaps", 636],
      ["git-01", "10.20.21.15", "nginx 1.24", "nginx"], ["reg-01", "10.20.21.18", "nginx 1.26", "nginx"], ["k8s-lb-01", "10.20.50.10", "HAProxy 2.8", "haproxy", 6443],
      ["mon-01", "10.20.22.20", "nginx 1.24", "nginx"], ["s3-01", "10.20.60.31", "MinIO", "minio", 9000], ["api-01", "172.20.5.14", "nginx 1.18", "nginx"],
    ].map(srv("prod")),
    ...[
      ["dev-lb-01", "10.30.10.11", "nginx 1.26", "nginx"], ["ci-01", "10.30.21.15", "nginx 1.26", "nginx"],
      ["nexus-01", "10.30.21.18", "nginx 1.24", "nginx"], ["jira-stg-01", "10.30.22.7", "Apache 2.4", "httpd"],
    ].map(srv("internal")),
  ].map(s => [s.host, s]));
  Object.assign(SERVERS["erp-02"], { ok: false, test: "WinRM 401" });

  // left: 남은 날. before: 이 인증서만 따로 정한 갱신 시점. fail: 지난 자동 갱신의 실패 원인. again: 접속이 막힌 서버가 있는 동안 수동으로 돌렸을 때의 결과(없으면 성공)
  const SEED = {
    prod: [
      { cn: "vpn.hanul.internal", sans: ["vpn-gw-01.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 3, auto: true, on: ["vpn-gw-01"], fail: "challenge" },
      { cn: "sso.hanul.internal", sans: ["auth.hanul.internal", "sso-01.hanul.internal", "sso-02.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 7, auto: false, on: ["sso-01", "sso-02"] },
      { cn: "s3.hanul.internal", sans: ["*.s3.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 12, auto: false, on: ["s3-01"] },
      { cn: "erp.hanul.internal", sans: ["erp-report.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 24, auto: true, before: 20, on: ["erp-01", "erp-02"], again: "winrm" },
      { cn: "k8s-api.hanul.internal", sans: ["k8s-cp-01.hanul.internal", "k8s-cp-02.hanul.internal", "k8s-cp-03.hanul.internal", "kubernetes.default.svc", "10.20.50.10", "10.96.0.1"], ca: "acme", key: "ECDSA P-256", left: 39, auto: true, on: ["k8s-lb-01"] },
      { cn: "legacy-api.dmz.hanul.internal", sans: [], ca: "acme", key: "RSA 2048", left: 47, auto: true, on: ["api-01"] },
      { cn: "registry.hanul.internal", sans: [], ca: "acme", key: "ECDSA P-256", left: 52, auto: true, on: ["reg-01"] },
      { cn: "portal.hanul.internal", sans: ["www.portal.hanul.internal", "m.portal.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 64, auto: true, on: ["web-01", "web-02"] },
      { cn: "git.hanul.internal", sans: ["pages.git.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 71, auto: true, on: ["git-01"] },
      { cn: "grafana.mon.hanul.internal", sans: ["prometheus.mon.hanul.internal", "alertmanager.mon.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 83, auto: true, on: ["mon-01"] },
      { cn: "mail.hanul.internal", sans: ["autodiscover.hanul.internal", "owa.hanul.internal", "smtp.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 118, auto: true, on: ["ex-01", "ex-02"] },
      { cn: "*.hanul.example", sans: ["hanul.example"], ca: "ext", key: "RSA 2048", left: 143, auto: false, on: ["lb-01", "lb-02"] },
      { cn: "dc-01.ad.hanul.internal", sans: ["ldaps.ad.hanul.internal", "ad.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 158, auto: true, on: ["dc-01"] },
      { cn: "*.hanul.internal", sans: ["hanul.internal"], ca: "adcs", key: "RSA 2048", left: 211, auto: true, on: ["lb-01", "lb-02", "web-01", "web-02", "web-03"] },
    ],
    internal: [
      { cn: "jira.stg.hanul.internal", sans: ["confluence.stg.hanul.internal"], ca: "adcs", key: "RSA 2048", left: 21, auto: false, on: ["jira-stg-01"] },
      { cn: "ci.dev.hanul.internal", sans: [], ca: "acme", key: "ECDSA P-256", left: 44, auto: true, on: ["ci-01"] },
      { cn: "nexus.dev.hanul.internal", sans: ["docker.dev.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 61, auto: true, on: ["nexus-01"] },
      { cn: "*.dev.hanul.internal", sans: ["dev.hanul.internal"], ca: "acme", key: "ECDSA P-256", left: 77, auto: true, on: ["dev-lb-01"] },
    ],
  };
  const REASON = { challenge: "시간 초과", winrm: "WinRM 401" };

  /* ---------- 상태 ---------- */
  const state = {
    env: "prod", view: "certs", filter: "all", auditFilter: "all", q: "", sort: { by: "exp", dir: 1 },
    panel: null, // { mode: "cert", id, tab, run } | { mode: "new" }
    draft: null, // 적다 만 발급 폼
    policy: { before: 30, key: "ECDSA P-256" },
    certs: [], runs: [], events: [], live: new Map(), seq: 0,
    jobs: [
      { id: "renew", name: "만료가 가까운 인증서 갱신", cron: RENEW_CRON, on: true, last: "실패 1건" },
      { id: "scan", name: "서버 인증서 대조", cron: "30 6 * * *", on: true, last: "실패 1건" },
      { id: "mail", name: "만료 예정 메일", cron: "0 8 * * 1-5", on: true, last: "정상" },
      { id: "crl", name: "사내 CA 폐기 목록 받기", cron: "15 */4 * * *", on: true, last: "정상" },
      { id: "backup", name: "DB와 키 백업", cron: "30 3 * * 0", on: false, last: "기록 없음" },
    ],
  };

  const cert = id => state.certs.find(c => c.id === id);
  const certs = () => state.certs.filter(c => c.env === state.env);
  const servers = () => Object.values(SERVERS).filter(s => s.env === state.env);
  const daysLeft = c => Math.round((startOfDay(c.notAfter) - startOfDay(new Date())) / DAY);
  const dday = n => n > 0 ? `D-${n}` : n === 0 ? "D-DAY" : `D+${-n}`;
  const STATUS = { ok: "정상", expiring: "만료 임박", failed: "갱신 실패", running: "갱신 중" };
  // 실행 중에는 끝날 때까지 앞 실행의 상태로 센다. 그래야 거른 목록에서 행이 갑자기 사라지지 않는다
  const status = c => (c.last.result === "running" ? c.beforeRun : c.last.result) === "failed" ? "failed" : !c.notAfter ? "running" : daysLeft(c) <= 30 ? "expiring" : "ok";
  const shown = c => state.live.has(c.id) ? "running" : status(c);
  const RESULT = { success: "성공", failed: "실패", pending: "CSR 대기", running: "실행 중" };
  const RES_DOT = { success: "ok", failed: "failed", pending: "expiring", running: "running" };
  const seconds = r => r.end ? Math.max(1, Math.round((r.end - r.start) / 1000)) : null;

  function renewAt(c) {
    if (!c.auto || !c.notAfter) return null;
    const due = addDays(startOfDay(c.notAfter), -(c.before ?? state.policy.before)); due.setHours(2);
    const next = nextCron(RENEW_CRON, new Date());
    return due > next ? due : next;
  }

  /* ---------- 실행 로그 문장 ---------- */
  function script(c, outcome, oldAfter, serial) {
    const ca = CAS[c.ca], out = [], add = (dt, lv, m) => out.push({ dt, lv, m });
    const host = c.on.map(h => SERVERS[h]), alg = c.key.toLowerCase().replace(" ", ":");
    add(0, "info", oldAfter ? `current notAfter=${iso(oldAfter)}` : "no current certificate, first issue");
    add(1, "info", `key generated ${alg}`);
    if (ca.kind === "ext") {
      add(1, "info", `csr written subject="CN=${c.cn}" san=${c.sans.length}`);
      add(1, "warn", "issuer has no enrollment endpoint");
      add(1, "warn", "waiting for signed certificate file");
      return out;
    }
    if (ca.kind === "acme") {
      const type = c.sans.some(s => s.startsWith("*")) ? "dns-01" : "http-01";
      add(1, "info", `acme order created ca.hanul.internal names=${c.sans.length}`);
      if (outcome === "challenge") {
        for (let i = 1; i <= 3; i++) add(10 * i, i < 3 ? "warn" : "err", `${type} ${c.cn}: dial tcp ${host[0]?.ip ?? "10.20.40.5"}:80: i/o timeout (${i}/3)`);
        add(31, "err", "acme order invalid, certificate not issued");
        add(31, "info", "current certificate left in place");
        return out;
      }
      add(3, "info", `${type} valid ${c.sans.length}/${c.sans.length}`);
    } else {
      add(1, "info", "csr submitted template=HanulWebServer");
      add(3, "info", `pki01 request ${4000 + parseInt(serial.slice(-5).replace(":", ""), 16) % 6000} approved`);
    }
    add(4, "ok", `issued serial=${serial.slice(0, 23)}...`);
    let t = 5;
    for (const [i, s] of host.entries()) {
      const win = s.via.startsWith("WinRM");
      if (outcome === "winrm" && i === host.length - 1) {
        add(t, "err", `${s.host} ${s.ip} winrm: 401 Unauthorized (AD\\svc-certhub)`);
        for (const p of host.slice(0, i)) add(t + 2, "warn", `${p.host} rollback: previous binding restored`);
        add(t + 3, "err", `deploy failed ${s.host}, new certificate not in use`);
        return out;
      }
      add(t, "info", win ? `${s.host} ${s.ip} winrm: pfx imported` : `${s.host} ${s.ip} ssh: files placed, .prev saved`);
      const act = { nginx: "nginx -t ok, reloaded", httpd: "configtest ok, reloaded", haproxy: "config ok, reloaded", minio: "minio restarted", iis: "binding 443 updated", ldaps: "ldaps certificate reloaded", swanctl: "credentials loaded, reloaded" }[s.kind];
      add(t + 1, "info", `${s.host} ${act}`);
      add(t + 2, "info", `${s.host}:${s.port} serves new certificate`);
      t += 3;
    }
    add(t, "ok", host.length ? `done, deployed to ${host.length} server${host.length > 1 ? "s" : ""}` : "done, no deploy target");
    return out;
  }

  /* ---------- 백엔드 자리 ----------
     renew    POST /api/certs/{id}/renew 와 실행 로그 스트림. 새 인증서 발급도 같은 흐름이다
     download GET  /api/certs/{id}/fullchain.pem
     test     POST /api/servers/{host}/test */
  const backend = {
    async renew(c, emit) {
      const outcome = CAS[c.ca].kind === "ext" ? "csr" : c.again && c.on.some(h => !SERVERS[h].ok) ? c.again : "success";
      const nonce = `${c.cn}/${Date.now()}`, serial = hex(nonce, 16);
      for (const l of script(c, outcome, c.notAfter, serial)) {
        await sleep(140 + Math.min(420, l.m.length * 5) + (l.lv === "err" ? 260 : 0));
        emit(l);
      }
      if (outcome === "csr") return { result: "pending" };
      if (outcome !== "success") return { result: "failed", reason: REASON[outcome] };
      const at = new Date();
      return { result: "success", cert: { serial, fp: hex(`${nonce}/fp`, 32), notBefore: at, notAfter: addDays(at, CAS[c.ca].life) } };
    },
    async download(c) {
      await sleep(120);
      return new Blob([`목업 파일입니다. 실제 인증서가 아닙니다.\r\nCN: ${c.cn}\r\nIssuer: ${CAS[c.ca].name}\r\nSerial: ${c.serial}\r\n`], { type: "application/octet-stream" });
    },
    async test(s) {
      await sleep(500 + s.host.length * 40);
      return { ok: true, ms: 4 + (s.ip.charCodeAt(s.ip.length - 1) % 9) };
    },
  };

  /* ---------- 목업 채우기 ---------- */
  function makeRun(c, trigger, start) {
    state.seq++;
    return { id: `r-${iso(start).replace(/-/g, "").slice(2)}-${hm(start).replace(":", "")}-${pad(state.seq % 100)}`, certId: c.id, cn: c.cn, env: c.env, trigger, start, end: null, result: "running", reason: "", lines: [] };
  }
  function pastRun(c, start, outcome, trigger, oldAfter) {
    const r = makeRun(c, trigger === "schedule" ? "자동" : "수동", start);
    r.lines = script(c, outcome, oldAfter, REASON[outcome] ? hex(`${c.cn}/${+start}`, 16) : c.serial).map(l => ({ ...l, at: new Date(+start + l.dt * 1000) }));
    r.end = new Date(+r.lines.at(-1).at + 400);
    r.result = REASON[outcome] ? "failed" : "success"; r.reason = REASON[outcome] ?? "";
    state.runs.push(r);
    return r;
  }
  for (const [env, list] of Object.entries(SEED)) for (const [i, s] of list.entries()) {
    const notAfter = addDays(startOfDay(NOW), s.left), notBefore = addDays(notAfter, -CAS[s.ca].life);
    const c = { ...s, id: `${env}-${i + 1}`, env, sans: [s.cn, ...s.sans], notBefore, notAfter, serial: hex(s.cn, 16), fp: hex(`${s.cn}/fp`, 32) };
    if (s.fail) {
      for (let d = 2; d >= 0; d--) c.last = pastRun(c, new Date(+addDays(LAST_2AM, -d) + 4000 * (i + 1)), s.fail, "schedule", notAfter);
    } else {
      const at = new Date(notBefore); at.setHours(s.auto ? 2 : 14, s.auto ? 0 : 20 + i, 7 + i);
      c.last = pastRun(c, at, "success", s.auto ? "schedule" : "manual", addDays(notBefore, s.before ?? 30));
      if (s.ca === "ext") {
        // 외부 CA 인증서는 받은 파일을 올려서 배포한 기록이다
        const line = (dt, lv, m) => ({ dt, lv, m, at: new Date(+at + dt * 1000) });
        c.last.lines = [line(0, "info", "import file=hanul-example-2026.pfx"), line(1, "info", "chain ok: Sectigo Root R46, OV R36"), line(1, "info", "private key matches csr"),
          ...s.on.flatMap((h, k) => [line(3 + k * 3, "info", `${h} ${SERVERS[h].ip} ssh: files placed, .prev saved`), line(4 + k * 3, "info", `${h} nginx -t ok, reloaded`), line(5 + k * 3, "info", `${h}:443 serves new certificate`)]), line(9, "ok", "done, deployed to 2 servers")];
        c.last.end = new Date(+at + 9400);
      }
    }
    state.certs.push(c);
  }
  state.runs.sort((a, b) => b.start - a.start);

  // 갱신이 아닌 일도 감사 로그에 남긴다. 갱신은 state.runs 에서 바로 읽는다
  function audit(what, target, detail, ok = true, who = ME.name, at = new Date(), env = state.env) {
    state.events.push({ env, at, who, what, target, detail, result: ok ? "success" : "failed", ip: who === ME.name ? ME.ip : "" });
  }
  for (const [env, ago, h, m, s, who, what, target, detail, ok] of [
    ["prod", 0, 8, 0, 3, "certhubd", "만료 예정 메일", "ops@hanul.internal", "30일 이내 4건"],
    ["prod", 0, 6, 30, 41, "certhubd", "서버 인증서 대조", "서버 19대", "erp-02 WinRM 401", false],
    ["prod", 20, 17, 42, 18, "admin", "자동 갱신 끔", "s3.hanul.internal", "점검 기간"],
    ["prod", 1, 16, 5, 52, "admin", "체인 다운로드", "portal.hanul.internal", "fullchain.pem"],
    ["prod", 1, 6, 30, 38, "certhubd", "서버 인증서 대조", "서버 19대", "모두 일치"],
    ["", 3, 10, 21, 7, "admin", "갱신 정책 변경", "기본 정책", "만료 30일 전"],
    ["internal", 0, 6, 31, 2, "certhubd", "서버 인증서 대조", "서버 4대", "모두 일치"],
    ["internal", 2, 13, 14, 26, "admin", "체인 다운로드", "ci.dev.hanul.internal", "fullchain.pem"],
  ]) {
    let at = startOfDay(NOW); at.setHours(h, m, s); at = addDays(at, -ago - (at > NOW ? 1 : 0)); // 아직 오지 않은 시각이면 모든 날을 하루씩 당긴다
    while (what === "만료 예정 메일" && at.getDay() % 6 === 0) at = addDays(at, -1); // 메일은 평일에만 간다
    audit(what, target, detail, ok ?? true, who, at, env);
  }

  /* ---------- 그리기 도구 ---------- */
  const EASE = "cubic-bezier(.16, 1, .3, 1)", still = matchMedia("(prefers-reduced-motion: reduce)");
  // 고른 알약을 제자리에 놓는다. 자리가 바뀌었으면 앞 자리에서 미끄러져 온다
  const thumbs = {};
  function placeThumbs(root) {
    for (const g of $$("[data-seg]", root)) {
      const on = $('[aria-pressed="true"], [aria-selected="true"]', g), t = $(".thumb", g), was = thumbs[g.dataset.seg];
      const box = on.getBoundingClientRect(), now = { transform: `translateX(${box.left - g.getBoundingClientRect().left}px)`, width: `${box.width}px` };
      Object.assign(t.style, now);
      if (was && was.transform !== now.transform && !still.matches) t.animate([was, now], { duration: 320, easing: EASE });
      thumbs[g.dataset.seg] = now;
    }
  }
  // 다시 그려도 포커스와 스크롤이 그대로 남게 한다
  function paint(el, html, scroller) {
    const act = document.activeElement, k = el.contains(act) ? act.dataset.k : null, top = scroller ? $(scroller, el)?.scrollTop : 0;
    el.innerHTML = html;
    for (const b of $$("[data-w]", el)) b.style.width = `${b.dataset.w}%`;
    placeThumbs(el);
    if (top) { const s = $(scroller, el); if (s) s.scrollTop = top; }
    if (k) ($(`[data-k="${CSS.escape(k)}"]`, el) ?? el).focus({ preventScroll: true }); // 그 단추가 사라졌으면 묶음에 둔다
  }
  let toastTimer;
  function toast(msg, { dot, run } = {}) {
    const t = $("#toast");
    t.innerHTML = `${dot ? `<span class="dot ${dot}"></span>` : ""}<span>${codeHTML(msg)}</span>${run ? `<button type="button" data-act="show-run" data-v="${run}">로그 보기</button>` : ""}`;
    t.classList.add("on"); $("#say").textContent = msg;
    // 가리키거나 포커스가 있는 동안은 닫지 않는다
    const hide = () => { if (t.matches(":hover, :focus-within")) toastTimer = setTimeout(hide, 1000); else { t.classList.remove("on"); $("#say").textContent = ""; } };
    clearTimeout(toastTimer); toastTimer = setTimeout(hide, run ? 5200 : 2600);
  }
  function hl(text) {
    const q = state.q.trim().toLowerCase(), i = q ? text.toLowerCase().indexOf(q) : -1;
    return i < 0 ? esc(text) : `${esc(text.slice(0, i))}<mark>${esc(text.slice(i, i + q.length))}</mark>${esc(text.slice(i + q.length))}`;
  }
  const segs = (id, items, cur, act, label) => `<div class="segs" role="group" aria-label="${label}" data-seg="${id}"><span class="thumb" aria-hidden="true"></span>${items.map(([v, name, n, dot]) => `<button type="button" class="seg" data-act="${act}" data-v="${v}" data-k="${act}:${v}" aria-pressed="${v === cur}">${dot ? `<span class="dot ${dot}"></span>` : ""}${name}<span class="mono">${n}</span></button>`).join("")}</div>`;
  const badge = (dot, text) => `<span class="badge ${dot}"><span class="dot ${dot}"></span>${text}</span>`;
  const sw = (act, id, on, label, off = "") => `<button type="button" class="switch" role="switch" data-act="${act}" data-v="${id}" data-k="${act}:${id}" aria-checked="${on}" aria-label="${esc(label)}"${off ? ` disabled title="${off}"` : ""}></button>`;
  const copyBtn = (what, label) => `<button type="button" class="icon-btn" data-act="copy" data-v="${what}" data-k="copy:${what}" aria-label="${label} 복사" title="복사">${icon("copy", 14)}</button>`;

  /* ---------- 사이드바와 헤더 ---------- */
  const NAV = [
    ["certs", "인증서 인벤토리", "cert", () => certs().length],
    ["schedule", "자동 갱신 스케줄", "clock", () => state.jobs.filter(j => j.on).length],
    ["hooks", "배포 훅/타겟", "server", () => servers().length],
    ["audit", "감사 로그", "audit", () => ""],
    ["ca", "CA 설정", "ca", () => Object.keys(CAS).length],
  ];
  function renderNav() {
    const label = NAV.find(n => n[0] === state.view)[1];
    paint($("#nav"), NAV.map(([v, name, ic, n]) => `<li><a href="#${v}" data-k="nav:${v}" aria-label="${name}" title="${name}"${state.view === v ? ' aria-current="page"' : ""}>${icon(ic)}<span>${name}</span><span class="n mono" aria-hidden="true">${n()}</span></a></li>`).join(""));
    $("#crumb").innerHTML = `<span>${ENVS[state.env].name}</span><span class="slash" aria-hidden="true">/</span><h1>${label}</h1>`;
    document.title = `${label} - certhub.knuh`;
  }
  function renderEnv() {
    const n = e => `${ENVS[e].note}, 인증서 ${state.certs.filter(c => c.env === e).length}, 서버 ${Object.values(SERVERS).filter(s => s.env === e).length}`;
    paint($("#env"), `<button type="button" class="env-btn" data-act="env-menu" data-k="env" aria-haspopup="menu" aria-expanded="false" aria-label="환경: ${ENVS[state.env].name}" title="환경 바꾸기"><span class="mark ${state.env}"></span><span>${ENVS[state.env].name}</span>${icon("updown", 14)}</button>
      <div class="pop" id="env-pop" role="menu" aria-label="환경" hidden>${Object.keys(ENVS).map(e => `<button type="button" role="menuitemradio" aria-checked="${e === state.env}" data-act="env" data-v="${e}"><span class="mark ${e}"></span><b>${ENVS[e].name}</b>${e === state.env ? icon("check", 14) : ""}<small>${n(e)}</small></button>`).join("")}</div>`);
  }
  function envMenu(open) {
    const m = $("#env-pop"); if (m.hidden === !open) return;
    m.hidden = !open; $(".env-btn").setAttribute("aria-expanded", open);
    if (open) $('[aria-checked="true"]', m).focus();
  }

  /* ---------- 인증서 인벤토리 ---------- */
  function matches(c) {
    const q = state.q.trim().toLowerCase();
    if (!q) return true;
    const ca = CAS[c.ca], bare = q.replace(/[:\s]/g, "");
    return [...c.sans, ca.name, ca.full ?? "", c.key, ...c.on, ...c.on.map(h => SERVERS[h].ip)].some(v => v.toLowerCase().includes(q))
      || (bare.length >= 4 && c.serial.replace(/:/g, "").toLowerCase().includes(bare));
  }
  const SORT = { cn: c => c.cn.replace(/^\*\./, ""), ca: c => CAS[c.ca].name, key: c => c.key, exp: c => c.notAfter ? +c.notAfter : Infinity };
  function visible() {
    const get = SORT[state.sort.by], dir = state.sort.dir;
    return certs().filter(c => (state.filter === "all" || status(c) === state.filter) && matches(c))
      .sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : a.cn < b.cn ? -1 : 1) * dir; });
  }
  const count = s => certs().filter(c => status(c) === s).length;

  function certRow(c) {
    const st = shown(c), base = status(c), ca = CAS[c.ca], sel = state.panel?.mode === "cert" && state.panel.id === c.id, busy = state.live.has(c.id), more = c.sans.length - 1;
    const q = state.q.trim().toLowerCase(), san = q && !c.cn.toLowerCase().includes(q) ? c.sans.find(s => s.toLowerCase().includes(q)) : null;
    const left = c.notAfter ? daysLeft(c) : null;
    const pct = left === null ? 0 : Math.min(100, Math.max(left > 0 ? 2 : 0, left / Math.round((c.notAfter - c.notBefore) / DAY) * 100));
    return `<tr data-id="${c.id}" class="${sel ? "is-sel" : ""}${Date.now() - c.freshAt < 1500 ? " fresh" : ""}">
      <td class="c-dot"><span class="dot ${st}" title="${STATUS[st]}"></span><span class="sr">${STATUS[st]}</span></td>
      <td><div class="cn"><button type="button" class="cn-btn" data-act="open" data-k="open:${c.id}" title="${esc(c.cn)}" aria-expanded="${sel}" aria-controls="panel">${hl(c.cn)}</button>${more ? `<span class="pill" title="${esc(c.sans.slice(1).join("\n"))}">+${more} SAN</span>` : ""}${san ? `<span class="hit mono">${hl(san)}</span>` : ""}</div></td>
      <td class="c-ca"><span class="cut" title="${esc(ca.full ?? ca.name)}">${esc(ca.name)}</span></td>
      <td class="c-key mono">${c.key}</td>
      <td class="c-exp">${left === null ? '<span class="muted">발급 중</span>' : `<span class="exp mono"><span class="from">${iso(c.notBefore)}</span><span>${iso(c.notAfter)}</span><b class="${base}">${dday(left)}</b></span><span class="life" aria-hidden="true"><i class="${base}" data-w="${pct.toFixed(1)}"></i></span>`}</td>
      <td class="c-auto">${sw("auto", c.id, c.auto, `${c.cn} 자동 갱신`, ca.kind === "ext" ? "외부 CA는 자동 갱신할 수 없습니다" : "")}</td>
      <td class="c-act"><div class="acts"><button type="button" class="icon-btn" data-act="renew" data-v="${c.id}" data-k="renew:${c.id}" aria-label="${esc(c.cn)} 즉시 갱신" title="${busy ? "갱신 중" : "즉시 갱신"}"${busy ? ' aria-disabled="true"' : ""}>${icon("refresh", 14)}</button><button type="button" class="icon-btn" data-act="open" data-k="view:${c.id}" aria-label="${esc(c.cn)} 상세 보기" title="상세 보기">${icon("panel", 14)}</button><button type="button" class="icon-btn" data-act="copy" data-v="cn:${c.id}" data-k="copy:cn:${c.id}" aria-label="${esc(c.cn)} 도메인 복사" title="도메인 복사">${icon("copy", 14)}</button></div></td>
    </tr>`;
  }
  function th(key, label, cls = "") {
    const on = state.sort.by === key;
    return `<th scope="col" class="${cls}"${on ? ` aria-sort="${state.sort.dir > 0 ? "ascending" : "descending"}"` : ""}><button type="button" data-act="sort" data-v="${key}" data-k="sort:${key}">${label}${on ? icon(state.sort.dir > 0 ? "up" : "down", 11) : ""}</button></th>`;
  }
  const none = (n, text) => `<tr><td colspan="${n}" class="wide"><div class="empty"><strong>${text}</strong>${state.q.trim() ? `검색어 <span class="mono">${esc(state.q.trim())}</span><br>` : ""}<button type="button" class="btn small" data-act="reset" data-k="reset">필터와 검색어 지우기</button></div></td></tr>`;
  function nextNote() {
    const n = nextCron(RENEW_CRON, new Date()), min = Math.round((n - new Date()) / 6e4);
    return state.jobs[0].on ? `다음 자동 갱신 <span class="mono">${hm(n)}</span> (${span(min)})` : "자동 갱신 작업이 꺼져 있습니다";
  }
  function certsView() {
    const list = visible(), all = certs().length;
    return `<div class="tools">${segs("filter", [["all", "전체", all], ["ok", "정상", count("ok"), "ok"], ["expiring", "30일 이내 만료", count("expiring"), "expiring"], ["failed", "갱신 실패", count("failed"), "failed"]], state.filter, "filter", "상태로 거르기")}<p class="note" id="note">${nextNote()}</p></div>
      <div class="card scroll"><table><thead><tr><th scope="col" class="c-dot"><span class="sr">상태</span></th>${th("cn", "도메인")}${th("ca", "발급기관", "c-ca")}${th("key", "키 타입", "c-key")}${th("exp", "유효기간", "c-exp")}<th scope="col" class="c-auto">자동 갱신</th><th scope="col" class="c-act"><span class="sr">빠른 실행</span></th></tr></thead>
      <tbody>${list.map(certRow).join("") || none(7, "조건에 맞는 인증서가 없습니다")}</tbody></table></div>
      <p class="foot">${list.length === all ? `인증서 ${all}개` : `전체 ${all}개 중 ${list.length}개`}</p>`;
  }

  /* ---------- 다른 화면 ---------- */
  function scheduleView() {
    const now = new Date();
    const due = certs().filter(c => c.auto && c.notAfter).map(c => ({ c, at: renewAt(c) })).sort((a, b) => a.at - b.at);
    return `<div class="tools"><p class="note">작업은 두 환경에 함께 적용됩니다. 서버 시각 <span class="mono">${hm(now)}</span> KST</p></div>
      <div class="card fit"><table><thead><tr><th scope="col" class="w-on">사용</th><th scope="col">작업</th><th scope="col" class="w-cron">크론</th><th scope="col" class="w-when">다음 실행</th><th scope="col" class="w-res">최근 결과</th></tr></thead><tbody>
      ${state.jobs.map(j => { const n = nextCron(j.cron, now); return `<tr><td class="w-on">${sw("job", j.id, j.on, j.name)}</td><td><span class="cut">${esc(j.name)}</span></td><td class="w-cron mono">${esc(j.cron)}</td><td class="w-when mono">${j.on ? `${iso(n)} ${hm(n)}` : '<span class="muted">없음</span>'}</td><td class="w-res">${j.last === "정상" ? badge("ok", "정상") : j.last.startsWith("실패") ? badge("failed", esc(j.last)) : `<span class="muted">${esc(j.last)}</span>`}</td></tr>`; }).join("")}
      </tbody></table></div>
      <h2 class="sub">예정된 자동 갱신</h2>
      <div class="card fit">${state.jobs[0].on && due.length ? `<table><thead><tr><th scope="col" class="w-when">갱신 시각</th><th scope="col">도메인</th><th scope="col" class="w-date">만료일</th><th scope="col" class="w-d num">남은 날</th></tr></thead><tbody>
      ${due.map(({ c, at }) => `<tr data-id="${c.id}"><td class="w-when mono">${iso(at)} ${hm(at)}</td><td><button type="button" class="cn-btn cut" data-act="open" data-k="open:${c.id}">${esc(c.cn)}</button></td><td class="w-date mono">${iso(c.notAfter)}</td><td class="w-d num mono">${dday(daysLeft(c))}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">${state.jobs[0].on ? "자동 갱신을 켠 인증서가 없습니다" : "갱신 작업이 꺼져 있어 예정이 없습니다"}</p>`}</div>`;
  }
  function hooksView() {
    const used = h => certs().filter(c => c.on.includes(h)).length;
    return `<div class="tools"><p class="note">Linux는 SSH 키, Windows는 WinRM HTTPS로 접속합니다</p></div>
      <div class="card scroll"><table><thead><tr><th scope="col" class="c-dot"><span class="sr">상태</span></th><th scope="col" class="w-host">타겟</th><th scope="col" class="w-svc">서비스</th><th scope="col" class="w-via">접속</th><th scope="col">배포 뒤 실행하는 훅</th><th scope="col" class="w-num num">인증서</th><th scope="col" class="w-test">연결 시험</th></tr></thead><tbody>
      ${servers().map(s => `<tr><td class="c-dot"><span class="dot ${s.test === "..." ? "running" : s.ok ? "ok" : "failed"}"></span><span class="sr">${s.ok ? "정상" : "접속 실패"}</span></td><td class="w-host"><span class="two"><span class="mono">${s.host}</span><span class="mono muted">${s.ip}</span></span></td><td class="w-svc">${s.svc}</td><td class="w-via mono">${s.via}</td><td><span class="cut mono" title="${esc(s.hook)}">${esc(s.hook)}</span></td><td class="w-num num mono">${used(s.host)}</td><td class="w-test"><span class="line"><button type="button" class="btn small" data-act="test" data-v="${s.host}" data-k="test:${s.host}" aria-label="${s.host} 연결 시험"${s.test === "..." ? ' aria-disabled="true"' : ""}>시험</button><span class="mono muted">${esc(s.test ?? "")}</span></span></td></tr>`).join("")}
      </tbody></table></div>`;
  }
  function auditView() {
    const did = r => r.result === "failed" ? r.reason : r.result === "pending" ? "CSR 생성, 발급 파일 대기" : r.result === "running" ? "진행 중" : `${cert(r.certId).on.length ? `서버 ${cert(r.certId).on.length}대 배포` : "발급만"}, ${seconds(r)}초`;
    const all = [
      ...state.runs.filter(r => r.env === state.env).map(r => ({ at: r.start, who: r.trigger === "자동" ? "certhubd" : ME.name, what: r.trigger === "자동" ? "자동 갱신" : r.issue ? "새 인증서 발급" : "수동 갱신", target: r.cn, detail: did(r), result: r.result, ip: r.trigger === "자동" ? "" : ME.ip, run: r })),
      ...state.events.filter(e => !e.env || e.env === state.env), // env 가 비면 두 환경에 함께 걸린 일
    ].sort((a, b) => b.at - a.at);
    const F = { all: () => true, daemon: e => e.who === "certhubd", user: e => e.who !== "certhubd", failed: e => e.result === "failed" }, n = k => all.filter(F[k]).length, q = state.q.trim().toLowerCase();
    const list = all.filter(F[state.auditFilter]).filter(e => !q || (e.run && matches(cert(e.run.certId))) || [e.who, e.what, e.target, e.detail, e.ip].some(v => v.toLowerCase().includes(q)));
    const now = state.panel?.mode === "cert" ? currentRun().id : null;
    return `<div class="tools">${segs("audit", [["all", "전체", n("all")], ["daemon", "데몬", n("daemon")], ["user", "사용자", n("user")], ["failed", "실패", n("failed"), "failed"]], state.auditFilter, "audit-filter", "행위자로 거르기")}<p class="note">갱신 행을 누르면 실행 로그가 열립니다</p></div>
      <div class="card scroll"><table><thead><tr><th scope="col" class="w-when">시각</th><th scope="col" class="w-actor">행위자</th><th scope="col" class="w-what">작업</th><th scope="col">대상</th><th scope="col" class="w-note">내용</th><th scope="col" class="w-num">결과</th><th scope="col" class="w-ip">접속 주소</th></tr></thead><tbody>
      ${list.map(e => `<tr${e.run ? ` data-id="${e.run.certId}" data-run="${e.run.id}"${now === e.run.id ? ' class="is-sel"' : ""}` : ""}><td class="w-when mono">${iso(e.at)} ${hm(e.at)}</td><td class="w-actor mono">${e.who}</td><td class="w-what"><span class="cut">${esc(e.what)}</span></td><td>${e.run ? `<button type="button" class="cn-btn cut" data-act="open" data-k="run:${e.run.id}">${hl(e.target)}</button>` : `<span class="${/^[\w*.@-]+$/.test(e.target) ? "cn-btn cut" : "cut"}">${hl(e.target)}</span>`}</td><td class="w-note"><span class="cut muted">${codeHTML(e.detail)}</span></td><td class="w-num"><span class="mini ${RES_DOT[e.result]}"><span class="dot ${RES_DOT[e.result]}"></span>${RESULT[e.result]}</span></td><td class="w-ip mono muted">${e.ip || "-"}</td></tr>`).join("") || none(7, "조건에 맞는 기록이 없습니다")}
      </tbody></table></div>`;
  }
  function caView() {
    const p = state.policy;
    return `<div class="tools"><p class="note">두 환경이 같은 발급 CA를 사용합니다</p></div>
      <div class="card fit"><table><thead><tr><th scope="col">발급 CA</th><th scope="col" class="w-kind">종류</th><th scope="col">등록 주소</th><th scope="col" class="w-date">CA 만료일</th><th scope="col" class="w-num num">인증서</th></tr></thead><tbody>
      ${Object.entries(CAS).map(([k, a]) => `<tr><td><span class="cut" title="${esc(a.full ?? a.name)}">${esc(a.full ?? a.name)}</span></td><td class="w-kind"><span class="cut">${a.type}</span></td><td><span class="cut ${a.kind === "ext" ? "muted" : "mono"}" title="${esc(a.endpoint)}">${esc(a.endpoint)}</span></td><td class="w-date mono">${a.until}</td><td class="w-num num mono">${certs().filter(c => c.ca === k).length}</td></tr>`).join("")}
      </tbody></table></div>
      <h2 class="sub">기본 갱신 정책</h2>
      <form class="card fit policy" id="policy" novalidate>
        <label class="field"><span class="lab">자동 갱신 시점 (만료 며칠 전)</span><input class="in mono" name="before" type="number" min="1" max="60" value="${p.before}"></label>
        <label class="field"><span class="lab">새 인증서 키 타입</span><select class="in mono" name="key">${["ECDSA P-256", "RSA 2048"].map(k => `<option${k === p.key ? " selected" : ""}>${k}</option>`).join("")}</select></label>
        <button class="btn" type="submit" data-k="policy-save">저장</button>
        <span class="err" id="policy-err" role="alert"></span>
      </form>`;
  }

  const VIEWS = { certs: certsView, schedule: scheduleView, hooks: hooksView, audit: auditView, ca: caView };
  function renderView() {
    const v = $("#view"), top = v.scrollTop;
    paint(v, VIEWS[state.view](), ".scroll"); v.scrollTop = top; markSelected();
    const n = $(".foot", v)?.textContent ?? ""; if ($("#count").textContent !== n) $("#count").textContent = n; // 화면 읽기 프로그램용
  }

  /* ---------- 인스펙터 ---------- */
  const currentRun = () => { const p = state.panel, c = cert(p.id); return state.runs.find(r => r.id === p.run) ?? c.last; };
  const TABS = [["info", "개요"], ["chain", "인증서 체인"], ["log", "갱신 로그"]];
  const split = h => h.replace(/:/g, ":<wbr>");

  function infoTab(c) {
    const ca = CAS[c.ca], ou = ca.kind === "ext" ? "" : ", OU=Infrastructure", at = renewAt(c);
    const auto = ca.kind === "ext" ? "외부 CA. 발급받은 파일을 올려야 갱신됩니다" : !c.auto ? "꺼짐. 수동으로만 갱신합니다" : !state.jobs[0].on ? "갱신 작업이 꺼져 있습니다" : at ? `<span class="mono">${iso(at)} ${hm(at)}</span>${c.before ? `<br><span class="muted">이 인증서만 만료 ${c.before}일 전</span>` : ""}` : "발급이 끝나면 정해집니다";
    return `<section class="sec"><h3>Subject</h3><dl class="kv">
        <dt>DN</dt><dd class="mono">CN=${esc(c.cn)}${ou}, O=Hanul, C=KR</dd>
        <dt>발급기관</dt><dd>${esc(ca.full ?? ca.name)}</dd>
        <dt>유효기간</dt><dd class="mono">${c.notAfter ? `${iso(c.notBefore)} ~ ${iso(c.notAfter)}` : "-"}</dd>
        <dt>키 / 서명</dt><dd class="mono">${c.key} / ${ca.sig}</dd>
        ${ca.kind === "ext" ? "" : `<dt>자동 갱신</dt><dd>${sw("auto", c.id, c.auto, `${c.cn} 자동 갱신`)}</dd>`}
        <dt>다음 갱신</dt><dd>${auto}</dd></dl></section>
      <section class="sec"><h3>SAN <span class="mono">${c.sans.length}개</span></h3><ul class="san-list">${c.sans.map(s => `<li>${hl(s)}</li>`).join("")}</ul></section>
      ${c.serial ? `<section class="sec"><h3>SHA-256 Fingerprint${copyBtn("fp", "지문")}</h3><p class="hex">${split(c.fp)}</p></section>
      <section class="sec"><h3>시리얼 번호${copyBtn("serial", "시리얼 번호")}</h3><p class="hex">${split(c.serial)}</p></section>` : ""}
      <section class="sec"><h3>배포 서버 <span class="mono">${c.on.length}대</span></h3>${c.on.length ? `<ul class="srv">${c.on.map(h => SERVERS[h]).map(s => `<li><span class="dot ${s.ok ? "ok" : "failed"}" title="${s.ok ? "접속 정상" : "접속 실패"}"></span><span class="mono">${s.host}</span><span class="svc">${s.svc}</span><span class="ip mono">${s.ip}:${s.port}</span><span class="via mono">${s.via}</span></li>`).join("")}</ul>` : '<p class="muted">배포 대상이 없습니다. 발급만 합니다.</p>'}</section>`;
  }
  function chainTab(c) {
    const ca = CAS[c.ca], node = (lvl, nm, key, until, fp, mono) => `<li><p class="lvl">${lvl}</p><p class="nm"><span${mono ? ' class="mono"' : ""}>${esc(nm)}</span><span class="hash" title="SHA-256 ${fp}">${fp.slice(0, 11).replace(/:/g, "").toLowerCase()}</span></p><p class="meta"><span class="mono">${key}</span>, <span class="mono">${until}</span> 만료</p></li>`;
    return `<ol class="chain">${node("Root", ca.root.name, ca.root.key, ca.root.until, hex(ca.root.name, 32))}${node("Intermediate", ca.full ?? ca.name, ca.key, ca.until, hex(ca.name, 32))}${c.serial ? node("Leaf", c.cn, c.key, iso(c.notAfter), c.fp, true) : '<li><p class="lvl">Leaf</p><p class="meta">아직 발급되지 않았습니다</p></li>'}</ol>`;
  }
  const LV = { info: "INFO", ok: "OK", warn: "WARN", err: "ERR" };
  // key=value, 따옴표 문자열, 주소와 횟수를 색으로 가른다
  const TOKEN = /([\w.-]+)=("[^"]*"|\S+)|("[^"]*")|(\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|\(\d+\/\d+\)|\b\d+\/\d+\b)/g;
  function code(m) {
    let out = "", i = 0;
    for (const t of m.matchAll(TOKEN)) {
      out += esc(m.slice(i, t.index)); i = t.index + t[0].length;
      out += t[1] ? `<span class="k">${esc(t[1])}=</span><span class="s">${esc(t[2])}</span>` : t[3] ? `<span class="s">${esc(t[3])}</span>` : `<span class="a">${esc(t[4])}</span>`;
    }
    return out + esc(m.slice(i));
  }
  const lineHTML = (l, n, fresh = "") => `<div class="ln is-${l.lv}${fresh}" data-n="${n}"><time>${hms(l.at)}</time><span class="lv-${l.lv}">${LV[l.lv]}</span><span>${code(l.m)}</span></div>`;
  const command = r => `certhub renew ${r.cn} --trigger ${r.trigger === "자동" ? "schedule" : r.issue ? "issue" : "manual"}`;
  function logTab(run) {
    const s = seconds(run), cls = { success: "lv-ok", failed: "lv-err", pending: "lv-warn", running: "" }[run.result], past = state.runs.filter(r => r.certId === run.certId).filter((r, i) => i < 5 || r === run);
    return `<div class="log"><div class="term"><div class="term-head"><span>${iso(run.start)} ${run.trigger}</span><span class="res ${cls}">${RESULT[run.result]}${s ? ` ${s}s` : ""}</span>${copyBtn("log", "로그")}</div>
      <div class="term-out" id="term" role="log" aria-label="${esc(run.cn)} 갱신 로그" tabindex="0" data-k="term" data-run="${run.id}"><p class="cmd">${icon("prompt", 11)}<span>${esc(command(run))}</span></p>${run.lines.map((l, i) => lineHTML(l, i + 1)).join("")}${run.result === "running" ? '<span class="cursor" aria-hidden="true"></span>' : ""}</div></div>
      ${past.length > 1 ? `<div class="past"><h3>실행 기록</h3>${past.map(r => `<button type="button" data-act="run" data-v="${r.id}" data-k="past:${r.id}"${r.id === run.id ? ' aria-current="true"' : ""}><span class="dot ${RES_DOT[r.result]}"></span><span class="mono">${iso(r.start)} ${hm(r.start)}</span><span class="muted">${r.trigger}</span><span>${RESULT[r.result]}${r.reason ? `, ${r.reason}` : ""}</span></button>`).join("")}</div>` : ""}</div>`;
  }
  function certPanel(c, turn) {
    const p = state.panel, busy = state.live.has(c.id), st = shown(c), body = p.tab === "log" ? logTab(currentRun()) : p.tab === "chain" ? chainTab(c) : infoTab(c);
    return `<div class="p-head"><div class="p-top">${badge(st, STATUS[st])}${st === "failed" ? `<span class="why">${c.last.reason}</span>` : ""}<button type="button" class="icon-btn" data-act="close" data-k="close" aria-label="상세 패널 닫기" title="닫기 (Esc)">${icon("x", 15)}</button></div>
        <h2 class="mono">${esc(c.cn)}</h2>
        <p class="p-meta">${c.notAfter ? `<span class="mono">${iso(c.notAfter)}</span> 만료, <span class="mono">${dday(daysLeft(c))}</span>` : "발급이 끝나면 만료일이 정해집니다"}</p>
        <div class="p-act"><button type="button" class="btn primary" data-act="renew" data-v="${c.id}" data-k="renew"${busy ? ' aria-disabled="true"' : ""}><svg class="i${busy ? " spin" : ""}" width="14" height="14" aria-hidden="true"><use href="#i-refresh"/></svg>${busy ? "갱신 중" : "즉시 갱신"}</button><button type="button" class="btn" data-act="chain" data-k="chain"${c.serial ? "" : " disabled"}>${icon("download", 14)}체인 다운로드</button></div></div>
      <div class="p-tabs"><div class="segs" role="tablist" aria-label="상세 정보" data-seg="tabs"><span class="thumb" aria-hidden="true"></span>${TABS.map(([v, l]) => `<button type="button" class="seg" role="tab" id="tab-${v}" data-act="tab" data-v="${v}" data-k="tab:${v}" aria-selected="${p.tab === v}" aria-controls="p-body" tabindex="${p.tab === v ? 0 : -1}">${l}</button>`).join("")}</div></div>
      <div class="p-body${turn ? " turn" : ""}" id="p-body" role="tabpanel" aria-labelledby="tab-${p.tab}">${body}</div>`;
  }
  function newPanel() {
    return `<div class="p-head"><div class="p-top"><h2>새 인증서 발급</h2><button type="button" class="icon-btn" data-act="close" data-k="close" aria-label="발급 창 닫기" title="닫기 (Esc)">${icon("x", 15)}</button></div><p class="p-meta">${ENVS[state.env].name} 환경에 추가합니다</p></div>
      <form id="issue" class="p-body form" novalidate>
        <label class="field"><span class="lab">도메인 (CN)</span><input class="in mono" name="cn" autocomplete="off" spellcheck="false" placeholder="app.hanul.internal" aria-describedby="e-cn"><span class="err" id="e-cn" role="alert"></span></label>
        <label class="field"><span class="lab">추가 SAN</span><textarea class="in mono" name="sans" spellcheck="false" placeholder="한 줄에 하나씩. 도메인 또는 IPv4" aria-describedby="e-sans"></textarea><span class="err" id="e-sans" role="alert"></span></label>
        <label class="field"><span class="lab">발급 CA</span><select class="in" name="ca"><option value="acme">HANUL ACME CA 02 (90일)</option><option value="adcs">HANUL Issuing CA 01 (365일)</option></select></label>
        <fieldset class="field"><legend>키 타입</legend><div class="opts">${["ECDSA P-256", "RSA 2048"].map(k => `<label><input type="radio" name="key" value="${k}"${k === state.policy.key ? " checked" : ""}><span class="mono">${k}</span></label>`).join("")}</div></fieldset>
        <fieldset class="field"><legend>배포 서버</legend><div class="checks" tabindex="-1">${servers().map(s => `<label><input type="checkbox" name="on" value="${s.host}"><span class="mono">${s.host}</span><span class="muted">${s.svc}</span></label>`).join("")}</div><span class="hint">고르지 않으면 발급만 합니다</span></fieldset>
        <div class="line"><button type="button" class="switch" role="switch" aria-checked="true" aria-labelledby="l-auto" data-act="form-auto" id="f-auto"></button><span id="l-auto">자동 갱신 (만료 ${state.policy.before}일 전)</span></div>
      </form>
      <div class="form-foot"><button type="button" class="btn" data-act="cancel">취소</button><button type="submit" form="issue" class="btn primary">발급</button></div>`;
  }
  // 적다 만 발급 폼은 창을 닫아도 남겨 둔다
  function keepDraft() {
    const f = $("#issue"); if (!f) return;
    const d = new FormData(f); state.draft = { cn: d.get("cn"), sans: d.get("sans"), ca: d.get("ca"), key: d.get("key"), on: d.getAll("on"), auto: $("#f-auto").getAttribute("aria-checked") };
  }
  function fillDraft() {
    const d = state.draft, f = $("#issue")?.elements; if (!d || !f) return;
    for (const k of ["cn", "sans", "ca", "key"]) f[k].value = d[k];
    for (const b of $$("#issue [name=on]")) b.checked = d.on.includes(b.value);
    $("#f-auto").setAttribute("aria-checked", d.auto);
  }
  let lastPanel = "", clearTimer;
  const nearEnd = t => t.scrollHeight - t.scrollTop - t.clientHeight < 40;
  function renderPanel() {
    const el = $("#panel"), p = state.panel;
    clearTimeout(clearTimer);
    $("#scrim").classList.toggle("on", !!p); el.classList.toggle("on", !!p); el.inert = !p;
    if (!p) { lastPanel = ""; delete thumbs.tabs; clearTimer = setTimeout(() => { el.innerHTML = ""; }, 400); return; } // 미끄러져 나가는 동안은 내용을 남긴다
    const key = p.mode === "new" ? "new" : `${p.id}/${p.tab}/${p.run ?? ""}`, same = key === lastPanel, term = $("#term"), stick = !term || !same || nearEnd(term), top = term?.scrollTop;
    el.setAttribute("aria-label", p.mode === "new" ? "새 인증서 발급" : `${cert(p.id).cn} 상세`);
    paint(el, p.mode === "new" ? newPanel() : certPanel(cert(p.id), lastPanel && !same), same ? ".p-body" : null);
    if (p.mode === "new") fillDraft();
    const t = $("#term"); if (t) t.scrollTop = stick ? t.scrollHeight : top;
    lastPanel = key;
  }

  function openCert(id, tab, run) {
    state.panel = { mode: "cert", id, tab: tab ?? (state.panel?.mode === "cert" ? state.panel.tab : "info"), run };
    renderPanel(); markSelected();
  }
  function markSelected() {
    const p = state.panel, run = p?.mode === "cert" && state.view === "audit" ? currentRun().id : null;
    for (const tr of $$("#view tr[data-id]")) {
      const on = p?.mode === "cert" && (run ? tr.dataset.run === run : tr.dataset.id === p.id);
      tr.classList.toggle("is-sel", on);
      if (state.view === "certs") $(".cn-btn", tr).setAttribute("aria-expanded", on);
    }
  }
  function closePanel() {
    const p = state.panel, inside = $("#panel").contains(document.activeElement), row = $("#view tr.is-sel .cn-btn");
    if (!p) return;
    state.panel = null; renderPanel(); markSelected();
    if (inside) ((p.mode === "new" ? $('[data-k="new"]') : row) ?? $("#view")).focus({ preventScroll: true });
  }

  /* ---------- 갱신 실행 ---------- */
  // 스스로 일어나는 다시 그리기는 모두 여기를 지난다
  // - 마우스를 누르고 있으면 뗄 때까지 미룬다. 누른 단추나 행이 새로 그려지면 클릭이 사라지기 때문
  // - CA 설정은 다시 그리지 않는다. 적고 있던 정책 값이 지워지기 때문
  let held = false, waiting = null;
  function refresh(panel = false) {
    if (held) { waiting = { panel: panel || !!waiting?.panel }; return; }
    if (panel && state.panel?.mode === "cert") renderPanel();
    if (state.view !== "ca") renderView();
    renderNav();
  }
  function release() {
    held = false;
    if (waiting) { const { panel } = waiting; waiting = null; setTimeout(refresh, 0, panel); }
  }
  addEventListener("pointerdown", () => { held = true; }, true);
  addEventListener("pointerup", release, true);
  addEventListener("pointercancel", release, true);
  addEventListener("blur", release); // 창이 포커스를 잃을 때만. 요소의 blur 는 창까지 올라오지 않는다
  async function renew(c, issue = false) {
    if (state.live.has(c.id)) return;
    const run = Object.assign(makeRun(c, "수동", new Date()), { issue }), here = () => state.panel?.mode === "cert" && state.panel.id === c.id;
    state.runs.unshift(run); state.live.set(c.id, run); c.beforeRun = c.last?.result; c.last = run;
    if (here()) Object.assign(state.panel, { tab: "log", run: run.id });
    refresh(here());
    const res = await backend.renew(c, l => {
      const line = { ...l, at: new Date() }, t = $("#term"); run.lines.push(line);
      if (t?.dataset.run === run.id) { const stick = nearEnd(t); $(".cursor", t)?.insertAdjacentHTML("beforebegin", lineHTML(line, run.lines.length, " new")); if (stick) t.scrollTop = t.scrollHeight; }
    });
    run.end = new Date(); run.result = res.result; run.reason = res.reason ?? "";
    state.live.delete(c.id);
    if (res.cert) {
      Object.assign(c, res.cert, { freshAt: Date.now() });
      for (const h of c.on) Object.assign(SERVERS[h], { ok: true, test: null });
    }
    refresh(here());
    const seen = here() && $("#term")?.dataset.run === run.id;
    toast(`${c.cn} ${{ success: `${issue ? "발급 성공. 만료일" : "갱신 성공. 새 만료일"} ${res.cert ? iso(res.cert.notAfter) : ""}`, failed: `갱신 실패. ${run.reason}`, pending: "CSR 생성됨. 발급받은 파일을 기다립니다" }[run.result]}`, { dot: RES_DOT[run.result], run: seen ? null : run.id });
  }

  const NAME = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$/, IPV4 = /^((25[0-5]|2[0-4]\d|1?\d?\d)(\.(?!$)|$)){4}$/;
  function issue(form) {
    const f = new FormData(form), cn = f.get("cn").trim().toLowerCase(), extra = f.get("sans").split(/[\s,;]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
    const bad = extra.filter(s => !NAME.test(s) && !IPV4.test(s));
    const errs = {
      cn: !cn ? "도메인을 입력하세요" : !NAME.test(cn) ? "도메인 형식이 아닙니다. 예: app.hanul.internal" : cn.length > 64 ? `CN은 64자까지입니다. 지금 ${cn.length}자` : certs().some(c => c.cn === cn) ? "이미 있는 도메인입니다. 목록에서 갱신하세요" : "",
      sans: bad.length ? `형식이 틀린 SAN: ${bad.slice(0, 3).join(", ")}` : "",
    };
    for (const [k, m] of Object.entries(errs)) { $(`#e-${k}`).innerHTML = codeHTML(m); form.elements[k].setAttribute("aria-invalid", !!m); }
    const first = Object.keys(errs).find(k => errs[k]);
    if (first) { form.elements[first].focus(); return; }
    const c = { id: `new-${Date.now()}`, env: state.env, cn, sans: [...new Set([cn, ...extra])], ca: f.get("ca"), key: f.get("key"), auto: $("#f-auto").getAttribute("aria-checked") === "true", on: f.getAll("on"), notBefore: null, notAfter: null, serial: "", fp: "", last: null };
    state.certs.push(c); state.draft = null;
    state.filter = "all"; setQuery("");
    if (state.view !== "certs") { state.view = "certs"; history.replaceState(null, "", "#certs"); }
    state.panel = { mode: "cert", id: c.id, tab: "log" };
    renew(c, true); renderEnv();
    $('[data-k="tab:log"]')?.focus();
  }

  /* ---------- 동작 ---------- */
  function setQuery(v) { state.q = v; $("#q").value = v; syncSearch(); }
  function syncSearch() { const has = !!state.q; $("#q-clear").hidden = !has; $("#q-key").hidden = has; }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); return true; }
    catch {
      const t = document.createElement("textarea"), back = document.activeElement; t.value = text; t.className = "sr"; document.body.append(t); t.select();
      const ok = document.execCommand("copy"); t.remove(); back?.focus();
      return ok;
    }
  }

  const ACT = {
    open: el => { const tr = el.closest("tr"); openCert(tr.dataset.id, tr.dataset.run ? "log" : undefined, tr.dataset.run); },
    close: closePanel,
    cancel: () => { state.draft = null; closePanel(); },
    new: () => { if (state.panel?.mode !== "new") { state.panel = { mode: "new" }; renderPanel(); markSelected(); } $("#issue [name=cn]").focus({ preventScroll: true }); },
    "env-menu": () => envMenu($("#env-pop").hidden),
    env: el => {
      const v = el.dataset.v; envMenu(false); $(".env-btn").focus();
      if (v === state.env) return;
      closePanel(); Object.assign(state, { env: v, filter: "all", auditFilter: "all" }); setQuery("");
      renderEnv(); renderNav(); renderView(); $("#view .scroll")?.scrollTo(0, 0);
    },
    filter: el => { state.filter = el.dataset.v; renderView(); },
    "audit-filter": el => { state.auditFilter = el.dataset.v; renderView(); },
    sort: el => { const by = el.dataset.v; state.sort = { by, dir: state.sort.by === by ? -state.sort.dir : 1 }; renderView(); },
    reset: () => { state.filter = state.auditFilter = "all"; setQuery(""); renderView(); $("#q").focus(); },
    "clear-search": () => { setQuery(""); renderView(); $("#q").focus(); },
    auto: el => {
      const c = cert(el.dataset.v); c.auto = !c.auto; audit(`자동 갱신 ${c.auto ? "켬" : "끔"}`, c.cn, "");
      for (const s of $$(`[data-k="auto:${c.id}"]`)) s.setAttribute("aria-checked", c.auto);
      if (state.view === "schedule" || state.view === "audit") renderView();
      if (state.panel?.id === c.id && state.panel.tab === "info") $("#p-body .kv dd:last-child").replaceWith(Object.assign(document.createElement("template"), { innerHTML: infoTab(c) }).content.querySelector(".kv dd:last-child"));
      const at = state.jobs[0].on ? renewAt(c) : null; toast(`${c.cn} 자동 갱신 ${c.auto ? "켬" : "끔"}${at ? `. 다음 갱신 ${iso(at)} ${hm(at)}` : ""}`);
    },
    job: el => { const j = state.jobs.find(x => x.id === el.dataset.v); j.on = !j.on; audit(`작업 ${j.on ? "켬" : "끔"}`, j.name, j.cron, true, ME.name, new Date(), ""); el.setAttribute("aria-checked", j.on); setTimeout(refresh, 240, state.panel?.tab === "info"); },
    "form-auto": el => { el.setAttribute("aria-checked", el.getAttribute("aria-checked") !== "true"); keepDraft(); },
    renew: el => renew(cert(el.dataset.v)),
    tab: el => { state.panel.tab = el.dataset.v; renderPanel(); $(`[data-k="tab:${el.dataset.v}"]`).focus(); },
    run: el => { state.panel.run = el.dataset.v; renderPanel(); markSelected(); },
    "show-run": el => { const r = state.runs.find(x => x.id === el.dataset.v); $("#toast").classList.remove("on"); if (r.env !== state.env) ACT.env({ dataset: { v: r.env } }); openCert(r.certId, "log", r.id); $('[data-k="tab:log"]').focus({ preventScroll: true }); },
    copy: async el => {
      const [what, id] = el.dataset.v.split(":"), c = cert(id ?? state.panel.id), run = what === "log" ? currentRun() : null;
      const ok = await copy(run ? [`$ ${command(run)}`, ...run.lines.map(l => `${iso(l.at)} ${hms(l.at)} ${LV[l.lv].padEnd(4)} ${l.m}`)].join("\n") : c[what]);
      if (!ok) { toast("복사하지 못했습니다. 직접 선택해 복사하세요", { dot: "failed" }); return; }
      toast(`${{ cn: c.cn, serial: "시리얼 번호", fp: "지문", log: "로그" }[what]} 복사함`);
      const svg = $("use", el); el.classList.add("done"); svg.setAttribute("href", "#i-check");
      setTimeout(() => { el.classList.remove("done"); svg.setAttribute("href", "#i-copy"); }, 1400);
    },
    chain: async () => {
      const c = cert(state.panel.id), name = `${c.cn.replace("*", "wildcard")}.fullchain.pem`, url = URL.createObjectURL(await backend.download(c));
      Object.assign(document.createElement("a"), { href: url, download: name }).click(); setTimeout(() => URL.revokeObjectURL(url), 4000);
      audit("체인 다운로드", c.cn, "fullchain.pem"); if (state.view === "audit") renderView();
      toast(`${name} 저장 (목업 파일)`);
    },
    test: async el => {
      const s = SERVERS[el.dataset.v]; if (s.test === "...") return;
      s.test = "..."; renderView();
      const r = await backend.test(s); s.ok = r.ok; s.test = r.ok ? `정상 ${r.ms}ms` : "실패"; audit("연결 시험", s.host, s.test, r.ok, ME.name, new Date(), s.env);
      toast(`${s.host} 연결 시험: ${s.test}`, { dot: r.ok ? "ok" : "failed" });
      refresh(state.panel?.tab === "info");
    },
  };

  document.addEventListener("click", e => {
    const el = e.target.closest("[data-act]");
    if (!e.target.closest("#env")) envMenu(false);
    if (el) { if (!el.disabled && el.getAttribute("aria-disabled") !== "true") ACT[el.dataset.act](el); return; }
    if (!getSelection().isCollapsed) return;
    const tr = e.target.closest("tr[data-id]");
    if (tr) openCert(tr.dataset.id, tr.dataset.run ? "log" : undefined, tr.dataset.run);
    else if (state.panel && e.target.closest("#view") && !e.target.closest("button, a, input, select, label")) closePanel(); // 바깥 빈 곳
  });
  document.addEventListener("submit", e => {
    e.preventDefault();
    if (e.target.id === "issue") issue(e.target);
    if (e.target.id === "policy") {
      const f = e.target.elements, b = Number(f.before.value), ok = Number.isInteger(b) && b >= 1 && b <= 60;
      f.before.setAttribute("aria-invalid", !ok);
      $("#policy-err").textContent = ok ? "" : "갱신 시점은 1에서 60 사이의 정수로 입력하세요";
      if (!ok) { f.before.focus(); return; }
      state.policy = { before: b, key: f.key.value }; audit("갱신 정책 변경", "기본 정책", `만료 ${b}일 전, ${f.key.value}`, true, ME.name, new Date(), "");
      if (state.panel?.tab === "info") renderPanel();
      toast("갱신 정책을 저장했습니다", { dot: "ok" });
    }
  });
  document.addEventListener("input", e => {
    if (e.target.closest("#issue")) keepDraft();
    if (e.target.id !== "q") return;
    state.q = e.target.value; syncSearch();
    if (state.view !== "certs" && state.view !== "audit") location.hash = "certs";
    else renderView();
  });
  document.addEventListener("keydown", e => {
    if (e.isComposing) return;
    const typing = e.target.matches("input:not([type=radio]):not([type=checkbox]), textarea, select"), q = $("#q");
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.code === "KeyK" || e.key.toLowerCase() === "k") || e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); envMenu(false); q.focus(); q.select(); return; }
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const pop = $("#env-pop"), step = { ArrowDown: 1, ArrowUp: -1 }[e.key], side = { ArrowRight: 1, ArrowLeft: -1 }[e.key], rows = $$("#view tr[data-id] .cn-btn");
    if (e.key === "Escape") {
      if (!pop.hidden) { envMenu(false); $(".env-btn").focus(); }
      else if (e.target === q && state.q) { setQuery(""); renderView(); }
      else closePanel();
      return;
    }
    if (e.key === "Tab") {
      if (!pop.hidden) envMenu(false);
      if (state.panel?.mode !== "cert") return; // 인스펙터는 자기를 연 행 바로 다음 순서다
      const row = $("#view tr.is-sel .cn-btn"), x = $('#panel [data-k="close"]'), to = !e.shiftKey && e.target.matches('#view tr.is-sel [data-act="open"]') ? x : e.shiftKey && e.target === x ? row : null;
      if (to) { e.preventDefault(); to.focus(); }
      return;
    }
    if (e.target === q && rows.length && (e.key === "Enter" || step === 1)) { e.preventDefault(); rows[0].focus(); if (e.key === "Enter") ACT.open(rows[0]); return; }
    if (step && e.target.closest("#env-pop")) { e.preventDefault(); const b = $$("button", pop); b[(b.indexOf(e.target) + step + b.length) % b.length].focus(); return; }
    if (step && e.target.matches("#view tr[data-id] .cn-btn")) {
      e.preventDefault(); const n = rows[rows.indexOf(e.target) + step];
      if (n) { n.focus(); if (state.panel?.mode === "cert") ACT.open(n); }
      return;
    }
    if (side && e.target.matches('[role="tab"]')) { e.preventDefault(); const i = TABS.findIndex(t => t[0] === state.panel.tab); ACT.tab($(`[data-k="tab:${TABS[(i + side + 3) % 3][0]}"]`)); $(`[data-k="tab:${state.panel.tab}"]`).focus(); }
  });
  // 패널 뒤로 가려진 자리에 포커스가 가면 패널을 닫는다. 다시 그리며 되돌리는 포커스는 relatedTarget 이 없다
  document.addEventListener("focusin", e => {
    if (!state.panel || !e.relatedTarget || !e.target.matches(".side *, .bar *, #view *")) return;
    const r = e.target.getBoundingClientRect(); if (r.left + r.width / 2 > innerWidth - $("#panel").offsetWidth) closePanel();
  });
  function route() {
    const v = location.hash.slice(1) || "certs", changed = state.view !== v && v in VIEWS;
    if (changed) { closePanel(); state.view = v; if (v !== "certs" && v !== "audit") setQuery(""); } // 검색하지 않는 화면에는 검색어를 남기지 않는다
    renderNav(); renderView();
    if (changed) { $("#view").scrollTop = 0; $("#view .scroll")?.scrollTo(0, 0); }
  }
  addEventListener("hashchange", route);
  addEventListener("resize", () => placeThumbs(document));
  document.fonts.ready.then(() => placeThumbs(document));

  // 데몬 상태 확인. 실제 허브에 붙일 때는 GET /healthz 의 응답 시각을 적는다
  const beat = () => { const t = hms(new Date()); $("#beat").textContent = t; $(".health").title = `데몬 정상, 확인 ${t} (15초마다)`; };
  // 오래 열어 두어도 시각이 맞고, 자정이 지나면 D-Day 도 다시 센다
  let day = iso(new Date());
  setInterval(() => {
    const n = $("#note"), today = iso(new Date()), turned = today !== day; day = today;
    beat(); if (n) n.innerHTML = nextNote();
    if (turned || state.view === "schedule" && getSelection().isCollapsed) refresh(turned); // 고른 글자를 지우지 않는다
  }, 15000);

  if (location.hash.slice(1) in VIEWS) state.view = location.hash.slice(1);
  beat(); renderEnv(); renderNav(); renderView();
})();
