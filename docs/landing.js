// 첫 화면의 배포 시연. 허브와 같은 규칙으로 움직인다: 낮은 단계부터, 단계마다 승인, 실패하면 뒤 단계는 시작하지 않는다.
// 어디에도 접속하지 않는다. 스크립트가 꺼져 있으면 단추 없이 배포 전 상태만 보인다.
const root = document.querySelector("#roll");
const say = root.querySelector(".roll-say"), starts = [...root.querySelectorAll("[data-start]")];
const lanes = [...root.querySelectorAll(".lane")].map((el) => ({ name: el.querySelector(".stage").textContent, servers: [...el.querySelectorAll(".srv")] }));
const gates = [...root.querySelectorAll(".gate")];
const still = matchMedia("(prefers-reduced-motion: reduce)");
const WORD = { old: "이전 인증서", run: "바꾸는 중", check: "접속해 확인 중", new: "새 인증서", back: "실패, 되돌림", skip: "건너뜀" };
const GATE = { idle: "승인", held: "승인 대기", passed: "승인함", failed: "실패로 중단", cut: "중단함" };
let turn = 0, busy = false, fails = false;

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const left = (from) => lanes.slice(from).flatMap((l) => l.servers);

function mark(srv, state) {
  srv.dataset.s = state;
  srv.querySelector("small").textContent = WORD[state];
  const box = srv.querySelector(".d"), text = state === "new" ? "D-362" : "D-8", old = box.lastElementChild;
  if (old.textContent === text) return;
  const next = document.createElement("span");
  next.textContent = text;
  if (still.matches || state === "old") return box.replaceChildren(next);
  box.append(next);
  const move = { duration: 520, easing: "cubic-bezier(.16, 1, .3, 1)" };
  next.animate([{ transform: "translateY(100%)" }, { transform: "none" }], move);
  old.setAttribute("aria-hidden", "true");
  old.animate([{ transform: "none" }, { transform: "translateY(-100%)" }], { ...move, fill: "forwards" }).finished.finally(() => old.remove());
}

function gate(i, state, main = "다음 단계 진행") {
  const g = gates[i];
  g.dataset.g = state;
  g.querySelector("b").textContent = GATE[state];
  const [stop, go] = g.querySelectorAll("button"), had = g.contains(document.activeElement);
  stop.hidden = state !== "held";
  go.hidden = state !== "held" && state !== "failed";
  go.textContent = main;
  if (had && go.hidden) root.focus({ preventScroll: true });
}

function settle(next) { // 키보드로 누르던 사람은 다음 단추로 데려간다
  busy = false;
  if (root === document.activeElement || starts.includes(document.activeElement)) {
    next.focus({ preventScroll: true });
    next.scrollIntoView({ block: "nearest" });
  }
}
function lock(on) { starts.forEach((b) => b.setAttribute("aria-disabled", String(on))); }

async function run(i) {
  const mine = turn, lane = lanes[i], list = lane.servers.filter((s) => s.dataset.s !== "new");
  busy = true;
  lock(true);
  say.textContent = list.length > 1 ? `${lane.name}: ${list.length}대를 동시에 바꾸고, 서버마다 접속해 확인합니다.` : `${lane.name}: ${list[0].dataset.name} 서버의 인증서를 바꾸고, 접속해 확인합니다.`;
  await Promise.all(list.map(async (s, k) => {
    mark(s, "run");
    await wait(900 + k * 160);
    if (mine !== turn) return;
    mark(s, "check");
    await wait(700 + (k * 230) % 520);
    if (mine === turn) mark(s, fails && s.dataset.name === "groupware" ? "back" : "new");
  }));
  if (mine !== turn) return;
  const rest = left(i + 1);
  if (lane.servers.some((s) => s.dataset.s === "back")) {
    rest.forEach((s) => mark(s, "skip"));
    gate(i, "failed", `건너뛴 ${rest.length}대도 함께 다시 배포`);
    say.textContent = `groupware에서 새 인증서가 확인되지 않아 되돌렸습니다. 남은 ${rest.length}대는 건너뛰었습니다.`;
    lock(false);
    return settle(gates[i].querySelector("[data-go]"));
  }
  if (!rest.length) {
    say.textContent = "9대 모두 새 인증서를 씁니다.";
    lock(false);
    return settle(starts[0]);
  }
  gate(i, "held");
  say.textContent = `${lane.name}가 끝났습니다. 승인하기 전까지 남은 ${rest.length}대는 이전 인증서를 그대로 씁니다.`;
  settle(gates[i].querySelector("[data-go]"));
}

root.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b || busy || b.getAttribute("aria-disabled") === "true") return;
  if (b.dataset.start) {
    turn += 1;
    starts[0].textContent = "처음부터 다시";
    starts[0].classList.remove("dark");
    left(0).forEach((s) => mark(s, "old"));
    gates.forEach((_, i) => gate(i, "idle"));
    fails = b.dataset.start === "fail";
    return run(0);
  }
  const i = gates.indexOf(b.closest(".gate")), state = gates[i].dataset.g;
  if ("stop" in b.dataset) {
    left(i + 1).forEach((s) => mark(s, "skip"));
    gate(i, "cut");
    say.textContent = `배포를 중단했습니다. 남은 ${left(i + 1).length}대는 이전 인증서를 그대로 씁니다.`;
    lock(false);
    return settle(starts[0]);
  }
  if (state === "failed") {
    left(i + 1).forEach((s) => mark(s, "old"));
    fails = false;
    gate(i, "idle");
    return run(i);
  }
  gate(i, "passed");
  run(i + 1);
});
starts.forEach((b) => { b.hidden = false; });
