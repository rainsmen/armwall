// Behavioral tests for the audited frontend fixes (issues 05, 07, 08).
// Functions are extracted from the real sources and run in a stubbed context.
import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (f) => fs.readFileSync(path.join(root, f), "utf8");

function extractFunction(src, name) {
  const re = new RegExp(`(async\\s+)?function\\s+${name}\\s*\\(`);
  const m = re.exec(src);
  assert.ok(m, `function ${name} not found`);
  let i = src.indexOf("{", src.indexOf(")", m.index));
  let depth = 0;
  for (let j = i; j < src.length; j++) {
    if (src[j] === "{") depth++;
    else if (src[j] === "}" && --depth === 0) return src.slice(m.index, j + 1);
  }
  throw new Error(`unterminated ${name}`);
}

function load(file, names, globals) {
  const src = read(file);
  const code = names.map((n) => extractFunction(src, n)).join("\n");
  const ctx = vm.createContext({ ...globals });
  vm.runInContext(code, ctx);
  return ctx;
}

const escapeHTML = (s) => String(s ?? "");

// ---- Issue 05: version verification during self-update -------------------
{
  const mk = (handler) =>
    load("web/js/operations.js", ["normalizeVersionTag", "pollArmwallUpdate"], {
      request: async (url, opts, text) => handler(url, opts, text),
      toast() {},
      escapeHTML,
    });
  const sleep = async () => {};

  const ctx = mk(() => ({}));
  assert.equal(ctx.normalizeVersionTag("v0.9.2"), "0.9.2");
  assert.equal(ctx.normalizeVersionTag(" V1.0.0 "), "1.0.0");

  // Old process keeps answering: never a success, reports last observed version.
  let r = await mk((url) => {
    if (url.startsWith("/api/system/update/status"))
      return { task: { state: "running", stage: "restarting" } };
    if (url === "/api/state") return { version: "0.9.1-dev" };
  }).pollArmwallUpdate({ taskID: "t", expectedVersion: "v0.9.2", sleep, maxAttempts: 3 });
  assert.equal(r.outcome, "timeout");
  assert.equal(r.lastObservedVersion, "0.9.1-dev");

  // Watchdog rollback is surfaced as a failure.
  r = await mk((url) => {
    if (url.startsWith("/api/system/update/status"))
      return { task: { state: "rolled_back", message: "rolled back" } };
    if (url === "/api/state") return { version: "0.9.1-dev" };
  }).pollArmwallUpdate({ taskID: "t", expectedVersion: "v0.9.2", sleep, maxAttempts: 3 });
  assert.equal(r.outcome, "rolled_back");

  // Running task with matching /api/state version MUST wait for watchdog; if
  // watchdog rolls back, outcome is rolled_back rather than false completed.
  let calls = 0;
  r = await mk((url) => {
    if (url.startsWith("/api/system/update/status")) {
      calls++;
      return {
        task:
          calls < 2
            ? { state: "running", stage: "restarting", pre_active_services: ["armwall-sing-box.service"] }
            : { state: "rolled_back", message: "rolled back", rollback_bundle_dir: "/tmp/bundle" },
      };
    }
    if (url === "/api/state") return { version: "0.9.2" };
  }).pollArmwallUpdate({ taskID: "t", expectedVersion: "v0.9.2", sleep, maxAttempts: 5 });
  assert.equal(r.outcome, "rolled_back");
  assert.equal(r.task.rollback_bundle_dir, "/tmp/bundle");

  // Completed task with mismatched old version must NOT succeed.
  r = await mk((url) => {
    if (url.startsWith("/api/system/update/status"))
      return { task: { state: "completed", target_version: "0.9.2" } };
    if (url === "/api/state") return { version: "0.9.1-dev" };
  }).pollArmwallUpdate({ taskID: "t", expectedVersion: "v0.9.2", sleep, maxAttempts: 3 });
  assert.equal(r.outcome, "timeout");
  assert.equal(r.lastObservedVersion, "0.9.1-dev");

  // Watchdog-confirmed completed task with target version succeeds; stopped proxy gives a warning.
  r = await mk((url) => {
    if (url.startsWith("/api/system/update/status"))
      return { task: { state: "completed", pre_active_services: ["armwall-sing-box.service"] } };
    if (url === "/api/state") return { version: "0.9.2" };
    if (url === "/api/service/status") return "inactive\n";
  }).pollArmwallUpdate({ taskID: "t", expectedVersion: "v0.9.2", sleep, maxAttempts: 3 });
  assert.equal(r.outcome, "completed");
  assert.match(r.warning, /inactive/);
}

// ---- Issue 07: failover banner priority -----------------------------------
{
  const els = {};
  const el = (id) => (els[id] ||= { id, hidden: false, className: "", textContent: "", innerHTML: "" });
  const ctx = load("web/js/render.js", ["renderFailoverStatus"], {
    $: el,
    escapeHTML,
    nodeLabelByID: (id) => `node-${id}`,
    formatDate: (d) => String(d),
  });
  const run = (st) => {
    for (const id of ["failoverBadge", "failoverSummary", "failoverBanner", "failoverFailbackBtn", "failoverEventsWrap", "failoverEvents"])
      Object.assign(el(id), { hidden: false, className: "", textContent: "", innerHTML: "" });
    ctx.failoverRuntime = st;
    ctx.renderFailoverStatus();
    return { banner: el("failoverBanner"), btn: el("failoverFailbackBtn") };
  };
  const base = { enabled: true, managing: true, primary_node_id: "a", active_node_id: "b" };
  let out = run({ ...base, state: "stopped" });
  assert.equal(out.banner.hidden, false);
  assert.match(out.banner.innerHTML, /已停止/);
  assert.equal(out.btn.hidden, true, "failback must be hidden while stopped");
  out = run({ ...base, state: "all_down" });
  assert.match(out.banner.innerHTML, /告警/);
  assert.match(out.banner.className, /danger/);
  out = run({ ...base, state: "failed_over" });
  assert.match(out.banner.innerHTML, /故障转移生效中/);
  assert.equal(out.btn.hidden, false);
  out = run({ ...base, state: "degraded", active_node_id: "a", desired_node_id: "b", last_error: "clash 500" });
  assert.equal(out.banner.hidden, false);
  assert.match(out.banner.innerHTML, /切换未生效/);
  assert.match(out.banner.className, /danger/);
}

// ---- Issue 08: primary node is never offered as a backup -----------------
{
  let offered = null;
  const list = { innerHTML: "" };
  const ctx = load("web/js/render.js", ["renderFailoverBackupList"], {
    $: (id) => (id === "failoverBackupList" ? list : { value: "" }),
    escapeHTML,
    appState: {
      selected_node: "p",
      nodes: [
        { id: "p", name: "primary", enabled: true, type: "ss" },
        { id: "b1", name: "backup1", enabled: true, type: "ss" },
      ],
    },
    failoverDraftBackups: ["p"],
    failoverBackupPicker: { setOptions: (opts) => (offered = opts), setDisabled() {} },
  });
  ctx.renderFailoverBackupList();
  assert.deepEqual(offered.map((o) => o.value), ["b1"]);
  assert.match(list.innerHTML, /当前主节点/);
}

console.log("frontend behavior tests passed");
