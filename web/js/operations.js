// ArmWall web UI: node and site tests, service control, logs, rules, backups and core upload.

async function testNode(id, method, button = null) {
  const old = button ? button.textContent : "";
  if (button) {
    button.disabled = true;
    button.textContent = "测试中";
  }
  try {
    const data = await request(
      `/api/node/test?id=${encodeURIComponent(id)}&method=${encodeURIComponent(method)}`,
      { method: "POST" },
    );
    const ms = delayValue(data);
    if (ms === null) throw new Error("测速未返回延迟");
    nodeTests.set(id, { ms, method });
    renderNodes();
    toast(`${method.toUpperCase()}：${ms}ms`);
  } catch (error) {
    nodeTests.set(id, { error: true, method });
    renderNodes();
    toast(error.message, true);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = old;
    }
  }
}

let activeBatchTest = null;

async function batchTestNodes(method, button) {
  if (activeBatchTest) {
    activeBatchTest.controller.abort();
    return;
  }
  let ids = selectedNodeIDs();
  if (!ids.length) {
    ids = filteredNodes().map((n) => n.id);
  }
  if (!ids.length) {
    throw new Error("没有可测试的节点");
  }
  const CHUNK_SIZE = 20;
  const controller = new AbortController();
  const state = { controller, method };
  activeBatchTest = state;
  const old = button.textContent;
  const updateLabel = (done) => {
    button.textContent = `取消测速 (${done}/${ids.length})`;
  };
  button.disabled = false;
  updateLabel(0);
  let done = 0;
  let okCount = 0;
  let aborted = false;
  try {
    toast(`正在批量 ${method.toUpperCase()} 测试 ${ids.length} 个节点（点击按钮可取消）...`);
    for (let i = 0; i < ids.length; i += CHUNK_SIZE) {
      if (controller.signal.aborted) {
        aborted = true;
        break;
      }
      const chunk = ids.slice(i, i + CHUNK_SIZE);
      const data = await request("/api/node/batch-test", {
        method: "POST",
        body: { ids: chunk, method },
        timeoutMs: 60000,
        signal: controller.signal,
      });
      if (data && data.results) {
        for (const [id, res] of Object.entries(data.results)) {
          if (res.error || res.ms < 0) {
            nodeTests.set(id, { error: true, method, message: res.error });
          } else {
            okCount++;
            nodeTests.set(id, { ms: res.ms, method });
          }
        }
      }
      done += chunk.length;
      updateLabel(done);
      renderNodes();
    }
    if (aborted) {
      toast(`已取消批量测速：已完成 ${done}/${ids.length}（${okCount} 成功）`);
    } else {
      toast(`批量 ${method.toUpperCase()} 完成：${okCount}/${ids.length} 成功`);
    }
  } catch (err) {
    if (err.name === "AbortError" || controller.signal.aborted) {
      toast(`已取消批量测速：已完成 ${done}/${ids.length}（${okCount} 成功）`);
    } else {
      toast(`批量测试失败（已完成 ${done}/${ids.length}）: ${err.message}`, true);
    }
  } finally {
    if (activeBatchTest === state) activeBatchTest = null;
    button.disabled = false;
    button.textContent = old;
  }
}

// nodeSortMode only changes the displayed order ("" = stored order). Manual
// reordering is disabled while it is set, so a temporary delay sort is never
// persisted as the stored node order (F3).
let nodeSortMode = "";
function sortNodesByDelay() {
  nodeSortMode = { "": "asc", asc: "desc", desc: "" }[nodeSortMode];
  renderNodes();
  toast(
    {
      asc: "已按延迟由低到高显示（仅改变显示顺序）",
      desc: "已按延迟由高到低显示（仅改变显示顺序）",
      "": "已恢复保存的节点顺序",
    }[nodeSortMode],
  );
}

function sortedForDisplay(nodes) {
  if (!nodeSortMode) return nodes;
  const delay = (node) => {
    const res = nodeTests.get(node.id);
    return res && !res.error && typeof res.ms === "number" ? res.ms : null;
  };
  return [...nodes].sort((a, b) => {
    const msA = delay(a);
    const msB = delay(b);
    // Untested and failed nodes always go last.
    if (msA === null || msB === null) return (msA === null) - (msB === null);
    return nodeSortMode === "asc" ? msA - msB : msB - msA;
  });
}

let rawLogText = "";
let logLevelFilter = "all";
let logSearchQuery = "";
let logRawFormat = false;

function latencyClass(ms) {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return "";
  if (ms < 250) return "good";
  if (ms < 600) return "warn";
  return "bad";
}

async function testSite(site, card) {
  const result = card.querySelector(".test-result");
  card.setAttribute("aria-busy", "true");
  card.disabled = true;
  result.classList.remove("error", "good", "warn", "bad");
  result.textContent = "测试中...";
  try {
    const data = await request(
      `/api/network/test?target=${encodeURIComponent(site)}`,
    );
    const ms = delayValue(data);
    if (ms === null) throw new Error("未返回延迟");
    const cls = latencyClass(ms);
    if (cls) result.classList.add(cls);
    result.textContent = `${ms}ms`;
  } catch (error) {
    result.classList.add("error");
    result.textContent = "测试失败";
  } finally {
    card.removeAttribute("aria-busy");
    card.disabled = false;
  }
}

async function testAllSites() {
  const cards = Array.from(document.querySelectorAll("#siteGrid .site-card"));
  if (!cards.length) return;
  await Promise.all(
    cards.map((card) => {
      const site = card.dataset.site || card.querySelector(".site-name")?.textContent || "";
      return site ? testSite(site, card) : Promise.resolve();
    }),
  );
  toast("站点延迟测试完成", "success");
}

function renderServiceMetric(rawStatus) {
  const metric = $("serviceMetric");
  if (!metric) return;
  const text = (rawStatus || "").trim();
  const lower = text.toLowerCase();
  let stateClass = "is-stopped";
  let label = text || "未知";
  if (lower === "active" || lower === "running") {
    stateClass = "is-running";
    label = `运行中 (${text})`;
  } else if (lower === "inactive" || lower === "dead" || lower === "stopped") {
    stateClass = "is-stopped";
    label = `已停止 (${text})`;
  } else if (lower === "failed" || lower === "error" || text === "异常") {
    stateClass = "is-error";
    label = `异常 (${text})`;
  } else if (text === "未授权") {
    stateClass = "is-stopped";
  }
  metric.innerHTML = `<span class="status-dot ${stateClass}" aria-hidden="true"></span><span>${escapeHTML(label)}</span>`;
}

async function refreshServiceStatus(notify = true, background = false) {
  try {
    const status = (
      await request("/api/service/status", { background }, true)
    ).trim();
    renderServiceMetric(status);
    $("serviceOutput").textContent = status || "未知";
    if (notify) toast(`代理服务：${status}`);
  } catch (error) {
    renderServiceMetric(error instanceof AuthError ? "未授权" : "异常");
    if (notify) toast(error.message, true);
    if (background) throw error;
  }
}

function classifyLogLine(line) {
  const upper = line.toUpperCase();
  if (upper.includes("FATAL") || upper.includes("PANIC") || /\bERROR\b/.test(upper)) {
    return "error";
  }
  if (/\bWARN(ING)?\b/.test(upper)) return "warn";
  if (/\bINFO\b/.test(upper)) return "info";
  return "other";
}

function buildNodeNameMap() {
  const map = new Map();
  for (const node of appState?.nodes || []) {
    if (node && node.id && node.name) {
      map.set(node.id, node.name);
    }
  }
  return map;
}

function formatLogMessageWithNodes(text, nodeNames) {
  if (!nodeNames || !nodeNames.size) {
    return { html: escapeHTML(text), plain: text };
  }
  const re = /\b(?:sub|node)-\d+\b/g;
  let last = 0;
  let html = "";
  let plain = "";
  let match;
  while ((match = re.exec(text)) !== null) {
    if (match.index > last) {
      const seg = text.slice(last, match.index);
      html += escapeHTML(seg);
      plain += seg;
    }
    const id = match[0];
    const name = nodeNames.get(id);
    if (name) {
      html += `<span class="log-node" title="${escapeHTML(`节点 ID: ${id}`)}">${escapeHTML(name)}</span>`;
      plain += name;
    } else {
      html += escapeHTML(id);
      plain += id;
    }
    last = re.lastIndex;
  }
  if (last < text.length) {
    const tail = text.slice(last);
    html += escapeHTML(tail);
    plain += tail;
  }
  return { html, plain };
}

function normalizeOffsetTZ(offset) {
  return offset.length === 5 ? `${offset.slice(0, 3)}:${offset.slice(3)}` : offset;
}

function formatLogLine(rawLine, nodeNames) {
  const singBoxMatch = rawLine.match(
    /^([+-]\d{2}:?\d{2})\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|PANIC)\s+(?:\[(\d+)\s+([^\]]+)\]\s+)?(.*)$/,
  );
  if (singBoxMatch) {
    const [, offset, datePart, timePart, level, connID, dur, body] = singBoxMatch;
    const rawStamp = `${offset} ${datePart} ${timePart}`;
    const parsed = new Date(`${datePart}T${timePart}${normalizeOffsetTZ(offset)}`);
    const ts = Number.isNaN(parsed.getTime())
      ? `${datePart} ${timePart}`
      : formatLocalTimestamp(parsed);
    const msg = formatLogMessageWithNodes(body, nodeNames);
    const durHTML = dur
      ? ` <span class="log-dur" title="${escapeHTML(`连接 ID: ${connID} · 耗时: ${dur}`)}">${escapeHTML(dur)}</span>`
      : "";
    const durPlain = dur ? ` [${dur}]` : "";
    return {
      html: `<span class="log-ts" title="${escapeHTML(`原始时间: ${rawStamp}`)}">${escapeHTML(ts)}</span> <span class="log-lvl">${escapeHTML(level)}</span>${durHTML} <span class="log-msg">${msg.html}</span>`,
      plain: `${ts} ${level}${durPlain} ${msg.plain}`,
    };
  }

  const isoMatch = rawLine.match(
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(.*)$/,
  );
  if (isoMatch) {
    const [, rawTS, body] = isoMatch;
    const parsed = new Date(rawTS);
    if (!Number.isNaN(parsed.getTime())) {
      const ts = formatLocalTimestamp(parsed);
      const msg = formatLogMessageWithNodes(body, nodeNames);
      return {
        html: `<span class="log-ts" title="${escapeHTML(`原始时间: ${rawTS}`)}">${escapeHTML(ts)}</span> <span class="log-msg">${msg.html}</span>`,
        plain: `${ts} ${msg.plain}`,
      };
    }
  }

  const epochMatch = rawLine.match(/^(\d{10}|\d{13})(\s+.*)$/);
  if (epochMatch) {
    const [, rawEpoch, rest] = epochMatch;
    const ms = rawEpoch.length === 13 ? Number(rawEpoch) : Number(rawEpoch) * 1000;
    const parsed = new Date(ms);
    if (!Number.isNaN(parsed.getTime()) && parsed.getFullYear() >= 2000 && parsed.getFullYear() <= 2100) {
      const ts = formatLocalTimestamp(parsed);
      const body = rest.trimStart();
      const msg = formatLogMessageWithNodes(body, nodeNames);
      return {
        html: `<span class="log-ts" title="${escapeHTML(`原始时间戳: ${rawEpoch}`)}">${escapeHTML(ts)}</span> <span class="log-msg">${msg.html}</span>`,
        plain: `${ts} ${msg.plain}`,
      };
    }
  }

  const msg = formatLogMessageWithNodes(rawLine, nodeNames);
  return { html: msg.html, plain: msg.plain };
}

function renderFilteredLogs() {
  const out = $("logOut");
  if (!out) return;
  const text = rawLogText || "";
  if (!text.trim()) {
    out.textContent = "暂无日志输出。";
    return;
  }
  const keyword = logSearchQuery.trim().toLowerCase();
  const nodeNames = logRawFormat ? null : buildNodeNameMap();
  const lines = text.split(/\r?\n/);
  const rendered = [];
  for (const line of lines) {
    if (!line && !logRawFormat) continue;
    if (logLevelFilter !== "all") {
      const level = classifyLogLine(line);
      if (level !== logLevelFilter) continue;
    }
    const level = classifyLogLine(line);
    const cls = level === "other" ? "log-line" : `log-line is-${level}`;
    if (logRawFormat) {
      if (keyword && !line.toLowerCase().includes(keyword)) continue;
      rendered.push(`<span class="${cls}">${escapeHTML(line || " ")}</span>`);
    } else {
      const formatted = formatLogLine(line, nodeNames);
      if (
        keyword &&
        !line.toLowerCase().includes(keyword) &&
        !formatted.plain.toLowerCase().includes(keyword)
      ) {
        continue;
      }
      rendered.push(`<span class="${cls}">${formatted.html}</span>`);
    }
  }
  if (!rendered.length) {
    out.innerHTML = `<span class="log-line">没有匹配当前筛选条件的日志行。</span>`;
    return;
  }
  out.innerHTML = rendered.join("");
  if ($("logAutoScroll")?.checked) {
    out.scrollTop = out.scrollHeight;
  }
}

async function refreshLogs(background = false) {
  rawLogText = await request("/api/logs", { background }, true);
  renderFilteredLogs();
}

async function copyLogs() {
  const text = ($("logOut")?.innerText || rawLogText || "").trim();
  if (!text) {
    toast("没有可复制的日志内容", true);
    return;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast("日志已复制到剪贴板", "success");
  } catch (err) {
    toast(`复制失败：${err.message}`, true);
  }
}

function initLogControls() {
  const search = $("logSearch");
  if (search) {
    search.addEventListener("input", () => {
      logSearchQuery = search.value || "";
      renderFilteredLogs();
    });
  }
  const filters = $("logLevelFilters");
  if (filters) {
    filters.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-log-filter]");
      if (!btn) return;
      logLevelFilter = btn.dataset.logFilter || "all";
      filters.querySelectorAll("[data-log-filter]").forEach((el) => {
        el.classList.toggle("active", el === btn);
      });
      renderFilteredLogs();
    });
  }
  const rawToggle = $("logRawFormat");
  if (rawToggle) {
    rawToggle.checked = logRawFormat;
    rawToggle.addEventListener("change", () => {
      logRawFormat = Boolean(rawToggle.checked);
      renderFilteredLogs();
    });
  }
}

function activeViewID() {
  return document.querySelector(".view.active")?.id || "";
}

function startAutoRefresh() {
  clearInterval(refreshTimer);
  refreshTimer = setInterval(async () => {
    if (document.hidden || refreshInProgress || authBlocked) return;
    refreshInProgress = true;
    try {
      const tasks = [refreshServiceStatus(false, true)];
      if (appState.failover?.enabled || activeViewID() === "dashboard")
        tasks.push(loadFailoverStatus(true));
      if ((appState.strategy_groups || []).length)
        tasks.push(loadStrategyStatus(true));
      if (activeViewID() === "logs") tasks.push(refreshLogs(true));
      await Promise.all(tasks);
    } catch (error) {
      // An auth failure stops polling; one toast is enough.
      toast(error.message || "后台刷新失败", true);
    } finally {
      refreshInProgress = false;
    }
  }, 15000);
}

async function service(action) {
  try {
    const output = await request(
      `/api/service/${action}`,
      { method: "POST" },
      true,
    );
    $("serviceOutput").textContent = output.trim() || "操作已完成";
    toast(action === "stop" ? "代理服务已停止" : "代理服务已启动");
    await refreshServiceStatus(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function renderRules() {
  try {
    const data = await request("/api/rules");
    const names = {
      "geosite-ads": "广告规则",
      "geosite-cn": "中国域名",
      "geoip-cn": "中国 IP",
      "geosite-proxy": "代理域名",
    };
    const adBlockEnabled = data.ad_block_enabled !== false;
    $("ruleManager").innerHTML = Object.entries(data.rules || {})
      .map(([tag, primary]) => {
        const setting = (data.settings || {})[tag] || {};
        const lastUpdated =
          setting.last_updated && !setting.last_updated.startsWith("0001-")
            ? formatDate(setting.last_updated)
            : "尚未更新";
        return `<div class="rule-row" data-rule="${escapeHTML(tag)}">
          <div class="rule-source"><strong>${escapeHTML(names[tag] || tag)}</strong><div class="node-server">${escapeHTML(primary)}</div></div>
          <label class="rule-field"><span>备用地址</span><input class="rule-backup" value="${escapeHTML(setting.backup_url || (data.backups || {})[tag] || "")}" placeholder="https://"></label>
          <label class="rule-field rule-interval"><span>更新间隔</span><span class="inline"><input class="rule-hours" type="number" min="1" max="168" value="${escapeHTML(setting.update_hours || data.update_hours || 6)}"><span>小时</span></span></label>
          ${tag === "geosite-ads" ? `<label class="rule-auto"><input class="rule-ad-block" type="checkbox" ${adBlockEnabled ? "checked" : ""}>启用拦截</label>` : ""}
          <label class="rule-auto"><input class="rule-auto-update" type="checkbox" ${setting.auto_update ? "checked" : ""}>自动更新</label>
          <div class="rule-updated"><span>上次更新</span><strong>${escapeHTML(lastUpdated)}</strong></div>
          <div class="row-actions"><button class="small-btn" data-action="save-rule" data-tag="${escapeHTML(tag)}">保存</button><button class="small-btn" data-action="update-rule" data-tag="${escapeHTML(tag)}">立即更新</button></div>
        </div>`;
      })
      .join("");
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadBackups() {
  try {
    const backups = await request("/api/backups");
    $("backupTable").innerHTML = (backups || [])
      .map(
        (backup) => `<tr>
          <td><div class="node-title">${escapeHTML(backup.name)}</div></td>
          <td>${escapeHTML(formatDate(backup.created_at))}</td>
          <td>${escapeHTML(formatBytes(backup.size))}</td>
          <td><div class="row-actions"><button class="small-btn" data-action="download-backup" data-name="${escapeHTML(backup.name)}">下载</button><button class="small-btn" data-action="restore-backup" data-name="${escapeHTML(backup.name)}">恢复</button><button class="small-btn danger" data-action="delete-backup" data-name="${escapeHTML(backup.name)}">删除</button></div></td>
        </tr>`,
      )
      .join("");
    $("backupEmpty").hidden = Boolean((backups || []).length);
  } catch (error) {
    toast(error.message, true);
  }
}

function selectCore(core) {
  selectedCore = core;
  document
    .querySelectorAll("#coreSelector button")
    .forEach((button) =>
      button.classList.toggle("active", button.dataset.core === core),
    );
  $("coreVersion").textContent = "点击检查版本";
}

async function uploadCore(file) {
  const form = new FormData();
  form.append("core", selectedCore);
  form.append("file", file);
  $("coreVersion").textContent = "上传并校验中";
  const output = await request(
    "/api/core/upload",
    { method: "POST", body: form, timeoutMs: 180000 },
    true,
  );
  $("coreVersion").textContent = output.trim() || "更新完成";
  toast(`${selectedCore} 已更新`);
}

async function runDiagnostics(button) {
  const result = $("diagnosticsResult");
  const old = button ? button.textContent : "";
  if (button) {
    button.disabled = true;
    button.textContent = "诊断中...";
  }
  result.innerHTML = '<div class="empty">正在诊断，最长约 15 秒...</div>';
  try {
    const data = await request("/api/diagnostics", {
      method: "GET",
      timeoutMs: 30000,
    });
    result.innerHTML = renderDiagnostics(data);
  } catch (error) {
    result.innerHTML = "";
    toast(error.message, true);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = old;
    }
  }
}

function renderDiagnostics(data) {
  const info = data || {};
  const checks = Array.isArray(info.checks) ? info.checks : [];
  const passed = checks.filter((check) => check && check.ok).length;
  const summary = info.summary || {};
  const ok = summary.ok != null ? summary.ok : passed;
  const failed =
    summary.failed != null ? summary.failed : checks.length - passed;
  const verdict =
    summary.verdict ||
    (failed > 0 ? `存在 ${failed} 项需要关注` : "所有检查均已通过");

  const log = info.log || {};
  const conn = log.connections || {};
  const total = Number(conn.total) || 0;
  const logEmpty = !info.log || total === 0;
  const logNote = "日志级别可能高于 info，统计为空";
  const connCounts = [
    `total ${conn.total == null ? "—" : conn.total}`,
    `ipv4 ${conn.ipv4 == null ? "—" : conn.ipv4}`,
    `ipv6 ${conn.ipv6 == null ? "—" : conn.ipv6}`,
    `domain ${conn.domain == null ? "—" : conn.domain}`,
  ].join(" · ");

  const outbound = info.outbound || {};
  const outboundParts = [
    `TCP ${outbound.tcp == null ? "—" : outbound.tcp}`,
    `UDP ${outbound.udp == null ? "—" : outbound.udp}`,
  ];
  if (outbound.udp_relay) outboundParts.push("UDP 中继");
  if (outbound.udp_blocked) outboundParts.push("UDP 已阻断");

  const dns = info.dns || {};
  const dnsParts = [dns.enabled === false ? "已停用" : "已启用"];
  if (dns.remote) dnsParts.push(`远程 ${dns.remote}`);
  if (dns.direct) dnsParts.push(`直连 ${dns.direct}`);
  if (dns.strategy) dnsParts.push(`策略 ${dns.strategy}`);
  if (dns.default_domain_resolver)
    dnsParts.push(`解析器 ${dns.default_domain_resolver}`);

  const rules = info.rules || {};
  const ruleParts = [];
  if (rules.force_proxy_suffixes != null)
    ruleParts.push(`${rules.force_proxy_suffixes} 条后缀规则`);
  if (rules.china_direct != null)
    ruleParts.push(rules.china_direct ? "国内直连已启用" : "国内直连已停用");

  const metaRows = [
    ["连接统计", logEmpty ? logNote : connCounts],
    ["UDP 会话", logEmpty ? logNote : String(log.udp_sessions ?? "—")],
    ["日志错误", logEmpty ? logNote : String(log.error_count ?? "—")],
    ["运行模式", info.mode == null ? "—" : info.mode],
    ["TCP/UDP 出站", outboundParts.join(" · ")],
    ["DNS", dnsParts.join(" · ")],
    ["规则", ruleParts.length ? ruleParts.join(" · ") : "—"],
  ];

  const generated = [
    info.generated_at ? `生成于 ${formatDate(info.generated_at)}` : "",
    info.version ? `版本 ${info.version}` : "",
    info.proxy_port != null ? `代理端口 ${info.proxy_port}` : "",
    info.proxy_running == null
      ? ""
      : info.proxy_running
        ? "代理运行中"
        : "代理未运行",
  ]
    .filter(Boolean)
    .join(" · ");

  const checksHTML = checks.length
    ? checks
        .map((check) => {
          const okCheck = Boolean(check && check.ok);
          return `<li class="diag-check"><span class="pill ${okCheck ? "green" : "red"}">${okCheck ? "✓" : "✗"}</span><strong>${escapeHTML(check && check.name)}</strong><span class="diag-detail">${escapeHTML(check && check.detail)}</span></li>`;
        })
        .join("")
    : '<li class="diag-check"><span class="diag-detail">没有检查结果</span></li>';

  const metaHTML = metaRows
    .map(
      ([label, value]) =>
        `<div class="diag-meta-row"><dt>${escapeHTML(label)}</dt><dd>${escapeHTML(value)}</dd></div>`,
    )
    .join("");

  const failures = Array.isArray(log.direct_failures)
    ? log.direct_failures.slice(0, 5)
    : [];
  const failuresHTML = failures.length
    ? `<ul class="diag-list">${failures
        .map((item) => {
          const destination = escapeHTML(item && item.destination);
          const count =
            item && item.count != null ? escapeHTML(item.count) : "—";
          return `<li><strong>${destination}</strong><span class="muted"> × ${count}</span></li>`;
        })
        .join("")}</ul>`
    : '<div class="muted">无记录</div>';

  const errors = Array.isArray(log.recent_errors)
    ? log.recent_errors.slice(0, 5)
    : [];
  const errorsHTML = errors.length
    ? `<pre class="diag-pre">${escapeHTML(errors.join("\n"))}</pre>`
    : '<div class="muted">无记录</div>';

  return `<p class="diag-verdict">${escapeHTML(verdict)}（通过 ${escapeHTML(ok)} · 失败 ${escapeHTML(failed)}）</p>
    ${generated ? `<p class="hint diag-generated">${escapeHTML(generated)}</p>` : ""}
    <ul class="diag-checks">${checksHTML}</ul>
    <dl class="diag-meta">${metaHTML}</dl>
    <div class="diag-block"><h3>直连失败目标</h3>${failuresHTML}</div>
    <div class="diag-block"><h3>最近错误</h3>${errorsHTML}</div>`;
}

function changeToken(event) {
  return guardForm(event, async () => {
    const current = $("tokenCurrent").value;
    const next = $("tokenNew").value;
    if (next.length < 8) throw new Error("新 Token 至少 8 位");
    if (!/^[A-Za-z0-9\-_.~@%+=:,!^*()[\]{}/?]+$/.test(next))
      throw new Error("新 Token 只能包含字母、数字和 -_.~@%+=:,!^*()[]{}/?");
    if (next !== $("tokenConfirm").value)
      throw new Error("两次输入的新 Token 不一致");
    await request("/api/auth/token", {
      method: "POST",
      body: { current, token: next },
    });
    setToken(next);
    $("tokenForm").reset();
    toast("管理 Token 已修改，其他已打开的页面需要重新输入");
  }).catch((error) => toast(error.message, true));
}

const armwallPrereleaseKey = "armwall_update_prerelease";
let armwallUpdateInfo = null;

function initArmwallUpdateControls() {
  const box = $("updateIncludePrerelease");
  if (!box) return;
  try {
    box.checked = localStorage.getItem(armwallPrereleaseKey) === "1";
  } catch (_) {}
  box.addEventListener("change", () => {
    try {
      localStorage.setItem(armwallPrereleaseKey, box.checked ? "1" : "0");
    } catch (_) {}
    armwallUpdateInfo = null;
    const applyBtn = $("applyArmwallUpdateBtn");
    if (applyBtn) applyBtn.disabled = true;
    const boxOut = $("armwallUpdateResult");
    if (boxOut) {
      boxOut.innerHTML = `<p class="hint">预发布选项已调整，请重新点击「检查更新」。</p>`;
    }
  });
}

function renderArmwallUpdateResult(info) {
  const out = $("armwallUpdateResult");
  const applyBtn = $("applyArmwallUpdateBtn");
  if (!out) return;
  const canApply = Boolean(info && info.update_available && info.asset_ready);
  if (applyBtn) applyBtn.disabled = !canApply;
  if (!info || !info.tag) {
    const errText = info?.asset_error || "未查询到可用发布版本。";
    out.innerHTML = `<div class="update-summary"><span class="pill yellow">无可用版本</span><span>${escapeHTML(errText)}</span></div>`;
    return;
  }
  const channelBadge = info.prerelease
    ? '<span class="pill yellow">Beta / Pre-release</span>'
    : '<span class="pill green">正式版</span>';
  let statusBadge = '<span class="pill green">已是最新版本</span>';
  if (info.update_available && info.asset_ready) {
    statusBadge = '<span class="pill yellow">发现新版本</span>';
  } else if (info.update_available && !info.asset_ready) {
    statusBadge = '<span class="pill red">安装包暂不可用</span>';
  }
  const releaseLink = info.release_url
    ? `<a class="update-link" href="${escapeHTML(info.release_url)}" target="_blank" rel="noopener noreferrer">${escapeHTML(info.tag)} ↗</a>`
    : escapeHTML(info.tag);
  const rows = [
    ["当前版本", `${info.current_version || "-"}${info.arch ? ` (${info.arch})` : ""}`],
    ["最新发布", info.name && info.name !== info.tag ? `${info.tag} · ${info.name}` : info.tag],
    ["发布时间", info.published_at ? formatDate(info.published_at) : "-"],
    ["安装包校验", info.asset_ready ? "已就绪（含 SHA256SUMS 与配套脚本）" : info.asset_error || "缺少当前架构发布资产"],
  ];
  const rowsHTML = rows
    .map(
      ([label, val]) =>
        `<div class="diag-meta-row"><dt>${escapeHTML(label)}</dt><dd>${escapeHTML(val)}</dd></div>`,
    )
    .join("");
  const notesHTML = info.release_notes
    ? `<div class="update-notes-wrap"><h3 class="update-notes-title">更新说明</h3><pre class="update-notes">${escapeHTML(info.release_notes)}</pre></div>`
    : "";
  out.innerHTML = `<div class="update-summary">${statusBadge}${channelBadge}<span>目标版本：${releaseLink}</span></div>
    <dl class="diag-meta">${rowsHTML}</dl>
    ${notesHTML}`;
}

async function checkArmwallUpdate(button) {
  const out = $("armwallUpdateResult");
  const applyBtn = $("applyArmwallUpdateBtn");
  const includePrerelease = Boolean($("updateIncludePrerelease")?.checked);
  const old = button ? button.textContent : "";
  if (button) {
    button.disabled = true;
    button.textContent = "检查中...";
  }
  if (applyBtn) applyBtn.disabled = true;
  if (out) out.innerHTML = '<p class="hint">正在查询 GitHub 最新发布信息...</p>';
  try {
    const info = await request("/api/system/update/check", {
      method: "POST",
      body: { include_prerelease: includePrerelease },
      timeoutMs: 30000,
    });
    armwallUpdateInfo = info;
    renderArmwallUpdateResult(info);
    if (info.update_available) {
      toast(`发现新版本 ${info.tag}`, "success");
    } else {
      toast("当前已是最新版本");
    }
  } catch (error) {
    armwallUpdateInfo = null;
    if (out) {
      out.innerHTML = `<div class="update-summary"><span class="pill red">检查失败</span><span>${escapeHTML(error.message)}</span></div>`;
    }
    toast(error.message, true);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = old;
    }
  }
}

function normalizeVersionTag(value) {
  return String(value || "")
    .trim()
    .replace(/^[vV]/, "");
}

// pollArmwallUpdate follows a background update task until the watchdog (or
// pre-restart worker) writes a terminal state. A running task is never marked
// completed based on /api/state alone because the watchdog has not finished
// verifying all services and stability.
async function pollArmwallUpdate({
  taskID,
  expectedVersion,
  onProgress,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  intervalMs = 1500,
  maxAttempts = 200,
}) {
  const expected = normalizeVersionTag(expectedVersion);
  let lastObservedVersion = "";
  let lastTask = null;
  for (let i = 0; i < maxAttempts; i++) {
    await sleep(intervalMs);
    try {
      const status = await request(
        `/api/system/update/status?id=${encodeURIComponent(taskID)}`,
        { background: true, timeoutMs: 3000 },
      );
      if (status && status.task) {
        lastTask = status.task;
        if (onProgress) onProgress(lastTask);
        if (lastTask.state === "failed" || lastTask.state === "rolled_back") {
          return { outcome: lastTask.state, task: lastTask, lastObservedVersion };
        }
      }
    } catch (_) {
      // Service is restarting.
    }
    try {
      const state = await request("/api/state", {
        background: true,
        timeoutMs: 3000,
      });
      if (state && state.version) {
        lastObservedVersion = state.version;
      }
    } catch (_) {
      // Still restarting.
    }
    if (lastTask && lastTask.state === "completed") {
      if (!lastObservedVersion || normalizeVersionTag(lastObservedVersion) === expected) {
        let warning = "";
        const preActive = (lastTask && lastTask.pre_active_services) || [];
        if (preActive.includes("armwall-sing-box.service")) {
          let svc = "";
          for (let k = 0; k < 10; k++) {
            try {
              svc = String(
                await request("/api/service/status", { background: true, timeoutMs: 3000 }, true),
              ).trim();
            } catch (_) {
              svc = "";
            }
            if (svc !== "activating" && svc !== "") break;
            await sleep(1000);
          }
          if (svc !== "active") {
            warning = `代理服务当前状态为 ${svc || "未知"}，请检查`;
          }
        }
        return {
          outcome: "completed",
          version: lastObservedVersion || lastTask.target_version || expectedVersion,
          warning,
          task: lastTask,
          lastObservedVersion,
        };
      }
    }
  }
  return { outcome: "timeout", task: lastTask, lastObservedVersion };
}

function renderArmwallUpdateOutcome(result, expectedVersion) {
  const out = $("armwallUpdateResult");
  const set = (cls, label, msg) => {
    if (out) {
      out.innerHTML = `<div class="update-summary"><span class="pill ${cls}">${escapeHTML(label)}</span><span>${escapeHTML(msg)}</span></div>`;
    }
  };
  const bundleNote =
    result.task && result.task.rollback_bundle_dir
      ? `（回滚包：${result.task.rollback_bundle_dir}）`
      : "";
  switch (result.outcome) {
    case "completed":
      set(
        result.warning ? "yellow" : "green",
        "更新完成",
        `已重启并运行 ${result.version}（目标 ${expectedVersion}）${result.warning ? "；" + result.warning : ""}`,
      );
      toast(`ArmWall 已升级至 ${result.version}`, result.warning ? true : "success");
      break;
    case "rolled_back":
      set(
        "red",
        "已回滚",
        `${(result.task && (result.task.message || result.task.error)) || "更新失败，已回滚到旧版本"}${
          result.task && result.task.error && result.task.message ? `：${result.task.error}` : ""
        }${bundleNote}`,
      );
      toast("更新失败，已自动回滚到旧版本", true);
      break;
    case "failed": {
      const label = result.task && result.task.stage === "rollback_failed" ? "回滚未完整" : "更新失败";
      const base = (result.task && result.task.message) || "更新失败";
      const detail = result.task && result.task.error ? `：${result.task.error}` : "";
      set("red", label, `${base}${detail}${bundleNote}`);
      toast(`${label}：${base}`, true);
      break;
    }
    default:
      set(
        "red",
        "等待超时",
        `未确认升级到 ${expectedVersion}，最后观察到的版本：${result.lastObservedVersion || "无响应"}，请稍后刷新页面确认`,
      );
      toast("未能确认升级结果，请稍后刷新页面", true);
  }
}

async function waitForArmwallReconnect(expectedVersion, taskID) {
  const result = await pollArmwallUpdate({
    taskID,
    expectedVersion,
    onProgress: (task) => {
      const out = $("armwallUpdateResult");
      if (out && task.state === "running") {
        out.innerHTML = `<div class="update-summary"><span class="pill yellow">${escapeHTML(task.stage || "更新中")}</span><span>${escapeHTML(task.message || "")}</span></div>`;
      }
    },
  });
  if (result.outcome === "completed") {
    await loadState(false);
    armwallUpdateInfo = null;
  }
  renderArmwallUpdateOutcome(result, expectedVersion);
  return result;
}

// A refreshed tab picks up an update task that is still running.
async function resumeArmwallUpdateIfRunning() {
  try {
    const status = await request("/api/system/update/status", {
      background: true,
      timeoutMs: 3000,
    });
    const task = status && status.task;
    if (task && task.state === "running") {
      await waitForArmwallReconnect(task.target_version, task.task_id);
    }
  } catch (_) {
    // No task, or service unreachable.
  }
}

async function applyArmwallUpdate(button) {
  if (!armwallUpdateInfo || !armwallUpdateInfo.update_available || !armwallUpdateInfo.asset_ready) {
    toast("请先检查并确认存在可用的新版本", true);
    return;
  }
  const targetTag = armwallUpdateInfo.tag;
  const includePrerelease = Boolean($("updateIncludePrerelease")?.checked);
  const preWarning = armwallUpdateInfo.prerelease
    ? "注意：目标版本为 Beta / Pre-release 预发布版本。"
    : "";
  const confirmed = await showConfirmModal({
    title: "在线更新 ArmWall",
    message: `确认从 ${armwallUpdateInfo.current_version || "-"} 更新至 ${targetTag}？${preWarning}更新完成后会自动重启 ArmWall 服务。`,
    confirmText: "开始更新",
    danger: false,
  });
  if (!confirmed) return;

  const out = $("armwallUpdateResult");
  const checkBtn = $("checkArmwallUpdateBtn");
  const old = button ? button.textContent : "";
  if (button) {
    button.disabled = true;
    button.textContent = "更新中...";
  }
  if (checkBtn) checkBtn.disabled = true;
  if (out) {
    out.innerHTML = `<div class="update-summary"><span class="pill yellow">正在更新</span><span>正在下载、校验 SHA256 与安装 ${escapeHTML(targetTag)}，请勿关闭页面...</span></div>`;
  }
  try {
    const res = await request("/api/system/update/apply", {
      method: "POST",
      body: { include_prerelease: includePrerelease, tag: targetTag },
      timeoutMs: 60000,
    });
    if (!res || !res.task_id) throw new Error("服务端未返回更新任务");
    if (out) {
      out.innerHTML = `<div class="update-summary"><span class="pill yellow">更新中</span><span>${escapeHTML(res.message || "更新任务已开始")}</span></div>`;
    }
    await waitForArmwallReconnect(res.task?.target_version || targetTag, res.task_id);
  } catch (error) {
    if (out) {
      out.innerHTML = `<div class="update-summary"><span class="pill red">更新失败</span><span>${escapeHTML(error.message)}</span></div>`;
    }
    toast(error.message, true);
  } finally {
    if (checkBtn) checkBtn.disabled = false;
    if (button) {
      button.textContent = old;
      button.disabled = !Boolean(armwallUpdateInfo && armwallUpdateInfo.update_available && armwallUpdateInfo.asset_ready);
    }
  }
}
