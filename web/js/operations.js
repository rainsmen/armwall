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

async function batchTestNodes(method, button) {
  let ids = selectedNodeIDs();
  if (!ids.length) {
    ids = filteredNodes().map((n) => n.id);
  }
  if (!ids.length) {
    throw new Error("没有可测试的节点");
  }
  const old = button.textContent;
  button.disabled = true;
  button.textContent = `测试中 (${ids.length})...`;
  try {
    toast(`正在批量 ${method.toUpperCase()} 测试 ${ids.length} 个节点...`);
    const data = await request("/api/node/batch-test", {
      method: "POST",
      body: { ids, method },
      timeoutMs: 180000,
    });
    if (data && data.results) {
      let okCount = 0;
      for (const [id, res] of Object.entries(data.results)) {
        if (res.error || res.ms < 0) {
          nodeTests.set(id, { error: true, method, message: res.error });
        } else {
          okCount++;
          nodeTests.set(id, { ms: res.ms, method });
        }
      }
      renderNodes();
      toast(`批量 ${method.toUpperCase()} 完成：${okCount}/${ids.length} 成功`);
    }
  } catch (err) {
    toast(`批量测试失败: ${err.message}`, true);
  } finally {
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

function renderFilteredLogs() {
  const out = $("logOut");
  if (!out) return;
  const text = rawLogText || "";
  if (!text.trim()) {
    out.textContent = "暂无日志输出。";
    return;
  }
  const keyword = logSearchQuery.trim().toLowerCase();
  const lines = text.split(/\r?\n/);
  const filtered = lines.filter((line) => {
    if (logLevelFilter !== "all") {
      const level = classifyLogLine(line);
      if (level !== logLevelFilter) return false;
    }
    if (keyword && !line.toLowerCase().includes(keyword)) return false;
    return true;
  });
  if (!filtered.length) {
    out.innerHTML = `<span class="log-line">没有匹配当前筛选条件的日志行。</span>`;
    return;
  }
  out.innerHTML = filtered
    .map((line) => {
      const level = classifyLogLine(line);
      const cls = level === "other" ? "log-line" : `log-line is-${level}`;
      return `<span class="${cls}">${escapeHTML(line || " ")}</span>`;
    })
    .join("\n");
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
