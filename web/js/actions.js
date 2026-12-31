// ArmWall web UI: dispatch for [data-action] buttons.

// Actions that already manage their own button state (or are instant and
// harmless to repeat) are not locked by handleAction.
const unlockedActions = new Set([
  "test-node",
  "batch-test",
  "test-site",
  "run-diagnostics",
  "sort-nodes-delay",
  "select-core",
  "add-failover-backup",
  "move-failover-backup",
  "remove-failover-backup",
  "cycle-theme",
  "toggle-failover-config",
  "node-more-menu",
  "copy-logs",
  "clear-node-selection",
  "check-armwall-update",
  "apply-armwall-update",
]);

async function moveNodeOrder(id, direction) {
  if (nodeSortMode) {
    throw new Error("按延迟显示时不能调整顺序，请先恢复保存的顺序");
  }
  const visibleIDs = filteredNodes().map((node) => node.id);
  const visibleFrom = visibleIDs.indexOf(id);
  const visibleTo = visibleFrom + Number(direction);
  if (visibleFrom < 0 || visibleTo < 0 || visibleTo >= visibleIDs.length) {
    return;
  }
  const ids = appState.nodes.map((node) => node.id);
  const from = ids.indexOf(id);
  const to = ids.indexOf(visibleIDs[visibleTo]);
  if (from < 0 || to < 0 || to >= ids.length) return;
  [ids[from], ids[to]] = [ids[to], ids[from]];
  await saveNodeOrder(ids);
}

async function copyNodeByID(id) {
  await request("/api/node/copy", { method: "POST", body: { id } });
  toast("节点副本已创建", "success");
  await loadState(false);
}

async function deleteNodeByID(id) {
  const node = nodeByID(id);
  const confirmed = await showConfirmModal({
    title: "删除节点",
    message: `确认删除节点「${node?.name || id}」？`,
    confirmText: "删除",
  });
  if (!confirmed) return;
  await request("/api/node/delete", { method: "POST", body: { id } });
  selectedNodes.delete(id);
  toast("节点已删除", "success");
  await loadState(false);
}

function findNodeDelayCell(id) {
  return document.querySelector(`tr[data-node-id="${CSS.escape(id)}"]`);
}

async function handleAction(button) {
  const { action, id, method, direction, tag, name, core } = button.dataset;
  // Ignore repeated clicks while the same control is still working (F5).
  if (button.dataset.busy === "1") return;
  const lock = !unlockedActions.has(action);
  const oldLabel = button.textContent;
  if (lock) {
    button.dataset.busy = "1";
    if ("disabled" in button) button.disabled = true;
    button.classList.add("is-loading");
  }
  try {
    if (action === "cycle-theme") cycleTheme();
    else if (action === "toggle-failover-config") {
      const wrap = $("failoverFormWrap");
      if (wrap) {
        const nextHidden = !wrap.hidden;
        wrap.hidden = nextHidden;
        button.textContent = nextHidden ? "展开配置" : "收起配置";
        button.setAttribute("aria-expanded", String(!nextHidden));
      }
    } else if (action === "new-node") openNodeEditor();
    else if (action === "close-node") closeNodeEditor();
    else if (action === "import-links") {
      closeDrawer($("nodeEditor"));
      openDrawer($("linkImporter"));
    } else if (action === "close-import") closeDrawer($("linkImporter"));
    else if (action === "submit-import") {
      const links = $("shareLinks").value.trim();
      if (!links) throw new Error("请输入分享链接");
      const result = await request("/api/node/import", { method: "POST", body: { links } });
      $("shareLinks").value = "";
      closeDrawer($("linkImporter"));
      const ignored = Number(result?.ignored_insecure) || 0;
      toast(
        ignored > 0
          ? `节点已导入；${ignored} 个 NaiveProxy 节点不支持跳过证书验证，已忽略该设置`
          : "节点已导入",
      );
      await loadState(false);
    } else if (action === "edit-node") openNodeEditor(nodeByID(id));
    else if (action === "copy-node") await copyNodeByID(id);
    else if (action === "node-more-menu") {
      const node = nodeByID(id);
      if (!node) return;
      const sorted = Boolean(nodeSortMode);
      const runMenuTask = (fn) => {
        Promise.resolve(fn()).catch((err) => toast(err.message, true));
      };
      const items = [
        {
          label: "Ping 测速",
          onClick: () => runMenuTask(() => testNode(id, "ping")),
        },
        {
          label: "TCP 测速",
          onClick: () => runMenuTask(() => testNode(id, "tcp")),
        },
        {
          label: "复制节点",
          onClick: () => runMenuTask(() => copyNodeByID(id)),
        },
      ];
      if (!sorted) {
        items.push(
          {
            label: "上移一位",
            onClick: () => runMenuTask(() => moveNodeOrder(id, -1)),
          },
          {
            label: "下移一位",
            onClick: () => runMenuTask(() => moveNodeOrder(id, 1)),
          },
        );
      }
      items.push({
        label: "删除节点",
        danger: true,
        onClick: () => runMenuTask(() => deleteNodeByID(id)),
      });
      openRowMenu(button, items);
    } else if (action === "toggle-node") {
      const node = nodeByID(id);
      await request("/api/node/toggle", {
        method: "POST",
        body: { id, enabled: !node.enabled },
      });
      toast(node.enabled ? "节点已停用" : "节点已启用");
      await loadState(false);
    } else if (action === "delete-node") await deleteNodeByID(id);
    else if (action === "test-node") await testNode(id, method, button);
    else if (action === "batch-test") {
      // Allow clicking again while running to cancel the chunked batch test.
      await batchTestNodes(method || "tcp", button);
    }
    else if (action === "sort-nodes-delay") sortNodesByDelay();
    else if (action === "move-node") await moveNodeOrder(id, direction);
    else if (action === "clear-node-selection") {
      selectedNodes.clear();
      document.querySelectorAll(".node-check").forEach((box) => {
        box.checked = false;
      });
      syncSelectAll();
    } else if (action === "batch-enable" || action === "batch-disable") {
      const ids = selectedNodeIDs();
      if (!ids.length) throw new Error("请先选择节点");
      await request("/api/node/batch-toggle", {
        method: "POST",
        body: { ids, enabled: action === "batch-enable" },
      });
      toast(action === "batch-enable" ? "选中节点已启用" : "选中节点已停用");
      await loadState(false);
    } else if (action === "batch-delete") {
      const ids = selectedNodeIDs();
      if (!ids.length) throw new Error("请先选择节点");
      if (
        !(await showConfirmModal({
          title: "批量删除节点",
          message: `确认删除选中的 ${ids.length} 个节点？`,
          confirmText: "删除",
        }))
      )
        return;
      await request("/api/node/batch-delete", {
        method: "POST",
        body: { ids },
      });
      ids.forEach((nodeID) => selectedNodes.delete(nodeID));
      toast("选中节点已删除");
      await loadState(false);
    } else if (action === "new-subscription") openSubscriptionEditor();
    else if (action === "close-subscription") closeSubscriptionEditor();
    else if (action === "edit-subscription")
      openSubscriptionEditor(
        appState.subscriptions.find((sub) => sub.id === id),
      );
    else if (action === "toggle-subscription") {
      const sub = appState.subscriptions.find((item) => item.id === id);
      await request("/api/subscription/toggle", {
        method: "POST",
        body: { id, enabled: !sub.enabled },
      });
      toast(sub.enabled ? "订阅自动更新已停用" : "订阅自动更新已启用");
      await loadState(false);
    } else if (action === "update-subscription") {
      button.textContent = "更新中...";
      toast("正在更新订阅，最长约 3 分钟...");
      await request("/api/subscription/update-one", {
        method: "POST",
        body: { id },
        timeoutMs: 180000,
      });
      toast("订阅已更新");
      await loadState(false);
    } else if (action === "update-all-subscriptions") {
      button.textContent = "更新中...";
      toast("正在更新全部订阅，最长约 3 分钟...");
      const res = await request("/api/subscription/update", { method: "POST", timeoutMs: 180000 });
      if (res?.partial || (res?.summary && res.summary.committed && res.summary.failed > 0)) {
        await loadState(false);
        const failedItems = (res.summary?.items || []).filter((item) => !item.ok);
        const detail = failedItems.map((item) => `${item.name}: ${item.error}`).join("；");
        toast(`部分订阅已更新（${res.summary.succeeded}/${res.summary.total} 成功）`, true);
        if (
          failedItems.length &&
          (await showConfirmModal({
            title: "部分订阅更新失败",
            message: `已提交 ${res.summary.succeeded} 个成功订阅，以下 ${failedItems.length} 个失败：\n${detail}\n\n是否立即重试失败的订阅？`,
            confirmText: "重试失败项",
            danger: false,
          }))
        ) {
          let retriedOk = 0;
          const retryErrs = [];
          for (const item of failedItems) {
            try {
              await request("/api/subscription/update-one", {
                method: "POST",
                body: { id: item.id },
                timeoutMs: 180000,
              });
              retriedOk++;
            } catch (retryErr) {
              retryErrs.push(`${item.name}: ${retryErr.message}`);
            }
          }
          await loadState(false);
          if (retryErrs.length) {
            toast(`重试完成：${retriedOk}/${failedItems.length} 成功；失败：${retryErrs.join("；")}`, true);
          } else {
            toast(`失败订阅已全部重试成功 (${retriedOk})`);
          }
        }
      } else {
        toast("全部订阅已更新");
        await loadState(false);
      }
    } else if (action === "delete-subscription") {
      if (
        !(await showConfirmModal({
          title: "删除订阅",
          message: "删除订阅会同时删除其节点，确认继续？",
          confirmText: "删除",
        }))
      )
        return;
      await request("/api/subscription/delete", {
        method: "POST",
        body: { id },
      });
      toast("订阅及其节点已删除");
      await loadState(false);
    } else if (action === "new-strategy") openStrategyEditor();
    else if (action === "close-strategy") closeStrategyEditor();
    else if (action === "edit-strategy")
      openStrategyEditor(
        (appState.strategy_groups || []).find((group) => group.id === id),
      );
    else if (action === "delete-strategy") {
      if (
        !(await showConfirmModal({
          title: "删除策略组",
          message: "确认删除此策略组？",
          confirmText: "删除",
        }))
      )
        return;
      await request("/api/strategy/delete", { method: "POST", body: { id } });
      toast("策略组已删除");
      await loadState(false);
    } else if (action === "test-strategy") {
      const data = await request("/api/strategy/test", {
        method: "POST",
        body: { id },
      });
      const current = strategyRuntime.get(id) || { id, available: true };
      current.available = true;
      current.delay_ms = delayValue(data) || 0;
      strategyRuntime.set(id, current);
      renderStrategies();
      toast(`策略组延迟：${current.delay_ms}ms`);
    } else if (action === "select-strategy-member") {
      const row = button.closest("[data-strategy-id]");
      const nodeID = row.querySelector(".strategy-runtime-select").value;
      await request("/api/strategy/select", {
        method: "POST",
        body: { id, nodeID },
      });
      pendingStrategySelection.delete(id);
      toast("策略组成员已切换");
      await loadState(false);
    } else if (action === "new-acl") openACLEditor();
    else if (action === "close-acl") closeACLEditor();
    else if (action === "edit-acl")
      openACLEditor((appState.acl_rules || []).find((rule) => rule.id === id));
    else if (action === "toggle-acl") {
      const rule = (appState.acl_rules || []).find((item) => item.id === id);
      await request("/api/acl/toggle", {
        method: "POST",
        body: { id, enabled: !rule.enabled },
      });
      toast(rule.enabled ? "ACL 已停用" : "ACL 已启用");
      await loadState(false);
    } else if (action === "delete-acl") {
      if (
        !(await showConfirmModal({
          title: "删除 ACL 规则",
          message: "确认删除此 ACL 规则？",
          confirmText: "删除",
        }))
      )
        return;
      await request("/api/acl/delete", { method: "POST", body: { id } });
      toast("ACL 已删除");
      await loadState(false);
    } else if (action === "select-node") {
      const nextID = $("activeNode").value;
      const fo = appState.failover;
      let confirmDisableFailover = false;
      if (fo && fo.enabled) {
        const enabledSet = new Set(
          (appState.nodes || []).filter((n) => n.enabled).map((n) => n.id),
        );
        const remaining = [...new Set(fo.backup_node_ids || [])].filter(
          (bid) => bid && bid !== nextID && enabledSet.has(bid),
        );
        if (remaining.length === 0) {
          if (
            !(await showConfirmModal({
              title: "切换节点将关闭故障转移",
              message: "切换到该节点后，故障转移列表将没有剩余可用备用节点，系统会自动关闭故障转移。确认继续？",
              confirmText: "确认切换并关闭故障转移",
              danger: true,
            }))
          )
            return;
          confirmDisableFailover = true;
        }
      }
      const nextState = await request("/api/node/select", {
        method: "POST",
        body: { id: nextID, confirm_disable_failover: confirmDisableFailover },
      });
      activeNodeDraftID = "";
      if (fo?.enabled && nextState?.failover && !nextState.failover.enabled) {
        toast("运行节点已切换，故障转移已自动关闭", true);
      } else {
        toast("运行节点已切换");
      }
      await loadState(false);
    } else if (action === "add-failover-backup") {
      const idToAdd = $("failoverBackupAdd").value;
      if (!idToAdd) throw new Error("没有可添加的备用节点");
      if (!failoverDraftBackups.includes(idToAdd)) {
        failoverDraftBackups.push(idToAdd);
        renderFailoverBackupList();
      }
    } else if (action === "move-failover-backup") {
      const from = failoverDraftBackups.indexOf(id);
      const to = from + Number(direction);
      if (from < 0 || to < 0 || to >= failoverDraftBackups.length) return;
      [failoverDraftBackups[from], failoverDraftBackups[to]] = [
        failoverDraftBackups[to],
        failoverDraftBackups[from],
      ];
      renderFailoverBackupList();
    } else if (action === "remove-failover-backup") {
      failoverDraftBackups = failoverDraftBackups.filter((item) => item !== id);
      renderFailoverBackupList();
    } else if (action === "failover-check") {
      button.textContent = "探测中...";
      failoverRuntime = await request("/api/failover/check", {
        method: "POST",
      });
      renderFailoverStatus();
      toast("故障转移探测已完成");
    } else if (action === "failover-failback") {
      failoverRuntime = await request("/api/failover/failback", {
        method: "POST",
      });
      renderFailoverStatus();
      toast("已切回原主节点");
    } else if (action === "save-naive-engine") {
      await request("/api/settings", {
        method: "POST",
        body: { preferExternalNaive: Boolean($("preferExternalNaive")?.checked) },
      });
      toast("NaiveProxy 出站引擎设置已应用");
      await loadState(false);
    } else if (action === "save-port") {
      await request("/api/settings", {
        method: "POST",
        body: { proxyPort: Number($("proxyPort").value) },
      });
      toast("代理端口已应用");
      await loadState(false);
    } else if (action === "test-site")
      await testSite(button.dataset.site, button.closest(".site-card"));
    else if (action === "test-all-sites") await testAllSites();
    else if (action === "restart-service" || action === "start-service")
      await service("start");
    else if (action === "stop-service") {
      if (
        !(await showConfirmModal({
          title: "停止代理服务",
          message:
            "确认停止代理服务？使用本机代理的设备（含经路由器转发的整个局域网）将无法访问境外网站，直到再次点击「启动」。",
          confirmText: "确认停止",
        }))
      )
        return;
      await service("stop");
    }
    else if (action === "save-routing") {
      await request("/api/routing", {
        method: "POST",
        body: {
          mode: $("routeMode").value,
          tcpOutbound: $("tcpOutbound").value,
          udpOutbound: $("udpOutbound").value,
          dns: dnsPayload(),
          forceProxyDomains: $("forceProxyDomains")
            .value.split("\n")
            .map((line) => line.trim())
            .filter(Boolean),
        },
      });
      toast("分流、DNS 与出站策略已保存");
      await loadState(false);
    } else if (action === "gateway-enable") {
      const lan = $("lanIf").value.trim();
      const wan = $("wanIf").value.trim();
      if (
        !(await showConfirmModal({
          title: "启用透明网关",
          message: `确认启用透明网关？LAN：${lan || "自动检测"}，WAN：${wan || "自动检测"}。本机会接管来自 LAN 接口的流量，接口填错可能导致局域网断网。`,
          confirmText: "确认启用",
          danger: false,
        }))
      )
        return;
      $("gatewayOut").textContent = await request(
        "/api/gateway/enable",
        {
          method: "POST",
          body: { lan, wan },
        },
        true,
      );
    } else if (action === "gateway-status") {
      $("gatewayOut").textContent = await request(
        "/api/gateway/status",
        {},
        true,
      );
    } else if (action === "gateway-disable") {
      if (
        !(await showConfirmModal({
          title: "关闭透明网关",
          message: "确认关闭透明网关？把本机设为网关或 DNS 的设备将失去代理，直到重新启用。",
          confirmText: "确认关闭",
        }))
      )
        return;
      $("gatewayOut").textContent = await request(
        "/api/gateway/disable",
        { method: "POST" },
        true,
      );
    } else if (action === "save-rule") {
      const row = button.closest(".rule-row");
      const adBlock = row.querySelector(".rule-ad-block");
      await request("/api/rules/settings", {
        method: "POST",
        body: {
          tag,
          backup: row.querySelector(".rule-backup").value.trim(),
          hours: Number(row.querySelector(".rule-hours").value),
          autoUpdate: row.querySelector(".rule-auto-update").checked,
          ...(adBlock ? { adBlockEnabled: adBlock.checked } : {}),
        },
      });
      toast("规则设置已保存");
      await renderRules();
    } else if (action === "update-rule") {
      button.textContent = "更新中...";
      await request("/api/rules/update", { method: "POST", body: { tag }, timeoutMs: 180000 });
      toast("规则已更新");
      await renderRules();
    } else if (action === "select-core") selectCore(core);
    else if (action === "core-version") {
      $("coreVersion").textContent = (
        await request(
          "/api/core/update",
          { method: "POST", body: { core: selectedCore, action: "version" } },
          true,
        )
      ).trim();
    } else if (action === "core-latest") {
      button.textContent = "更新中...";
      $("coreVersion").textContent = "正在下载并校验，最长约 3 分钟...";
      $("coreVersion").textContent = (
        await request(
          "/api/core/update",
          { method: "POST", body: { core: selectedCore, action: "latest" }, timeoutMs: 180000 },
          true,
        )
      ).trim();
      toast(`${selectedCore} 已更新`);
      if (selectedCore === "sing-box") await loadState(false);
    } else if (action === "core-upload") {
      $("coreUploadFile").click();
    } else if (action === "export-config") {
      const data = await request("/api/config/export", {}, true);
      downloadText(data, "armwall-config.json");
    } else if (action === "import-config") {
      $("configImportFile").click();
    } else if (action === "create-backup") {
      await request("/api/backups/create", { method: "POST" });
      toast("配置备份已创建");
      await loadBackups();
    } else if (action === "download-backup") {
      const data = await request(
        `/api/backups/download?name=${encodeURIComponent(name)}`,
        {},
        true,
      );
      downloadText(data, name);
    } else if (action === "restore-backup") {
      if (
        !(await showConfirmModal({
          title: "恢复备份",
          message: `确认恢复备份 ${name}？当前配置会先自动备份。`,
          confirmText: "恢复",
          danger: false,
        }))
      )
        return;
      const restored = await request("/api/backups/restore", {
        method: "POST",
        body: { name },
      });
      if (restored && Array.isArray(restored.warnings) && restored.warnings.length) {
        toast("配置已恢复，但部分项已停用：" + restored.warnings.join("；"), true);
      } else {
        toast("配置已恢复");
      }
      await loadState(false);
      await loadBackups();
    } else if (action === "delete-backup") {
      if (
        !(await showConfirmModal({
          title: "删除备份",
          message: `确认删除备份 ${name}？`,
          confirmText: "删除",
        }))
      )
        return;
      await request("/api/backups/delete", {
        method: "POST",
        body: { name },
      });
      toast("备份已删除");
      await loadBackups();
    } else if (action === "refresh-logs") await refreshLogs();
    else if (action === "copy-logs") await copyLogs();
    else if (action === "run-diagnostics") await runDiagnostics(button);
    else if (action === "save-log-level") {
      await request("/api/log/level", {
        method: "POST",
        body: { level: $("logLevel").value },
      });
      toast("日志级别已应用");
    } else if (action === "clear-logs") {
      if (
        !(await showConfirmModal({
          title: "清空日志",
          message: "确认永久清空运行日志？",
          confirmText: "清空",
        }))
      )
        return;
      await request("/api/log/clear", { method: "POST" });
      rawLogText = "";
      renderFilteredLogs();
      toast("日志已清空");
    } else if (action === "export-logs") {
      const data = await request("/api/logs?download=1", {}, true);
      downloadText(data, "armwall.log", "text/plain;charset=utf-8");
    } else if (action === "reset-token") {
      setToken("");
      markUnauthorized();
      toast("本地 Token 已清除，下次操作时会要求重新输入");
    } else if (action === "check-armwall-update") await checkArmwallUpdate(button);
    else if (action === "apply-armwall-update") await applyArmwallUpdate(button);
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (lock) {
      delete button.dataset.busy;
      if ("disabled" in button) button.disabled = false;
      button.classList.remove("is-loading");
      if (button.textContent !== oldLabel) button.textContent = oldLabel;
    }
  }
}
