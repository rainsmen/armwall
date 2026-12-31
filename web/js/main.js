// ArmWall web UI: navigation, event bindings and startup.

document.querySelectorAll(".nav-item").forEach((button) =>
  button.addEventListener("click", () => {
    document
      .querySelectorAll(".nav-item")
      .forEach((item) => item.classList.toggle("active", item === button));
    document
      .querySelectorAll(".view")
      .forEach((view) =>
        view.classList.toggle("active", view.id === button.dataset.view),
      );
    if (button.dataset.view === "routing") renderRules();
    if (button.dataset.view === "system") loadBackups();
    if (button.dataset.view === "logs")
      refreshLogs().catch((error) => toast(error.message, true));
  }),
);

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-action]");
  if (button) handleAction(button);
});

$("nodeSearch").addEventListener("input", renderNodes);
$("nodeGroupFilter").addEventListener("change", renderNodes);
$("nodeStatusFilter").addEventListener("change", renderNodes);
$("selectAllNodes").addEventListener("change", (event) => {
  document.querySelectorAll(".node-check").forEach((checkbox) => {
    checkbox.checked = event.target.checked;
    if (checkbox.checked) selectedNodes.add(checkbox.value);
    else selectedNodes.delete(checkbox.value);
  });
  syncSelectAll();
});
$("nodesTable").addEventListener("change", (event) => {
  const checkbox = event.target.closest(".node-check");
  if (!checkbox) return;
  if (checkbox.checked) selectedNodes.add(checkbox.value);
  else selectedNodes.delete(checkbox.value);
  syncSelectAll();
});
$("strategyManager").addEventListener("change", (event) => {
  const select = event.target.closest(".strategy-runtime-select");
  if (!select) return;
  const id = select.closest("[data-strategy-id]").dataset.strategyId;
  pendingStrategySelection.set(id, select.value);
});
$("nodeForm").addEventListener("submit", saveNode);
$("nodeType").addEventListener("change", () => updateNodeFields(true));
$("nodeTransport").addEventListener("input", () => {
  if ($("nodeType").value === "naive") {
    fillNodeDetourOptions($("nodeId").value, "naive", $("nodeTransport").value);
  }
});
$("subscriptionForm").addEventListener("submit", saveSubscription);
$("strategyForm").addEventListener("submit", saveStrategy);
$("strategyMembers").addEventListener("change", () =>
  refreshStrategySelected(),
);
$("aclForm").addEventListener("submit", saveACL);
$("failoverForm").addEventListener("submit", saveFailover);
$("tokenForm").addEventListener("submit", changeToken);
$("dnsMode").addEventListener("change", updateDNSFields);
$("coreUploadFile").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    await uploadCore(file);
  } catch (error) {
    toast(error.message, true);
  } finally {
    event.target.value = "";
  }
});
$("configImportFile").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (!data || typeof data !== "object" || Array.isArray(data) || !Object.keys(data).length) {
      throw new Error("无效的配置文件：必须是 ArmWall 配置 JSON 对象");
    }
    let store = data;
    if ("format" in data || "store" in data) {
      if (data.format !== "armwall-config-v1" || !data.store || typeof data.store !== "object" || Array.isArray(data.store)) {
        throw new Error("不支持的配置导出格式（需为 armwall-config-v1）");
      }
      store = data.store;
    }
    const curNodes = (appState.nodes || []).length;
    const nextNodes = Array.isArray(store.nodes || store.Nodes) ? (store.nodes || store.Nodes).length : 0;
    const curSubs = (appState.subscriptions || []).length;
    const nextSubs = Array.isArray(store.subscriptions || store.Subscriptions) ? (store.subscriptions || store.Subscriptions).length : 0;
    const curStrategies = (appState.strategy_groups || []).length;
    const nextStrategies = Array.isArray(store.strategy_groups || store.StrategyGroups) ? (store.strategy_groups || store.StrategyGroups).length : 0;
    const curACLs = (appState.acl_rules || []).length;
    const nextACLs = Array.isArray(store.acl_rules || store.ACLRules) ? (store.acl_rules || store.ACLRules).length : 0;
    const nextMode = store.mode || store.Mode || appState.mode || "bypass_cn";
    const emptiesNodes = curNodes > 0 && nextNodes === 0;
    const summary = `节点 ${curNodes}→${nextNodes}，订阅 ${curSubs}→${nextSubs}，策略组 ${curStrategies}→${nextStrategies}，ACL ${curACLs}→${nextACLs}，模式 ${nextMode}`;
    if (
      !(await showConfirmModal({
        title: "导入配置",
        message: `${emptiesNodes ? "警告：导入后当前所有节点将被清空！\n" : ""}变更摘要：${summary}。\n确认导入此配置？当前配置会先自动备份。`,
        confirmText: "确认导入",
        danger: emptiesNodes,
      }))
    )
      return;
    const imported = await request("/api/config/import", {
      method: "POST",
      body: data,
    });
    if (imported && Array.isArray(imported.warnings) && imported.warnings.length) {
      toast("配置已导入，但部分项已停用：" + imported.warnings.join("；"), true);
    } else {
      toast("配置已导入");
    }
    await loadState(false);
    await loadBackups();
  } catch (error) {
    toast(error.message, true);
  } finally {
    event.target.value = "";
  }
});

function initRoutingSubtabs() {
  const panes = {
    basic: $("routingPaneBasic"),
    strategy: $("routingPaneStrategy"),
    acl: $("routingPaneAcl"),
    rules: $("routingPaneRules"),
  };
  document.querySelectorAll("[data-routing-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.routingTab;
      document.querySelectorAll("[data-routing-tab]").forEach((item) => {
        const active = item === btn;
        item.classList.toggle("active", active);
        item.setAttribute("aria-selected", String(active));
      });
      Object.entries(panes).forEach(([key, pane]) => {
        if (pane) pane.hidden = key !== target;
      });
    });
  });
}

initTheme();
initDrawers();
initRowMenu();
initRoutingSubtabs();
initLogControls();
initArmwallUpdateControls();
resumeArmwallUpdateIfRunning();
renderSites();
initActiveNodePicker();
initFailoverBackupPicker();
initNodeDetourPicker();
initNodeDrag();
loadState();
startAutoRefresh();
