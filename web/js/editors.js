// ArmWall web UI: node, subscription, strategy and ACL editors.

// selectedNodeIDs returns selected nodes that the current filter shows, so a
// batch action never touches a node the user cannot see.
function selectedNodeIDs() {
  return filteredNodes()
    .map((node) => node.id)
    .filter((id) => selectedNodes.has(id));
}

function nodeByID(id) {
  return appState.nodes.find((node) => node.id === id);
}

function nodeCannotRelayUDPSelf(node) {
  return (
    node.type === "naive" ||
    node.type === "http" ||
    node.type === "ssh" ||
    (node.type === "socks" && Boolean(node.disable_udp))
  );
}

function outboundCannotRelayUDP(id, visited = new Set()) {
  if (!id || visited.has(id)) return false;
  visited.add(id);
  const node = nodeByID(id);
  if (node) {
    if (!node.enabled) return false;
    if (nodeCannotRelayUDPSelf(node)) return true;
    return node.detour ? outboundCannotRelayUDP(node.detour, visited) : false;
  }
  const group = (appState.strategy_groups || []).find((item) => item.id === id);
  if (group) {
    const members = (group.node_ids || []).filter((mid) => nodeByID(mid)?.enabled);
    if (!members.length) return false;
    return members.every((mid) => outboundCannotRelayUDP(mid, new Set(visited)));
  }
  return false;
}

let nodeDetourPicker = null;

function initNodeDetourPicker() {
  if (!$("nodeDetourPicker")) return;
  nodeDetourPicker = createSearchPicker({
    rootEl: $("nodeDetourPicker"),
    triggerEl: $("nodeDetourTrigger"),
    menuEl: $("nodeDetourMenu"),
    searchEl: $("nodeDetourSearch"),
    listEl: $("nodeDetourList"),
    emptyEl: $("nodeDetourEmpty"),
    valueInputEl: $("nodeDetour"),
    placeholder: "直连（不使用前置）",
    emptyText: "没有可选前置节点",
    searchPlaceholder: "搜索前置节点名称或协议...",
  });
}

function fillNodeDetourOptions(currentId, protocol, transport, selected) {
  const input = $("nodeDetour");
  const current = selected !== undefined ? selected : input ? input.value : "";
  const needsUDP =
    protocol === "hysteria2" ||
    protocol === "tuic" ||
    (protocol === "naive" && String(transport || "").trim().toLowerCase() === "quic");
  const options = [{ value: "", label: "直连（不使用前置）", sublabel: "直接连接目标节点", badge: "直连" }];
  for (const group of appState.strategy_groups || []) {
    if (needsUDP && outboundCannotRelayUDP(group.id)) continue;
    options.push({
      value: group.id,
      label: `策略：${group.name}`,
      sublabel: `${group.type || "selector"} 策略组`,
      badge: "策略",
    });
  }
  for (const node of (appState.nodes || []).filter((item) => item.enabled && item.id !== currentId)) {
    if (needsUDP && outboundCannotRelayUDP(node.id)) continue;
    options.push({
      value: node.id,
      label: `${node.name || "未命名"} [${node.type}]`,
      sublabel: `${node.group || "未分组"}${node.server ? ` · ${node.server}:${node.port || "-"}` : ""}`,
      badge: "节点",
      searchText: `${node.name || ""} ${node.group || ""} ${node.type || ""} ${node.server || ""}`,
    });
  }
  if (current && !options.some((item) => item.value === current)) {
    const existing = nodeByID(current);
    const label = existing ? `${existing.name || existing.id}（当前）` : current;
    options.push({ value: current, label, badge: "当前" });
  }
  if (nodeDetourPicker) {
    nodeDetourPicker.setOptions(options, current);
  } else if (input) {
    input.value = current;
  }
}

function updateNodeFields(fromUserChange = false) {
  const protocol = $("nodeType").value;
  document.querySelectorAll("#nodeForm [data-protocols]").forEach((field) => {
    field.hidden = !field.dataset.protocols.split(/\s+/).includes(protocol);
  });
  // NaiveProxy always verifies the server certificate, so the flag is shown
  // but locked off instead of being silently ignored.
  const insecure = $("nodeInsecure");
  insecure.disabled = protocol === "naive";
  if (insecure.disabled) insecure.checked = false;
  if (fromUserChange && !$("nodeId").value) {
    $("nodeTLS").checked = !["socks", "http", "snell", "ssh"].includes(protocol);
  }
  fillNodeDetourOptions(
    $("nodeId").value,
    protocol,
    $("nodeTransport").value,
    fromUserChange ? $("nodeDetour").value : undefined,
  );
}

async function openNodeEditor(node = null) {
  closeDrawer($("linkImporter"));
  openDrawer($("nodeEditor"));
  $("nodeEditorTitle").textContent = node ? "编辑节点" : "添加节点";
  $("nodeId").value = node?.id || "";
  $("nodeName").value = node?.name || "";
  $("nodeType").value = node?.type || "vless";
  $("nodeGroup").value = node?.group || (node ? "" : "手动节点");
  $("nodeServer").value = node?.server || "";
  $("nodePort").value = node?.port || 443;
  $("nodeUsername").value = node?.username || "";
  $("nodeUUID").value = node?.uuid || "";
  $("nodePassword").value = node?.password || "";
  $("nodeSNI").value = node?.server_name || "";
  $("nodeHost").value = node?.host || "";
  $("nodePath").value = node?.path || "";
  $("nodeServiceName").value = node?.service_name || "";
  $("nodeTransport").value = node?.transport || "";
  $("nodeALPN").value = node?.alpn || "";
  $("nodeFlow").value = node?.flow || "";
  $("nodeMethod").value = node?.method || "";
  $("nodeSecurity").value = node?.security || "auto";
  $("nodeAlterID").value = node?.alter_id || 0;
  $("nodePlugin").value = node?.plugin || "";
  $("nodePluginOpts").value = node?.plugin_opts || "";
  $("nodeRealityPublicKey").value = node?.reality_public_key || "";
  $("nodeRealityShortID").value = node?.reality_short_id || "";
  $("nodeObfs").value = node?.obfs || "";
  $("nodeObfsPassword").value = node?.obfs_password || "";
  $("nodeUpMbps").value = node?.up_mbps || 0;
  $("nodeDownMbps").value = node?.down_mbps || 0;
  $("nodeFingerprint").value = node?.fingerprint || "";
  $("nodeTLS").checked = node ? Boolean(node.tls) : true;
  $("nodeInsecure").checked = Boolean(node?.insecure);
  $("nodeDisableUDP").checked = Boolean(node?.disable_udp);
  $("nodeHTTPVersion").value = String(node?.http_version || 1);
  $("nodeSnellVersion").value = String(node?.snell_version || 4);
  $("nodeSnellMode").value = node?.snell_mode || "";
  $("nodeCongestionControl").value = node?.congestion_control || "";
  $("nodeUDPRelayMode").value = node?.udp_relay_mode || "";
  $("nodeZeroRTTHandshake").checked = Boolean(node?.zero_rtt_handshake);
  $("nodePrivateKey").value = node?.private_key || "";
  $("nodePrivateKeyPassphrase").value = node?.private_key_passphrase || "";
  $("nodeHostKey").value = node?.host_key || "";
  $("nodeEnabled").checked = node ? Boolean(node.enabled) : true;
  updateNodeFields(false);
  fillNodeDetourOptions(
    node?.id || "",
    $("nodeType").value,
    $("nodeTransport").value,
    node?.detour || "",
  );

  if (
    node &&
    (node.password === "******" ||
      node.uuid === "******" ||
      node.obfs_password === "******" ||
      node.private_key === "******" ||
      node.private_key_passphrase === "******")
  ) {
    try {
      const real = await request(`/api/node/get?id=${encodeURIComponent(node.id)}`);
      if (real && $("nodeId").value === node.id) {
        // Fill only fields that still show the mask, so a value the user
        // typed while the request was in flight is kept (F6).
        const fill = (id, value) => {
          if (value && $(id).value === "******") $(id).value = value;
        };
        fill("nodePassword", real.password);
        fill("nodeUUID", real.uuid);
        fill("nodeObfsPassword", real.obfs_password);
        fill("nodePrivateKey", real.private_key);
        fill("nodePrivateKeyPassphrase", real.private_key_passphrase);
      }
    } catch (_) {}
  }
}

function closeNodeEditor() {
  closeDrawer($("nodeEditor"));
  $("nodeForm").reset();
}

function nodePayload() {
  return {
    id: $("nodeId").value,
    name: $("nodeName").value.trim(),
    type: $("nodeType").value,
    group: $("nodeGroup").value.trim(),
    server: $("nodeServer").value.trim(),
    port: Number($("nodePort").value),
    username: $("nodeUsername").value,
    uuid: $("nodeUUID").value,
    password: $("nodePassword").value,
    server_name: $("nodeSNI").value.trim(),
    host: $("nodeHost").value.trim(),
    path: $("nodePath").value,
    service_name: $("nodeServiceName").value.trim(),
    transport: $("nodeTransport").value.trim(),
    alpn: $("nodeALPN").value.trim(),
    flow: $("nodeFlow").value.trim(),
    method: $("nodeMethod").value.trim(),
    security: $("nodeSecurity").value.trim(),
    alter_id: Number($("nodeAlterID").value) || 0,
    plugin: $("nodePlugin").value.trim(),
    plugin_opts: $("nodePluginOpts").value.trim(),
    reality_public_key: $("nodeRealityPublicKey").value.trim(),
    reality_short_id: $("nodeRealityShortID").value.trim(),
    obfs: $("nodeObfs").value.trim(),
    obfs_password: $("nodeObfsPassword").value,
    up_mbps: Number($("nodeUpMbps").value) || 0,
    down_mbps: Number($("nodeDownMbps").value) || 0,
    fingerprint: $("nodeFingerprint").value.trim(),
    tls: $("nodeTLS").checked,
    insecure: $("nodeInsecure").checked && !$("nodeInsecure").disabled,
    detour: $("nodeDetour").value,
    disable_udp: $("nodeDisableUDP").checked,
    http_version: Number($("nodeHTTPVersion").value) || 0,
    snell_version: Number($("nodeSnellVersion").value) || 0,
    snell_mode: $("nodeSnellMode").value.trim(),
    congestion_control: $("nodeCongestionControl").value,
    udp_relay_mode: $("nodeUDPRelayMode").value,
    zero_rtt_handshake: $("nodeZeroRTTHandshake").checked,
    private_key: $("nodePrivateKey").value,
    private_key_passphrase: $("nodePrivateKeyPassphrase").value,
    host_key: $("nodeHostKey").value,
    enabled: $("nodeEnabled").checked,
  };
}

function saveNode(event) {
  return guardForm(event, () => saveNodeSubmit());
}

async function saveNodeSubmit() {
  const payload = nodePayload();
  const updating = Boolean(payload.id);
  if (!updating) delete payload.id;
  try {
    await request(updating ? "/api/node/update" : "/api/node", {
      method: "POST",
      body: payload,
    });
    toast(updating ? "节点已更新" : "节点已添加");
    closeNodeEditor();
    await loadState(false);
  } catch (error) {
    toast(error.message, true);
  }
}

function openSubscriptionEditor(sub = null) {
  openDrawer($("subscriptionEditor"));
  $("subscriptionEditorTitle").textContent = sub ? "编辑订阅" : "添加订阅";
  $("subscriptionId").value = sub?.id || "";
  $("subscriptionName").value = sub?.name || "";
  $("subscriptionURL").value = sub?.url || "";
  $("subscriptionHours").value = sub?.update_hours || 6;
  $("subscriptionEnabled").checked = sub ? Boolean(sub.enabled) : true;
}

function closeSubscriptionEditor() {
  closeDrawer($("subscriptionEditor"));
  $("subscriptionForm").reset();
}

function saveSubscription(event) {
  return guardForm(event, () => saveSubscriptionSubmit());
}

async function saveSubscriptionSubmit() {
  const id = $("subscriptionId").value;
  const existing = appState.subscriptions.find((sub) => sub.id === id);
  const payload = {
    id: id || undefined,
    name: $("subscriptionName").value.trim(),
    url: $("subscriptionURL").value.trim(),
    update_hours: Number($("subscriptionHours").value) || 6,
    enabled: $("subscriptionEnabled").checked,
  };
  if (id && existing?.last_updated) {
    payload.last_updated = existing.last_updated;
  }
  try {
    await request(id ? "/api/subscription/edit" : "/api/subscription", {
      method: "POST",
      body: payload,
    });
    toast(id ? "订阅已保存" : "订阅已添加并导入");
    closeSubscriptionEditor();
    await loadState(false);
  } catch (error) {
    toast(error.message, true);
  }
}

function refreshStrategySelected(preferred = "") {
  const checked = [...document.querySelectorAll(".strategy-member:checked")];
  const select = $("strategySelected");
  const current = preferred || select.value;
  select.innerHTML = checked
    .map(
      (input) =>
        `<option value="${escapeHTML(input.value)}">${escapeHTML(input.dataset.name)}</option>`,
    )
    .join("");
  if (checked.some((input) => input.value === current)) select.value = current;
}

function openStrategyEditor(group = null) {
  openDrawer($("strategyEditor"));
  $("strategyEditorTitle").textContent = group ? "编辑策略组" : "新建策略组";
  $("strategyId").value = group?.id || "";
  $("strategyName").value = group?.name || "";
  $("strategyType").value = group?.type || "selector";
  $("strategyURL").value =
    group?.test_url || "https://www.gstatic.com/generate_204";
  $("strategyInterval").value = group?.interval_sec || 180;
  $("strategyTolerance").value = group?.tolerance_ms ?? 50;
  const selected = new Set(group?.node_ids || []);
  $("strategyMembers").innerHTML = appState.nodes
    .filter((node) => node.enabled)
    .map(
      (node) =>
        `<label class="member-option"><input class="strategy-member" type="checkbox" value="${escapeHTML(node.id)}" data-name="${escapeHTML(node.name || "未命名")}" ${selected.has(node.id) ? "checked" : ""}><span>${escapeHTML(node.name || "未命名")} <span class="muted">[${escapeHTML(node.type)}]</span></span></label>`,
    )
    .join("");
  refreshStrategySelected(group?.selected || "");
}

function closeStrategyEditor() {
  closeDrawer($("strategyEditor"));
  $("strategyForm").reset();
}

function saveStrategy(event) {
  return guardForm(event, () => saveStrategySubmit());
}

async function saveStrategySubmit() {
  const nodeIDs = [
    ...document.querySelectorAll(".strategy-member:checked"),
  ].map((input) => input.value);
  const payload = {
    id: $("strategyId").value,
    name: $("strategyName").value.trim(),
    type: $("strategyType").value,
    node_ids: nodeIDs,
    selected: $("strategySelected").value,
    test_url: $("strategyURL").value.trim(),
    interval_sec: Number($("strategyInterval").value),
    tolerance_ms: Number($("strategyTolerance").value),
  };
  if (!payload.id) delete payload.id;
  try {
    await request("/api/strategy", { method: "POST", body: payload });
    toast("策略组已保存");
    closeStrategyEditor();
    await loadState(false);
  } catch (error) {
    toast(error.message, true);
  }
}

function aclOutboundOptions() {
  return outboundChoices({ block: true });
}

function openACLEditor(rule = null) {
  openDrawer($("aclEditor"));
  $("aclEditorTitle").textContent = rule ? "编辑 ACL" : "添加 ACL";
  $("aclId").value = rule?.id || "";
  $("aclName").value = rule?.name || "";
  $("aclNetwork").value = rule?.network || "";
  fillOutboundSelect(
    $("aclOutbound"),
    aclOutboundOptions(),
    rule?.outbound || "direct",
  );
  $("aclPorts").value = (rule?.port_ranges || []).join(",");
  $("aclCIDRs").value = (rule?.source_cidrs || []).join("\n");
  $("aclMACs").value = (rule?.source_macs || []).join("\n");
  $("aclEnabled").checked = rule ? Boolean(rule.enabled) : true;
}

function closeACLEditor() {
  closeDrawer($("aclEditor"));
  $("aclForm").reset();
}

function saveACL(event) {
  return guardForm(event, () => saveACLSubmit());
}

async function saveACLSubmit() {
  const payload = {
    id: $("aclId").value,
    name: $("aclName").value.trim(),
    enabled: $("aclEnabled").checked,
    source_cidrs: splitList($("aclCIDRs").value),
    source_macs: splitList($("aclMACs").value),
    network: $("aclNetwork").value,
    port_ranges: splitList($("aclPorts").value),
    outbound: $("aclOutbound").value,
  };
  if (!payload.id) delete payload.id;
  try {
    await request("/api/acl", { method: "POST", body: payload });
    toast("ACL 规则已保存");
    closeACLEditor();
    await loadState(false);
  } catch (error) {
    toast(error.message, true);
  }
}

function dnsPayload() {
  const mode = $("dnsMode").value;
  return {
    enabled: mode !== "disabled",
    listen_address: $("dnsListen").value.trim(),
    listen_port: Number($("dnsPort").value),
    remote_server: $("dnsRemote").value.trim(),
    remote_sni: $("dnsSNI").value.trim(),
    direct_server: $("dnsDirect").value.trim(),
    strategy: $("dnsStrategy").value,
    hijack: $("dnsHijack").checked,
    fake_ip: mode === "fakeip",
  };
}

function saveFailover(event) {
  return guardForm(event, () => saveFailoverSubmit());
}

async function saveFailoverSubmit() {
  const payload = {
    enabled: $("failoverEnabled").checked,
    auto_failback: $("failoverAutoFailback").checked,
    check_interval_sec: Number($("failoverInterval").value),
    failure_threshold: Number($("failoverFailureThreshold").value),
    recovery_threshold: Number($("failoverRecoveryThreshold").value),
    test_url: $("failoverTestURL").value.trim(),
    backup_node_ids: [...failoverDraftBackups],
  };
  if (payload.enabled) {
    const nodeByID = new Map((appState.nodes || []).map((n) => [n.id, n]));
    const usable = payload.backup_node_ids.filter((id) => {
      const n = nodeByID.get(id);
      return n && n.enabled && id !== appState.selected_node;
    });
    if (!usable.length) {
      toast("启用故障转移前，请至少添加 1 个已启用且不是当前主节点的备用节点", true);
      return;
    }
  }
  try {
    const res = await request("/api/failover", {
      method: "POST",
      body: payload,
    });
    if (res && res.status) {
      failoverRuntime = res.status;
    }
    toast("故障转移设置已保存");
    await loadState(false);
  } catch (error) {
    toast(error.message, true);
  }
}
