// ArmWall web UI: drag-and-drop reordering of the node table.
//
// Pointer Events are used instead of the HTML5 drag-and-drop API because the
// latter does not work with touch input on most mobile browsers. Dragging
// starts immediately from the row handle, or by pressing and holding anywhere
// on a row (excluding buttons/inputs), or by vertical mouse dragging on desktop.

const nodeDrag = {
  row: null,
  pointerId: null,
  captureEl: null,
  target: null,
  after: false,
  lastY: 0,
  scrollFrame: 0,
  pending: null,
  suppressClickUntil: 0,
};

const DRAG_INTERACTIVE_SELECTOR = "button, input, select, textarea, a, label";

// saveNodeOrder persists ids (all nodes, stored order) and reloads the state.
async function saveNodeOrder(ids) {
  await request("/api/node/reorder", { method: "POST", body: { ids } });
  await loadState(false);
}

// mergeVisibleOrder applies a new order of the visible nodes to the full list:
// every hidden node keeps its slot, visible slots are refilled in the new order.
function mergeVisibleOrder(allIDs, visibleOrder) {
  const visible = new Set(visibleOrder);
  let next = 0;
  return allIDs.map((id) => (visible.has(id) ? visibleOrder[next++] : id));
}

function clearDropMarker() {
  document
    .querySelectorAll("#nodesTable tr.drop-before, #nodesTable tr.drop-after")
    .forEach((row) => row.classList.remove("drop-before", "drop-after"));
}

function updateDropTarget(clientY) {
  nodeDrag.lastY = clientY;
  const rows = [...document.querySelectorAll("#nodesTable tr[data-node-id]")];
  let target = null;
  let after = false;
  for (const row of rows) {
    const rect = row.getBoundingClientRect();
    if (clientY < rect.top + rect.height / 2) {
      target = row;
      after = false;
      break;
    }
    target = row;
    after = true;
  }
  clearDropMarker();
  nodeDrag.target = target;
  nodeDrag.after = after;
  if (target && target !== nodeDrag.row)
    target.classList.add(after ? "drop-after" : "drop-before");
}

// autoScroll scrolls the page while the pointer is held near the top or
// bottom edge, so a node can be moved further than one screen.
function autoScroll() {
  if (!nodeDrag.row) return;
  const edge = 60;
  const y = nodeDrag.lastY;
  let delta = 0;
  if (y < edge) delta = -Math.ceil((edge - y) / 4);
  else if (y > window.innerHeight - edge)
    delta = Math.ceil((y - (window.innerHeight - edge)) / 4);
  if (delta) {
    window.scrollBy(0, delta);
    updateDropTarget(y);
  }
  nodeDrag.scrollFrame = requestAnimationFrame(autoScroll);
}

function cancelPendingDrag() {
  if (!nodeDrag.pending) return;
  clearTimeout(nodeDrag.pending.timer);
  nodeDrag.pending = null;
  if (!nodeDrag.row && typeof flushPendingFailoverBadges === "function") flushPendingFailoverBadges();
}

function activateRowDrag(row, pointerId, clientY, captureEl, haptic = false) {
  if (!row || nodeDrag.row) return;
  window.getSelection?.()?.removeAllRanges();
  nodeDrag.row = row;
  nodeDrag.pointerId = pointerId;
  nodeDrag.captureEl = captureEl;
  nodeDrag.lastY = clientY;
  try {
    captureEl?.setPointerCapture?.(pointerId);
  } catch (_) {}
  row.classList.add("dragging");
  document.body.classList.add("node-dragging");
  if (haptic && navigator.vibrate) navigator.vibrate(15);
  updateDropTarget(clientY);
  nodeDrag.scrollFrame = requestAnimationFrame(autoScroll);
}

function endNodeDrag(commit) {
  cancelPendingDrag();
  const { row, pointerId, captureEl, target, after } = nodeDrag;
  cancelAnimationFrame(nodeDrag.scrollFrame);
  clearDropMarker();
  document.body.classList.remove("node-dragging");
  if (row) {
    row.classList.remove("dragging");
    nodeDrag.suppressClickUntil = Date.now() + 250;
  }
  try {
    if (pointerId !== null) captureEl?.releasePointerCapture?.(pointerId);
  } catch (_) {}
  nodeDrag.row = null;
  nodeDrag.pointerId = null;
  nodeDrag.captureEl = null;
  nodeDrag.target = null;
  if (typeof flushPendingFailoverBadges === "function") flushPendingFailoverBadges();
  if (!commit || !row || !target || target === row) return;

  const dragged = row.dataset.nodeId;
  const visible = filteredNodes()
    .map((node) => node.id)
    .filter((id) => id !== dragged);
  let index = visible.indexOf(target.dataset.nodeId);
  if (index < 0) return;
  if (after) index += 1;
  visible.splice(index, 0, dragged);
  const allIDs = appState.nodes.map((node) => node.id);
  const ids = mergeVisibleOrder(allIDs, visible);
  if (ids.every((id, i) => id === allIDs[i])) return;

  // Show the new order immediately; the reload after saving confirms it.
  const byID = new Map(appState.nodes.map((node) => [node.id, node]));
  appState.nodes = ids.map((id) => byID.get(id));
  renderNodes();
  saveNodeOrder(ids)
    .then(() => toast("节点顺序已保存"))
    .catch((error) => {
      toast(`保存顺序失败：${error.message}`, true);
      void loadState(false);
    });
}

function initNodeDrag() {
  const table = $("nodesTable");
  table.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || nodeDrag.row || nodeSortMode) return;
    const row = event.target.closest("tr[data-node-id]");
    if (!row) return;
    const handle = event.target.closest(".drag-handle");
    if (handle) {
      if (handle.classList.contains("disabled")) return;
      event.preventDefault();
      cancelPendingDrag();
      activateRowDrag(row, event.pointerId, event.clientY, handle, false);
      return;
    }
    if (event.target.closest(DRAG_INTERACTIVE_SELECTOR)) return;
    cancelPendingDrag();
    const pending = {
      row,
      pointerId: event.pointerId,
      pointerType: event.pointerType || "mouse",
      startX: event.clientX,
      startY: event.clientY,
      lastY: event.clientY,
      timer: 0,
    };
    pending.timer = setTimeout(() => {
      if (nodeDrag.pending !== pending) return;
      cancelPendingDrag();
      activateRowDrag(
        pending.row,
        pending.pointerId,
        pending.lastY,
        pending.row,
        pending.pointerType !== "mouse",
      );
    }, 260);
    nodeDrag.pending = pending;
  });
  document.addEventListener("pointermove", (event) => {
    if (nodeDrag.row && event.pointerId === nodeDrag.pointerId) {
      updateDropTarget(event.clientY);
      return;
    }
    const pending = nodeDrag.pending;
    if (!pending || event.pointerId !== pending.pointerId) return;
    const dx = event.clientX - pending.startX;
    const dy = event.clientY - pending.startY;
    pending.lastY = event.clientY;
    if (pending.pointerType === "mouse") {
      if (Math.abs(dy) >= 8 && Math.abs(dy) > Math.abs(dx) * 1.5) {
        cancelPendingDrag();
        activateRowDrag(pending.row, event.pointerId, event.clientY, pending.row, false);
      } else if (Math.hypot(dx, dy) >= 8) {
        cancelPendingDrag();
      }
    } else if (Math.hypot(dx, dy) > 8) {
      cancelPendingDrag();
    }
  });
  document.addEventListener("pointerup", (event) => {
    if (nodeDrag.pending && event.pointerId === nodeDrag.pending.pointerId) {
      cancelPendingDrag();
    }
    if (nodeDrag.row && event.pointerId === nodeDrag.pointerId) endNodeDrag(true);
  });
  document.addEventListener("pointercancel", (event) => {
    if (nodeDrag.pending && event.pointerId === nodeDrag.pending.pointerId) {
      cancelPendingDrag();
    }
    if (nodeDrag.row && event.pointerId === nodeDrag.pointerId) endNodeDrag(false);
  });
  table.addEventListener(
    "touchmove",
    (event) => {
      if (nodeDrag.row) event.preventDefault();
    },
    { passive: false },
  );
  table.addEventListener("contextmenu", (event) => {
    if (nodeDrag.row || nodeDrag.pending || Date.now() < nodeDrag.suppressClickUntil) {
      event.preventDefault();
    }
  });
  table.addEventListener(
    "click",
    (event) => {
      if (Date.now() < nodeDrag.suppressClickUntil) {
        event.preventDefault();
        event.stopPropagation();
      }
    },
    true,
  );
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (nodeDrag.pending) cancelPendingDrag();
      if (nodeDrag.row) endNodeDrag(false);
    }
  });
}
