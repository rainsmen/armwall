const THEME_STORAGE_KEY = "armwallTheme";
const THEME_MODES = ["auto", "light", "dark"];

let activeModalResolve = null;
let openDrawerStack = [];
let lastDrawerFocus = null;
let activeRowMenuTrigger = null;

function systemPrefersDark() {
  return (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  );
}

function getThemeMode() {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY) || "auto";
    return THEME_MODES.includes(saved) ? saved : "auto";
  } catch {
    return "auto";
  }
}

function applyTheme(mode = getThemeMode()) {
  const normalized = THEME_MODES.includes(mode) ? mode : "auto";
  const resolved =
    normalized === "auto" ? (systemPrefersDark() ? "dark" : "light") : normalized;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themeMode = normalized;
  const btn = $("themeToggle");
  if (btn) {
    const labels = {
      auto: `主题: 自动 (${resolved === "dark" ? "深色" : "浅色"})`,
      light: "主题: 浅色",
      dark: "主题: 深色",
    };
    const icons = { auto: "◐", light: "☀", dark: "☾" };
    btn.textContent = `${icons[normalized]} ${labels[normalized]}`;
    btn.title = "点击切换浅色 / 深色 / 跟随系统主题";
    btn.setAttribute("aria-label", labels[normalized]);
  }
  return resolved;
}

function cycleTheme() {
  const current = getThemeMode();
  const next = THEME_MODES[(THEME_MODES.indexOf(current) + 1) % THEME_MODES.length];
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // ignore storage quota errors
  }
  applyTheme(next);
}

function initTheme() {
  applyTheme();
  if (typeof window.matchMedia === "function") {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => {
      if (getThemeMode() === "auto") applyTheme("auto");
    };
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", listener);
    } else if (typeof mq.addListener === "function") {
      mq.addListener(listener);
    }
  }
}

function closeAppModal(result = null) {
  const backdrop = $("appModalBackdrop");
  const modal = $("appModal");
  if (backdrop) backdrop.hidden = true;
  if (modal) modal.innerHTML = "";
  const resolve = activeModalResolve;
  activeModalResolve = null;
  if (resolve) resolve(result);
}

function mountModal({ title, bodyHTML, footerHTML, onMount }) {
  if (activeModalResolve) {
    closeAppModal(null);
  }
  const backdrop = $("appModalBackdrop");
  const modal = $("appModal");
  if (!backdrop || !modal) {
    return Promise.resolve(null);
  }
  modal.innerHTML = `
    <div class="modal-head">
      <h3 id="appModalTitle">${escapeHTML(title)}</h3>
      <button type="button" class="modal-close" data-modal-cancel aria-label="关闭">×</button>
    </div>
    <div class="modal-body">${bodyHTML}</div>
    <div class="modal-foot">${footerHTML}</div>
  `;
  backdrop.hidden = false;

  return new Promise((resolve) => {
    activeModalResolve = resolve;
    modal.querySelectorAll("[data-modal-cancel]").forEach((btn) => {
      btn.addEventListener("click", () => closeAppModal(null));
    });
    if (onMount) onMount(modal, (val) => closeAppModal(val));
  });
}

function showConfirmModal({
  title = "确认操作",
  message = "",
  confirmText = "确认",
  cancelText = "取消",
  danger = true,
} = {}) {
  if (!$("appModalBackdrop") || !$("appModal")) {
    return Promise.resolve(window.confirm(message || title));
  }
  return mountModal({
    title,
    bodyHTML: `<p class="modal-message">${escapeHTML(message)}</p>`,
    footerHTML: `
      <button type="button" class="btn secondary" data-modal-cancel>${escapeHTML(cancelText)}</button>
      <button type="button" class="btn ${danger ? "danger" : ""}" data-modal-confirm>${escapeHTML(confirmText)}</button>
    `,
    onMount(modal, done) {
      const confirmBtn = modal.querySelector("[data-modal-confirm]");
      const cancelBtn = modal.querySelector("[data-modal-cancel]");
      confirmBtn.addEventListener("click", () => done(true));
      cancelBtn.addEventListener("click", () => done(false));
      confirmBtn.focus();
    },
  }).then((res) => Boolean(res));
}

function showTokenModal({
  title = "输入管理 Token",
  message = "请输入 ArmWall 管理 Token 以继续操作。",
} = {}) {
  if (!$("appModalBackdrop") || !$("appModal")) {
    const val = (window.prompt(title) || "").trim();
    return Promise.resolve(val);
  }
  return mountModal({
    title,
    bodyHTML: `
      <p class="modal-message">${escapeHTML(message)}</p>
      <form id="tokenModalForm" class="modal-token-form">
        <div class="token-input-wrap">
          <input id="tokenModalInput" type="password" autocomplete="current-password" placeholder="粘贴 ARMWALL_TOKEN" required />
          <button type="button" class="btn secondary small" id="tokenToggleVis">显示</button>
        </div>
      </form>
    `,
    footerHTML: `
      <button type="button" class="btn secondary" data-modal-cancel>取消</button>
      <button type="submit" form="tokenModalForm" class="btn">确认</button>
    `,
    onMount(modal, done) {
      const input = modal.querySelector("#tokenModalInput");
      const toggle = modal.querySelector("#tokenToggleVis");
      const form = modal.querySelector("#tokenModalForm");
      toggle.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        toggle.textContent = show ? "隐藏" : "显示";
      });
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        done((input.value || "").trim());
      });
      setTimeout(() => input.focus(), 10);
    },
  }).then((val) => (typeof val === "string" ? val : ""));
}

function createSearchPicker({
  rootEl,
  triggerEl,
  menuEl,
  searchEl,
  listEl,
  emptyEl,
  valueInputEl,
  placeholder = "请选择...",
  emptyText = "没有匹配项",
  searchPlaceholder = "搜索...",
  onSelect,
} = {}) {
  let options = [];
  let currentValue = "";
  let highlightedIndex = -1;
  let disabled = false;

  if (searchEl && searchPlaceholder) {
    searchEl.placeholder = searchPlaceholder;
  }

  function isOpen() {
    return Boolean(menuEl && !menuEl.hidden);
  }

  function findSelectedOption(value = currentValue) {
    return options.find((opt) => String(opt.value) === String(value)) || null;
  }

  function updateTriggerLabel() {
    if (!triggerEl) return;
    const selected = findSelectedOption();
    const labelSpan = triggerEl.querySelector(".picker-trigger-label");
    const text = selected ? selected.label : placeholder;
    if (labelSpan) {
      labelSpan.textContent = text;
    } else {
      triggerEl.textContent = text;
    }
    triggerEl.title = text;
    triggerEl.setAttribute("aria-expanded", String(isOpen()));
  }

  function filteredOptions() {
    const keyword = (searchEl ? searchEl.value : "").trim().toLowerCase();
    if (!keyword) return options;
    return options.filter((opt) => {
      const hay = `${opt.label || ""} ${opt.sublabel || ""} ${opt.badge || ""} ${opt.searchText || ""}`.toLowerCase();
      return hay.includes(keyword);
    });
  }

  function positionMenu() {
    if (!triggerEl || !menuEl || menuEl.hidden) return;
    const vw = window.innerWidth || document.documentElement.clientWidth || 1024;
    const vh = window.innerHeight || document.documentElement.clientHeight || 768;
    const margin = 8;
    const gap = 6;
    const rect = triggerEl.getBoundingClientRect();
    const minW = Math.max(rect.width, 260);
    const width = Math.min(Math.max(minW, rect.width), vw - margin * 2);
    const left = Math.max(margin, Math.min(rect.left, vw - width - margin));

    const spaceBelow = vh - rect.bottom - gap - margin;
    const spaceAbove = rect.top - gap - margin;
    const openAbove = spaceBelow < 220 && spaceAbove > spaceBelow;
    const availHeight = Math.max(120, Math.min(360, openAbove ? spaceAbove : spaceBelow));

    const searchWrap = menuEl.querySelector(".picker-search-wrap");
    const searchH = searchWrap ? searchWrap.offsetHeight : 0;
    const listMax = Math.max(72, availHeight - searchH - 12);
    if (listEl) listEl.style.maxHeight = `${listMax}px`;

    menuEl.style.width = `${width}px`;
    menuEl.style.left = `${left}px`;
    menuEl.style.maxHeight = `${availHeight}px`;

    const menuHeight = Math.min(menuEl.scrollHeight || availHeight, availHeight);
    let top = openAbove ? rect.top - gap - menuHeight : rect.bottom + gap;
    top = Math.max(margin, Math.min(top, vh - menuHeight - margin));
    menuEl.style.top = `${top}px`;
  }

  function updateActiveHighlight() {
    if (!listEl) return;
    const rows = Array.from(listEl.querySelectorAll(".picker-option"));
    rows.forEach((row, idx) => {
      row.classList.toggle("is-highlighted", idx === highlightedIndex);
      if (idx === highlightedIndex) {
        row.scrollIntoView({ block: "nearest" });
      }
    });
  }

  function renderList() {
    if (!listEl) return;
    const visible = filteredOptions();
    listEl.innerHTML = visible
      .map((opt, idx) => {
        const isSelected = String(opt.value) === String(currentValue);
        const cls = ["picker-option"];
        if (isSelected) cls.push("is-selected");
        if (opt.active) cls.push("is-active");
        if (opt.disabled) cls.push("is-disabled");
        if (idx === highlightedIndex) cls.push("is-highlighted");
        return `
          <button
            type="button"
            class="${cls.join(" ")}"
            role="option"
            aria-selected="${isSelected ? "true" : "false"}"
            data-picker-value="${escapeHTML(String(opt.value))}"
            ${opt.disabled ? "disabled" : ""}
          >
            <span class="picker-option-main">
              <span class="picker-option-title">${escapeHTML(opt.label || "")}</span>
              ${opt.sublabel ? `<span class="picker-option-sub">${escapeHTML(opt.sublabel)}</span>` : ""}
            </span>
            ${opt.badge ? `<span class="picker-option-badge">${escapeHTML(opt.badge)}</span>` : ""}
          </button>
        `;
      })
      .join("");
    if (emptyEl) {
      emptyEl.textContent = emptyText;
      emptyEl.hidden = visible.length > 0;
    }
    if (highlightedIndex >= visible.length) {
      highlightedIndex = visible.length - 1;
    }
    positionMenu();
  }

  function choose(value, emit = true) {
    currentValue = value == null ? "" : String(value);
    if (valueInputEl) valueInputEl.value = currentValue;
    updateTriggerLabel();
    close();
    if (emit && onSelect) onSelect(currentValue, findSelectedOption(currentValue));
  }

  function open() {
    if (disabled || !menuEl || isOpen()) return;
    document.dispatchEvent(new CustomEvent("armwall:close-pickers", { detail: rootEl }));
    if (searchEl) searchEl.value = "";
    const visible = filteredOptions();
    highlightedIndex = visible.findIndex((opt) => String(opt.value) === String(currentValue));
    menuEl.hidden = false;
    if (rootEl) rootEl.classList.add("is-open");
    renderList();
    triggerEl?.setAttribute("aria-expanded", "true");
    if (searchEl) {
      setTimeout(() => searchEl.focus(), 10);
    }
  }

  function close() {
    if (!menuEl || menuEl.hidden) return;
    menuEl.hidden = true;
    if (rootEl) rootEl.classList.remove("is-open");
    triggerEl?.setAttribute("aria-expanded", "false");
    highlightedIndex = -1;
  }

  function setOptions(nextOptions = [], nextValue) {
    options = Array.isArray(nextOptions) ? nextOptions : [];
    if (nextValue !== undefined) {
      currentValue = nextValue == null ? "" : String(nextValue);
      if (valueInputEl) valueInputEl.value = currentValue;
    }
    updateTriggerLabel();
    if (isOpen()) renderList();
  }

  function setValue(nextValue, emit = false) {
    currentValue = nextValue == null ? "" : String(nextValue);
    if (valueInputEl) valueInputEl.value = currentValue;
    updateTriggerLabel();
    if (isOpen()) renderList();
    if (emit && onSelect) onSelect(currentValue, findSelectedOption(currentValue));
  }

  function setDisabled(flag) {
    disabled = Boolean(flag);
    if (triggerEl) triggerEl.disabled = disabled;
    if (disabled) close();
  }

  if (triggerEl) {
    triggerEl.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (isOpen()) close();
      else open();
    });
    triggerEl.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        open();
      }
    });
  }

  if (searchEl) {
    searchEl.addEventListener("input", () => {
      highlightedIndex = 0;
      renderList();
    });
    searchEl.addEventListener("keydown", (event) => {
      const rows = listEl ? Array.from(listEl.querySelectorAll(".picker-option:not([disabled])")) : [];
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        triggerEl?.focus();
      } else if (event.key === "ArrowDown") {
        event.preventDefault();
        if (rows.length) {
          highlightedIndex = Math.min(rows.length - 1, highlightedIndex + 1);
          updateActiveHighlight();
        }
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        if (rows.length) {
          highlightedIndex = Math.max(0, highlightedIndex - 1);
          updateActiveHighlight();
        }
      } else if (event.key === "Enter") {
        event.preventDefault();
        const target = rows[Math.max(0, highlightedIndex)] || rows[0];
        if (target) choose(target.dataset.pickerValue, true);
      }
    });
  }

  if (listEl) {
    listEl.addEventListener("click", (event) => {
      const btn = event.target.closest(".picker-option");
      if (!btn || btn.disabled) return;
      choose(btn.dataset.pickerValue, true);
    });
  }

  document.addEventListener("click", (event) => {
    if (!isOpen()) return;
    if (rootEl && rootEl.contains(event.target)) return;
    close();
  });

  document.addEventListener("armwall:close-pickers", (event) => {
    if (event.detail !== rootEl) close();
  });

  window.addEventListener("resize", () => {
    if (isOpen()) positionMenu();
  });
  window.addEventListener(
    "scroll",
    () => {
      if (isOpen()) positionMenu();
    },
    true,
  );

  updateTriggerLabel();

  return {
    open,
    close,
    isOpen,
    setOptions,
    setValue,
    getValue: () => currentValue,
    setDisabled,
    positionMenu,
  };
}

function syncDrawerBackdrop() {
  const backdrop = $("drawerBackdrop");
  if (!backdrop) return;
  backdrop.hidden = openDrawerStack.length === 0;
}

function openDrawer(drawerEl) {
  if (!drawerEl) return;
  lastDrawerFocus = document.activeElement;
  if (!openDrawerStack.includes(drawerEl)) {
    openDrawerStack.push(drawerEl);
  }
  drawerEl.hidden = false;
  syncDrawerBackdrop();
  requestAnimationFrame(() => {
    drawerEl.classList.add("is-open");
  });
  const firstInput = drawerEl.querySelector("input:not([type='hidden']), select, textarea, button");
  if (firstInput) setTimeout(() => firstInput.focus(), 40);
}

function closeDrawer(drawerEl) {
  if (!drawerEl) return;
  openDrawerStack = openDrawerStack.filter((item) => item !== drawerEl);
  drawerEl.classList.remove("is-open");
  drawerEl.hidden = true;
  syncDrawerBackdrop();
  if (openDrawerStack.length === 0 && lastDrawerFocus && typeof lastDrawerFocus.focus === "function") {
    try {
      lastDrawerFocus.focus();
    } catch {
      // ignore
    }
    lastDrawerFocus = null;
  }
}

function closeAllDrawers() {
  [...openDrawerStack].forEach((drawerEl) => closeDrawer(drawerEl));
}

function initDrawers() {
  const backdrop = $("drawerBackdrop");
  if (backdrop) {
    backdrop.addEventListener("click", closeAllDrawers);
  }
}

function closeRowMenu() {
  const menu = $("rowActionMenu");
  if (!menu) return;
  menu.hidden = true;
  menu.innerHTML = "";
  if (activeRowMenuTrigger) {
    activeRowMenuTrigger.setAttribute("aria-expanded", "false");
    activeRowMenuTrigger = null;
  }
  if (typeof flushPendingFailoverBadges === "function") flushPendingFailoverBadges();
}

function openRowMenu(triggerEl, items = []) {
  const menu = $("rowActionMenu");
  if (!menu || !triggerEl) return;
  if (activeRowMenuTrigger === triggerEl && !menu.hidden) {
    closeRowMenu();
    return;
  }
  closeRowMenu();
  activeRowMenuTrigger = triggerEl;
  triggerEl.setAttribute("aria-expanded", "true");

  menu.innerHTML = items
    .map(
      (item, idx) => `
      <button type="button" class="row-menu-item ${item.danger ? "danger" : ""}" data-row-menu-idx="${idx}">
        ${escapeHTML(item.label)}
      </button>
    `,
    )
    .join("");
  menu.hidden = false;

  const vw = window.innerWidth || document.documentElement.clientWidth || 1024;
  const vh = window.innerHeight || document.documentElement.clientHeight || 768;
  const rect = triggerEl.getBoundingClientRect();
  const menuW = Math.max(menu.offsetWidth || 156, 156);
  const menuH = menu.offsetHeight || 160;
  const left = Math.max(8, Math.min(rect.right - menuW, vw - menuW - 8));
  const spaceBelow = vh - rect.bottom - 8;
  const top = spaceBelow >= menuH ? rect.bottom + 6 : Math.max(8, rect.top - menuH - 6);
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;

  menu.querySelectorAll("[data-row-menu-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.rowMenuIdx);
      const item = items[idx];
      closeRowMenu();
      if (item && typeof item.onClick === "function") item.onClick();
    });
  });
}

function initRowMenu() {
  document.addEventListener("click", (event) => {
    const menu = $("rowActionMenu");
    if (!menu || menu.hidden) return;
    if (menu.contains(event.target)) return;
    if (activeRowMenuTrigger && activeRowMenuTrigger.contains(event.target)) return;
    closeRowMenu();
  });
  window.addEventListener("resize", closeRowMenu);
  window.addEventListener("scroll", closeRowMenu, true);

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const backdrop = $("appModalBackdrop");
    if (backdrop && !backdrop.hidden) {
      event.preventDefault();
      closeAppModal(null);
      return;
    }
    const rowMenu = $("rowActionMenu");
    if (rowMenu && !rowMenu.hidden) {
      event.preventDefault();
      closeRowMenu();
      return;
    }
    if (openDrawerStack.length > 0) {
      event.preventDefault();
      closeDrawer(openDrawerStack[openDrawerStack.length - 1]);
    }
  });

  const modalBackdrop = $("appModalBackdrop");
  if (modalBackdrop) {
    modalBackdrop.addEventListener("click", (event) => {
      if (event.target === modalBackdrop) closeAppModal(null);
    });
  }
}
