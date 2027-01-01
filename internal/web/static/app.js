const state = {
  interfaces: [],
  primaryIPs: [],
  ips: [],
  rules: [],
  settings: null,
};

const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error(data.error || "请先登录");
  }
  if (!res.ok) {
    const err = new Error(data.error || `请求失败 (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

let toastTimer = null;
function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.className = "toast" + (isErr ? " err" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
}

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

let loginCaptchaId = "";
let loginCaptchaRequired = false;

function hideLoginCaptcha() {
  loginCaptchaId = "";
  loginCaptchaRequired = false;
  if ($("login-captcha-wrap")) $("login-captcha-wrap").classList.add("hidden");
  if ($("login-captcha-code")) {
    $("login-captcha-code").value = "";
    $("login-captcha-code").required = false;
  }
}

async function refreshLoginCaptcha(force = false) {
  try {
    const data = await api("GET", force ? "/api/captcha?force=1" : "/api/captcha");
    if (data.required && data.image) {
      loginCaptchaRequired = true;
      loginCaptchaId = data.captcha_id || "";
      $("login-captcha-img").src = data.image;
      $("login-captcha-code").value = "";
      $("login-captcha-code").required = true;
      $("login-captcha-wrap").classList.remove("hidden");
    } else {
      hideLoginCaptcha();
    }
  } catch {
    // Non-fatal; backend still enforces CAPTCHA if required
  }
}

function showLogin() {
  $("login-view").classList.remove("hidden");
  $("app-view").classList.add("hidden");
  $("login-error").classList.add("hidden");
  refreshLoginCaptcha(false);
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  hideLoginCaptcha();
  activateTab(getTabFromLocation(), { historyMode: "none", load: false });
}

// Navigation & URL Routing
const VALID_TABS = ["dashboard", "rules", "wg", "configs", "settings"];

function getTabPath(tab) {
  return tab === "dashboard" ? "/" : "/" + tab;
}

function getTabFromLocation() {
  const pathSeg = window.location.pathname.replace(/^\/+|\/+$/g, "");
  if (VALID_TABS.includes(pathSeg)) {
    return pathSeg;
  }
  const hashSeg = window.location.hash.replace(/^#\/?|\/+$/g, "");
  if (VALID_TABS.includes(hashSeg)) {
    return hashSeg;
  }
  return "dashboard";
}

function loadTabData(tab) {
  if (tab === "dashboard") return loadDashboard();
  if (tab === "rules") return loadRulesAndIPs();
  if (tab === "wg") return loadWGPage();
  if (tab === "configs") return loadConfigs();
  if (tab === "settings") return loadSettings();
  return Promise.resolve();
}

function activateTab(tab, { historyMode = "push", load = true } = {}) {
  const target = VALID_TABS.includes(tab) ? tab : "dashboard";
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === target);
  });
  document.querySelectorAll(".tab").forEach((t) => {
    t.classList.toggle("active", t.id === "tab-" + target);
  });

  if (historyMode === "push" || historyMode === "replace") {
    const nextPath = getTabPath(target);
    const curPath = window.location.pathname;
    if (curPath !== nextPath || window.location.hash) {
      if (historyMode === "push") {
        window.history.pushState({ tab: target }, "", nextPath);
      } else {
        window.history.replaceState({ tab: target }, "", nextPath);
      }
    }
  }

  if (load) {
    return loadTabData(target);
  }
  return Promise.resolve();
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    activateTab(btn.dataset.tab, { historyMode: "push", load: true });
  });
});

window.addEventListener("popstate", () => {
  const isAuthed = !$("app-view").classList.contains("hidden");
  activateTab(getTabFromLocation(), { historyMode: "none", load: isAuthed });
});

window.addEventListener("hashchange", () => {
  const isAuthed = !$("app-view").classList.contains("hidden");
  activateTab(getTabFromLocation(), { historyMode: "replace", load: isAuthed });
});

// Login / Logout
if ($("login-captcha-img")) {
  $("login-captcha-img").addEventListener("click", () => refreshLoginCaptcha(true));
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("login-error").classList.add("hidden");
  const payload = {
    username: $("login-user").value.trim(),
    password: $("login-pass").value,
  };
  if (loginCaptchaRequired) {
    payload.captcha_id = loginCaptchaId;
    payload.captcha_code = $("login-captcha-code").value.trim();
  }
  try {
    await api("POST", "/api/login", payload);
    $("login-pass").value = "";
    hideLoginCaptcha();
    showApp();
    await loadAll();
  } catch (err) {
    $("login-error").textContent = err.message;
    $("login-error").classList.remove("hidden");
    if (err.data && err.data.captcha_required) {
      await refreshLoginCaptcha(true);
      if ($("login-captcha-code")) $("login-captcha-code").focus();
    }
  }
});

$("btn-logout").addEventListener("click", async () => {
  await api("POST", "/api/logout").catch(() => {});
  showLogin();
});

// Dashboard
async function loadDashboard() {
  try {
    const [statusData, ifaceData] = await Promise.all([
      api("GET", "/api/status"),
      api("GET", "/api/network/interfaces"),
    ]);
    state.interfaces = ifaceData.interfaces || [];
    state.primaryIPs = ifaceData.primary_ips || [];
    const primaryMap = getPrimaryIPMap();
    const e = statusData.engine;
    if (statusData.panel_version && $("sidebar-version")) {
      $("sidebar-version").textContent = `Realm + nftables · ${statusData.panel_version}`;
    }

    $("stat-cards").innerHTML = `
      <div class="stat-card"><div class="stat-label">已管理 IP 总数</div><div class="stat-value">${statusData.total_ips}</div></div>
      <div class="stat-card"><div class="stat-label">WireGuard 分发节点</div><div class="stat-value">${statusData.wg_peers ?? 0}</div></div>
      <div class="stat-card"><div class="stat-label">启用转发规则</div><div class="stat-value">${statusData.enabled_rules} / ${statusData.total_rules}</div></div>
      <div class="stat-card"><div class="stat-label">上次应用时间</div><div class="stat-value" style="font-size:15px">${esc(e.last_applied_at || "未应用")}</div></div>
    `;

    $("realm-status-box").innerHTML = `
      <div class="kv-row"><span>安装状态</span><span>${e.realm_installed ? `<span class="badge badge-ok">已安装</span> ${esc(e.realm_version)}` : `<span class="badge badge-err">未安装</span>`}</span></div>
      <div class="kv-row"><span>运行状态</span><span>${e.realm_running ? `<span class="badge badge-ok">运行中 (PID ${e.realm_pid})</span>` : `<span class="badge badge-warn">未运行</span>`}</span></div>
      <div class="kv-row"><span>生效 Endpoint 数</span><span>${e.realm_rule_count}</span></div>
      ${e.realm_last_error ? `<div class="alert-err">${esc(e.realm_last_error)}</div>` : ""}
    `;

    $("nft-status-box").innerHTML = `
      <div class="kv-row"><span>nftables 状态</span><span>${e.nft_available ? `<span class="badge badge-ok">可用</span> ${esc(e.nft_version)}` : `<span class="badge badge-err">未安装</span>`}</span></div>
      <div class="kv-row"><span>生效内核规则数</span><span>${e.nft_rule_count}</span></div>
      <div class="kv-row"><span>内核转发 (v4 / v6)</span><span>${e.ipv4_forward ? "✅ v4" : "⚠️ v4"} / ${e.ipv6_forward ? "✅ v6" : "⚠️ v6"}</span></div>
      <div class="kv-row"><span>IPv6 NonLocalBind</span><span>${e.ipv6_nonlocal_bind ? "✅ 已开启" : "⚠️ 未开启"}</span></div>
      ${e.nft_last_error ? `<div class="alert-err">${esc(e.nft_last_error)}</div>` : ""}
    `;

    const fmtIfaceAddr = (cidr) => {
      const ip = String(cidr).split("/")[0].trim();
      const tag = primaryMap.has(ip) ? ` <span class="badge badge-ok">主IP</span>` : "";
      const natTag = natBadge(ip);
      return `<span style="white-space:nowrap"><code>${esc(cidr)}</code>${tag}${natTag}</span>`;
    };

    if (state.interfaces.length === 0) {
      $("iface-summary").innerHTML = `<p class="muted">未探测到非回环网卡</p>`;
    } else {
      $("iface-summary").innerHTML = `
        <table>
          <thead><tr><th>网卡</th><th>IPv4 地址</th><th>IPv6 地址</th><th>探测到的 IPv6 前缀</th></tr></thead>
          <tbody>
            ${state.interfaces.map((i) => `
              <tr>
                <td><strong>${esc(i.name)}</strong></td>
                <td>${(i.ipv4_addrs || []).map(fmtIfaceAddr).join(" ") || "-"}</td>
                <td>${(i.ipv6_addrs || []).map(fmtIfaceAddr).join(" ") || "-"}</td>
                <td>${(i.prefixes || []).map((x) => `<code>${esc(x)}</code>`).join(" ") || "-"}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }
    populateInterfaceSelects();
  } catch (err) {
    toast(err.message, true);
  }
}

$("btn-reload-engine").addEventListener("click", async () => {
  const btn = $("btn-reload-engine");
  btn.disabled = true;
  btn.textContent = "重载中...";
  try {
    const res = await api("POST", "/api/engine/apply");
    if (res.ok) toast("双引擎已重载");
    else toast("部分引擎告警: " + res.error, true);
    loadDashboard();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "重载";
  }
});

$("btn-refresh-status").addEventListener("click", loadDashboard);

function isNATIPv4(raw) {
  let ip = String(raw || "").split("/")[0].trim();
  if (!ip.includes("[") && ip.indexOf(":") > 0 && ip.indexOf(":") === ip.lastIndexOf(":")) {
    ip = ip.slice(0, ip.indexOf(":")).trim();
  }
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function natBadge(ip) {
  return isNATIPv4(ip) ? ` <span class="badge badge-warn">NAT</span>` : "";
}

// IP Pool & /64 Splitter
function populateInterfaceSelects() {
  const names = state.interfaces.map((i) => i.name).filter((n) => n !== "lo");
  const options = names.length
    ? names.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("")
    : `<option value="eth0">eth0</option>`;
  if ($("gen-iface")) {
    const prevGen = $("gen-iface").value;
    $("gen-iface").innerHTML = options;
    if (prevGen && names.includes(prevGen)) $("gen-iface").value = prevGen;
  }
  if ($("wg-parent-iface")) {
    const prev = $("wg-parent-iface").value;
    $("wg-parent-iface").innerHTML = options;
    if (prev && names.includes(prev)) $("wg-parent-iface").value = prev;
  }

  const prefixes = [];
  state.interfaces.forEach((i) => (i.prefixes || []).forEach((p) => {
    if (!prefixes.includes(p)) prefixes.push(p);
  }));
  if ($("detected-prefixes")) {
    $("detected-prefixes").innerHTML = prefixes
      .map((p) => `<span class="chip" data-prefix="${esc(p)}">${esc(p)}</span>`)
      .join("");
    document.querySelectorAll("#detected-prefixes .chip").forEach((el) => {
      el.addEventListener("click", () => {
        $("gen-cidr").value = el.dataset.prefix;
        if ($("wg-parent-cidr")) $("wg-parent-cidr").value = el.dataset.prefix;
      });
    });
  }
  if ($("gen-cidr") && !$("gen-cidr").value.trim() && prefixes.length > 0) {
    $("gen-cidr").value = prefixes[0];
  }
}

$("gen-mode").addEventListener("change", () => {
  const mode = $("gen-mode").value;
  $("gen-count-wrap").classList.toggle("hidden", mode === "custom");
  $("gen-start-wrap").classList.toggle("hidden", mode !== "sequential");
  $("gen-custom-wrap").classList.toggle("hidden", mode !== "custom");
});

async function loadIPsAndInterfaces() {
  try {
    const [ipData, ifaceData] = await Promise.all([
      api("GET", "/api/ips"),
      api("GET", "/api/network/interfaces"),
    ]);
    state.ips = ipData.managed_ips || [];
    state.interfaces = ifaceData.interfaces || [];
    state.primaryIPs = ifaceData.primary_ips || [];
    populateInterfaceSelects();
    renderIPTables();
    loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  }
}

function getPrimaryIPMap() {
  const map = new Map();
  if (Array.isArray(state.primaryIPs) && state.primaryIPs.length > 0) {
    state.primaryIPs.forEach((p) => {
      if (p && p.address) map.set(p.address, p);
    });
    return map;
  }
  const panelAddr = new Set(
    (state.ips || []).filter((x) => x.bind_mode === "addr").map((x) => x.address)
  );
  (state.interfaces || []).forEach((iface) => {
    (iface.ipv4_addrs || []).forEach((cidr) => {
      const ip = String(cidr).split("/")[0].trim();
      if (ip && !panelAddr.has(ip) && !map.has(ip)) {
        map.set(ip, { address: ip, cidr, family: "ipv4", interface: iface.name });
      }
    });
    (iface.ipv6_addrs || []).forEach((cidr) => {
      const ip = String(cidr).split("/")[0].trim();
      if (ip && !panelAddr.has(ip) && !map.has(ip)) {
        map.set(ip, { address: ip, cidr, family: "ipv6", interface: iface.name });
      }
    });
  });
  return map;
}

function getWGAllocatedIPMap() {
  const map = new Map();
  const peers = (state.wg && state.wg.config && Array.isArray(state.wg.config.peers)) ? state.wg.config.peers : [];
  peers.forEach((p) => {
    const cidr = String(p.assigned_cidr || "").trim();
    if (cidr) {
      const [ip, mask] = cidr.split("/");
      if (ip && (!mask || mask === "128")) {
        map.set(ip.trim(), p.name || p.id || "WG");
      }
    }
    const cip = String(p.client_ip || "").trim();
    if (cip && !map.has(cip)) {
      map.set(cip, p.name || p.id || "WG");
    }
  });
  return map;
}

function getFullPortListenIPSet(excludeRuleId) {
  const set = new Set();
  (state.rules || []).forEach((r) => {
    if (excludeRuleId && r.id === excludeRuleId) return;
    if (r.port_mode !== "all") return;
    const lip = String(r.listen_ip || "").trim();
    if (lip && lip !== "0.0.0.0" && lip !== "::") {
      set.add(lip);
    }
  });
  return set;
}

function buildIPPickerItems(pickerType) {
  const items = [];
  const seen = new Set();
  const primaryMap = getPrimaryIPMap();
  const wgMap = getWGAllocatedIPMap();
  const editingId = $("rule-id") ? $("rule-id").value : "";
  const fullPortHidden = pickerType === "listen" ? getFullPortListenIPSet(editingId) : new Set();

  const shouldSkip = (addr) => {
    if (!addr || seen.has(addr)) return true;
    if (wgMap.has(addr)) return true;
    if (fullPortHidden.has(addr)) return true;
    return false;
  };

  primaryMap.forEach((p) => {
    if (shouldSkip(p.address)) return;
    seen.add(p.address);
    items.push({
      address: p.address,
      family: p.family,
      isPrimary: true,
      isNAT: isNATIPv4(p.address),
      meta: p.interface || "",
    });
  });

  (state.ips || []).forEach((ip) => {
    if (shouldSkip(ip.address)) return;
    seen.add(ip.address);
    items.push({
      address: ip.address,
      family: ip.family || (ip.address.includes(":") ? "ipv6" : "ipv4"),
      isPrimary: ip.bind_mode === "existing",
      isNAT: isNATIPv4(ip.address),
      meta: ip.remark || ip.interface || "",
    });
  });

  return items;
}

function setupComboPicker(inputId, menuId, onSelect, pickerType) {
  const input = $(inputId);
  const menu = $(menuId);
  if (!input || !menu) return;

  const renderMenu = (filterText) => {
    const all = buildIPPickerItems(pickerType);
    const q = (filterText || "").trim().toLowerCase();
    // If the input already equals one of the exact items, show all items on focus so user can switch easily.
    const exactMatch = all.some((it) => it.address.toLowerCase() === q);
    const filtered = !q || exactMatch
      ? all
      : all.filter((it) =>
          it.address.toLowerCase().includes(q) ||
          it.meta.toLowerCase().includes(q) ||
          it.family.toLowerCase().includes(q) ||
          (it.isPrimary && "主ip".includes(q)) ||
          (it.isNAT && "nat".includes(q))
        );

    if (filtered.length === 0) {
      menu.innerHTML = `<div class="combo-empty">无匹配项，可直接手填任意有效 IP</div>`;
    } else {
      menu.innerHTML = filtered.map((it) => `
        <div class="combo-item" data-val="${esc(it.address)}">
          <span class="combo-val">${esc(it.address)}</span>
          <span class="combo-meta">
            ${it.isPrimary ? `<span class="badge badge-ok">主IP</span>` : ""}
            ${it.isNAT ? `<span class="badge badge-warn">NAT</span>` : ""}
            <span class="badge ${it.family === "ipv6" ? "badge-purple" : "badge-blue"}">${esc(it.family.toUpperCase())}</span>
            ${it.meta ? `<span>${esc(it.meta)}</span>` : ""}
          </span>
        </div>
      `).join("");
    }
    menu.classList.remove("hidden");
  };

  input.addEventListener("focus", () => renderMenu(input.value));
  input.addEventListener("click", () => renderMenu(input.value));
  input.addEventListener("input", () => {
    renderMenu(input.value);
    if (onSelect) onSelect();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") menu.classList.add("hidden");
  });

  menu.addEventListener("mousedown", (e) => {
    const item = e.target.closest(".combo-item");
    if (!item) return;
    e.preventDefault();
    input.value = item.dataset.val || "";
    menu.classList.add("hidden");
    if (onSelect) onSelect();
  });

  document.addEventListener("click", (e) => {
    if (!input.contains(e.target) && !menu.contains(e.target)) {
      menu.classList.add("hidden");
    }
  });
}

function renderIPTables() {
  const primaryMap = getPrimaryIPMap();
  const wgMap = getWGAllocatedIPMap();
  const fullPortSet = getFullPortListenIPSet("");

  if (state.ips.length === 0) {
    $("ip-table").innerHTML = `<p class="muted">IP 池为空，可点击上方「一键导入本机已有 IP」或切换到「抽取新 IP」从本机 /64 网段抽取</p>`;
  } else {
    $("ip-table").innerHTML = `
      <table>
        <thead><tr><th>IP 地址</th><th>协议族</th><th>来源网段</th><th>网卡</th><th>绑定状态</th><th>备注</th><th>操作</th></tr></thead>
        <tbody>
          ${state.ips.map((ip) => {
            const isPrimary = ip.bind_mode === "existing" || primaryMap.has(ip.address);
            const wgPeerName = wgMap.get(ip.address);
            const isFullPort = fullPortSet.has(ip.address);
            return `
            <tr>
              <td><code>${esc(ip.address)}</code>${isPrimary ? ` <span class="badge badge-ok">主IP</span>` : ""}${natBadge(ip.address)}${wgPeerName ? ` <span class="badge badge-purple">WG: ${esc(wgPeerName)}</span>` : ""}${isFullPort ? ` <span class="badge badge-blue">全端口转发中</span>` : ""}</td>
              <td><span class="badge ${ip.family === "ipv6" ? "badge-purple" : "badge-blue"}">${esc(ip.family)}</span></td>
              <td>${ip.subnet ? `<code>${esc(ip.subnet)}</code>` : "-"}</td>
              <td>${esc(ip.interface || "-")}</td>
              <td>${ip.bound ? `<span class="badge badge-ok">已绑定</span>` : `<span class="badge badge-warn">未绑定</span>`}</td>
              <td>${esc(ip.remark || "-")}</td>
              <td class="actions">
                ${ip.bind_mode === "addr" && !ip.bound ? `<button class="btn btn-secondary btn-sm" onclick="bindIP('${esc(ip.id)}')">绑定</button>` : ""}
                ${ip.bind_mode === "addr" && ip.bound ? `<button class="btn btn-ghost btn-sm" onclick="unbindIP('${esc(ip.id)}')">解绑</button>` : ""}
                <button class="btn btn-danger btn-sm" onclick="deleteIP('${esc(ip.id)}')">删除</button>
              </td>
            </tr>
          `;
          }).join("")}
        </tbody>
      </table>
    `;
  }
}

$("btn-import-sys-ips").addEventListener("click", async () => {
  try {
    const res = await api("POST", "/api/ips/import-system");
    toast(`已导入 ${res.added_count} 条系统 IP`);
    loadIPsAndInterfaces();
  } catch (err) {
    toast(err.message, true);
  }
});

$("btn-refresh-ips").addEventListener("click", loadRulesAndIPs);

$("gen-ip-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const mode = $("gen-mode").value;
  const customList = $("gen-custom").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  try {
    const res = await api("POST", "/api/ips/generate", {
      cidr: $("gen-cidr").value.trim(),
      mode,
      count: Number($("gen-count").value) || 5,
      start_hex: $("gen-start").value.trim(),
      custom_list: customList,
      bind_mode: "addr",
      interface: $("gen-iface").value,
      auto_bind: true,
      remark: $("gen-remark").value.trim(),
    });
    const warn = res.warnings && res.warnings.length ? ` (告警: ${res.warnings[0]})` : "";
    toast(`成功抽取并绑定 ${res.added_count} 条 IP${warn}`, Boolean(warn));
    await loadRulesAndIPs();
    switchSubTab("ip-pool", "ip-sub-list");
  } catch (err) {
    toast(err.message, true);
  }
});

// WireGuard IPv6 Distribution (replaces subnet splitter)
function fmtBytes(n) {
  const num = Number(n || 0);
  if (num < 1024) return num + " B";
  if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KiB";
  if (num < 1024 * 1024 * 1024) return (num / (1024 * 1024)).toFixed(1) + " MiB";
  return (num / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
}

function fmtRelativeTime(isoOrUnix) {
  if (!isoOrUnix) return "从未握手";
  const ts = typeof isoOrUnix === "number" ? isoOrUnix * 1000 : Date.parse(isoOrUnix);
  if (!Number.isFinite(ts) || ts <= 0) return "从未握手";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

async function copyText(text, label = "内容") {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    toast(`已复制${label}`);
  } catch {
    toast("复制失败，请手动选中复制", true);
  }
}

async function loadWGStatus() {
  try {
    const data = await api("GET", "/api/wg/status");
    state.wg = data;
    renderWGPanel();
  } catch (err) {
    toast(err.message, true);
  }
}

async function loadWGPage() {
  try {
    const ifaceData = await api("GET", "/api/network/interfaces");
    state.interfaces = ifaceData.interfaces || [];
    state.primaryIPs = ifaceData.primary_ips || [];
    populateInterfaceSelects();
  } catch {
    // non-fatal; WG status still loads
  }
  await loadWGStatus();
}

function loadRulesAndIPs() {
  return Promise.all([loadRules(), loadIPsAndInterfaces()]);
}

function switchSubTab(group, targetId) {
  document.querySelectorAll(`.sub-tabs[data-group="${group}"] .sub-tab-btn`).forEach((b) => {
    b.classList.toggle("active", b.dataset.subtab === targetId);
  });
  document.querySelectorAll(`[data-group-panel="${group}"]`).forEach((p) => {
    p.classList.toggle("hidden", p.id !== targetId);
  });
}

document.querySelectorAll(".sub-tabs").forEach((bar) => {
  const group = bar.dataset.group;
  bar.querySelectorAll(".sub-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchSubTab(group, btn.dataset.subtab));
  });
});

const wgSelectedIds = new Set();

function getWGBaseURL() {
  const wg = state.wg || {};
  const cfg = wg.config || {};
  return (cfg.panel_base_url || wg.panel_base_url || window.location.origin).replace(/\/+$/, "");
}

function buildAutoDiscoveryCommand() {
  const wg = state.wg || {};
  const cfg = wg.config || {};
  if (!cfg.enroll_enabled || !cfg.enroll_secret) return "";
  const base = getWGBaseURL();
  const params = new URLSearchParams();
  params.set("token", cfg.enroll_secret);
  if ($("wg-ad-show-opts") && $("wg-ad-show-opts").checked) {
    const name = $("wg-ad-opt-name").value.trim();
    const prefix = $("wg-ad-opt-prefix").value;
    const priority = $("wg-ad-opt-priority").value;
    const mode = $("wg-ad-opt-mode").value;
    const port = $("wg-ad-opt-port").value.trim();
    const traffic = $("wg-ad-opt-traffic") ? $("wg-ad-opt-traffic").value.trim() : "";
    if (name) params.set("name", name);
    if (prefix) params.set("prefix", prefix);
    if (priority) params.set("priority", priority);
    if (mode) params.set("mode", mode);
    if (port) params.set("peer_port", port);
    if (traffic && Number(traffic) > 0) params.set("traffic_limit_gb", traffic);
  }
  return `curl -fsSL "${base}/api/wg/enroll?${params.toString()}" | sudo bash`;
}

function refreshAutoDiscoveryBox() {
  const cfg = (state.wg && state.wg.config) || {};
  const enabled = Boolean(cfg.enroll_enabled && cfg.enroll_secret);
  $("wg-ad-disabled-box").classList.toggle("hidden", enabled);
  $("wg-ad-enabled-box").classList.toggle("hidden", !enabled);
  if (enabled) {
    $("wg-ad-cmd").value = buildAutoDiscoveryCommand();
  }
}

function fillWGSettingsModal() {
  const wg = state.wg || {};
  const cfg = wg.config || {};
  const probe = cfg.prefix_probe || {};
  $("wg-enabled").checked = Boolean(cfg.enabled);
  $("wg-iface").value = cfg.interface || "wg-v6";
  $("wg-port").value = cfg.listen_port || 51820;
  $("wg-endpoint").value = cfg.endpoint || "";
  $("wg-stale-days").value = cfg.stale_days ?? 3;
  $("wg-parent-cidr").value = cfg.parent_cidr || probe.prefix || "";
  if (cfg.parent_interface && $("wg-parent-iface")) {
    $("wg-parent-iface").value = cfg.parent_interface;
  }
  $("wg-panel-url").value = cfg.panel_base_url || "";
  $("wg-enroll-enabled").checked = Boolean(cfg.enroll_enabled);
  $("wg-enroll-secret").value = cfg.enroll_secret || "";
  $("wg-enroll-secret").type = "password";
  $("btn-wg-toggle-secret").textContent = "显示";
  $("wg-enroll-prefix").value = String(cfg.enroll_default_prefix || 128);
  $("wg-enroll-priority").value = cfg.enroll_default_priority || "auto";
  $("wg-enroll-max").value = cfg.enroll_max_peers || 50;
  $("wg-enroll-traffic-limit").value = cfg.enroll_default_traffic_limit_gb > 0 ? String(cfg.enroll_default_traffic_limit_gb) : "";
  $("wg-enroll-opts").classList.toggle("hidden", !cfg.enroll_enabled);
}

function openWGSettingsModal(focusAutoDiscovery = false) {
  fillWGSettingsModal();
  if (focusAutoDiscovery && !$("wg-enroll-enabled").checked) {
    $("wg-enroll-enabled").checked = true;
    $("wg-enabled").checked = true;
    $("wg-enroll-opts").classList.remove("hidden");
  }
  $("wg-settings-modal").classList.remove("hidden");
  if (focusAutoDiscovery) {
    $("wg-enroll-secret").focus();
  }
}

function openWGAddModal() {
  const cfg = (state.wg && state.wg.config) || {};
  if (!cfg.prefix_probe || !cfg.prefix_probe.passed) {
    toast("请先点击「检测 /64 权限」通过验证后再添加节点", true);
    return;
  }
  $("wg-peer-form").reset();
  $("wg-peer-connect-mode").dispatchEvent(new Event("change"));
  refreshAutoDiscoveryBox();
  $("wg-add-modal").classList.remove("hidden");
  $("wg-peer-name").focus();
}

function getFilteredWGPeers() {
  const peers = (state.wg && state.wg.config && state.wg.config.peers) || [];
  const q = ($("wg-search") ? $("wg-search").value : "").trim().toLowerCase();
  if (!q) return peers;
  return peers.filter((p) =>
    [p.name, p.assigned_cidr, p.client_ip, p.peer_endpoint, p.remark, p.priority, p.connect_mode, p.negotiated_via, p.id]
      .some((v) => typeof v === "string" && v.toLowerCase().includes(q))
  );
}

function updateWGBatchBar() {
  const allPeers = (state.wg && state.wg.config && state.wg.config.peers) || [];
  const validIds = new Set(allPeers.map((p) => p.id));
  for (const id of Array.from(wgSelectedIds)) {
    if (!validIds.has(id)) wgSelectedIds.delete(id);
  }
  const count = wgSelectedIds.size;
  $("wg-batch-count").textContent = String(count);
  $("wg-batch-bar").classList.toggle("hidden", count === 0);
}

function renderWGPanel() {
  const wg = state.wg;
  if (!wg) return;
  const rt = wg.runtime || {};
  const cfg = wg.config || {};
  const probe = cfg.prefix_probe || {};
  const passed = Boolean(probe.passed);
  const isPrefixMode = passed && (probe.mode === "prefix" || (!probe.mode && Boolean(probe.prefix)));
  const isStaticPool = passed && probe.mode === "static_pool";
  const isNAT6 = passed && probe.mode === "nat6";
  const hasIPv4Egress = Boolean(probe.ipv4_egress_available);
  const poolStats = wg.static_pool_stats || null;

  let probeBadge = `<span class="badge badge-warn">网络未检测</span>`;
  if (probe.checked_at) {
    if (isStaticPool) {
      const avail = poolStats ? poolStats.available : (probe.static_pool_ips || []).length;
      const total = poolStats ? poolStats.total : (probe.static_pool_ips || []).length;
      probeBadge = `<span class="badge badge-ok" title="${esc(probe.message || "")}">独立 IPv6 池 (${avail}/${total} 可用)</span>`;
    } else if (isNAT6) {
      probeBadge = `<span class="badge badge-ok" title="${esc(probe.message || "")}">单 IPv6 纯出口 (NAT6)</span>`;
    } else if (isPrefixMode) {
      probeBadge = `<span class="badge badge-ok">/64 已通过 (${esc(probe.prefix)})</span>`;
    } else if (passed && hasIPv4Egress) {
      probeBadge = `<span class="badge badge-ok" title="${esc(probe.message || "")}">仅 IPv4 出口 (NAT4)</span>`;
    } else {
      probeBadge = `<span class="badge badge-err">无可用分发能力</span>`;
    }
  }
  const v4EgressBadge = passed && hasIPv4Egress && (isPrefixMode || isStaticPool || isNAT6)
    ? `<span class="badge badge-blue" title="对端缺 IPv4 时自动提供共享 IPv4 出口 (${esc(probe.ipv4_out_ip || "")})">IPv4 出口可用</span>`
    : "";
  const reservedInfo = isStaticPool && probe.reserved_host_ipv6
    ? `<span class="muted">保留默认: <code>${esc(probe.reserved_host_ipv6)}</code></span>`
    : "";
  const runBadge = rt.running
    ? `<span class="badge badge-ok">运行中 · ${esc(rt.interface)}:${esc(cfg.listen_port || 51820)}</span>`
    : `<span class="badge badge-warn">未启动</span>`;
  const toolBadge = rt.wg_installed
    ? `<span class="badge badge-blue">wg 已装${rt.ndppd_installed ? " + ndppd" : ""}</span>`
    : `<span class="badge badge-err">wg 未装</span>`;
  const adBadge = cfg.enroll_enabled && cfg.enroll_secret
    ? `<span class="badge badge-purple">自动发现已开</span>`
    : `<span class="muted">自动发现未开</span>`;
  const hints = wg.network_hints || {};
  const natV4Badge = hints.is_nat_ipv4 ? `<span class="badge badge-warn">NAT</span>` : "";

  $("wg-status-badges").innerHTML = `
    ${probeBadge}
    ${v4EgressBadge}
    ${reservedInfo}
    ${toolBadge}
    ${runBadge}
    ${adBadge}
    ${natV4Badge}
    ${cfg.endpoint ? `<span class="muted">入口: <code>${esc(cfg.endpoint)}</code>${natBadge(cfg.endpoint)}</span>` : `<span class="muted">入口: 自动协商</span>`}
    ${rt.last_error ? `<div class="alert-err" style="width:100%;margin-top:4px">${esc(rt.last_error)}</div>` : ""}
  `;

  $("btn-wg-probe").className = passed ? "btn btn-ghost btn-sm" : "btn btn-primary btn-sm";
  $("btn-wg-open-add").disabled = !passed;

  // Only full /64 prefix mode supports < /128 subnet delegation.
  const onlySingle128 = !isPrefixMode;
  ["wg-peer-prefix", "wg-enroll-prefix", "wg-ad-opt-prefix"].forEach((selId) => {
    const sel = $(selId);
    if (!sel) return;
    Array.from(sel.options).forEach((opt) => {
      if (opt.value && opt.value !== "128") {
        opt.disabled = onlySingle128;
      }
    });
    if (onlySingle128 && sel.value && sel.value !== "128") {
      sel.value = "128";
    }
  });

  const distSel = $("wg-peer-dist-mode");
  if (distSel) {
    const hasAnyV6 = isPrefixMode || isStaticPool || isNAT6;
    Array.from(distSel.options).forEach((opt) => {
      if (opt.value === "ipv6_public") opt.disabled = !hasAnyV6;
      if (opt.value === "ipv4_nat") opt.disabled = !hasIPv4Egress;
    });
  }

  if (!passed) {
    $("wg-locked-notice").innerHTML = `<strong>🔒 功能未开放：</strong>请先点击上方 <strong>「检测网络权限」</strong> 自动识别本机 IPv6 网段 / 独立 IPv6 池 / 单 IP 共享出口能力。${probe.message ? `<div style="margin-top:4px;font-size:12px;opacity:.9">${esc(probe.message)}</div>` : ""}`;
    $("wg-locked-notice").classList.remove("hidden");
  } else {
    $("wg-locked-notice").classList.add("hidden");
  }

  refreshAutoDiscoveryBox();
  updateWGBatchBar();
  renderWGPeersTable(getFilteredWGPeers(), rt.live_peers || {}, cfg.stale_days ?? 3, (cfg.peers || []).length);
}

function wgPriorityBadge(prio) {
  if (prio === "auto" || !prio) return `<span class="badge badge-ok">自动</span>`;
  if (prio === "preferred") return `<span class="badge badge-blue">优先出入</span>`;
  if (prio === "inbound_only") return `<span class="badge badge-purple">严格仅入</span>`;
  return `<span class="badge badge-warn">兜底出站</span>`;
}

function wgConnectBadge(p) {
  if (p.negotiated_via === "reverse_ipv4" || p.connect_mode === "reverse") {
    return `<span class="badge badge-warn" title="${esc(p.peer_endpoint || "")}">反向v4</span>`;
  }
  if (p.negotiated_via === "forward_ipv6") {
    return `<span class="badge badge-purple">正向v6</span>`;
  }
  if (p.negotiated_via === "forward_ipv4") {
    return `<span class="badge badge-blue">正向v4</span>`;
  }
  if (p.connect_mode === "forward") {
    return `<span class="badge badge-blue">正向</span>`;
  }
  return `<span class="badge badge-blue">自动协商</span>`;
}

function shortenIPv6CIDR(cidr) {
  const s = String(cidr || "");
  if (s.length <= 26) return s;
  const [ip, mask] = s.split("/");
  const segs = ip.split(":");
  if (segs.length > 4) {
    return `${segs.slice(0, 2).join(":")}:…:${segs[segs.length - 1]}${mask ? "/" + mask : ""}`;
  }
  return s;
}

function renderWGPeersTable(peers, liveMap, staleDays, totalCount) {
  if (!totalCount) {
    $("wg-peers-table").innerHTML = `
      <div class="km-empty-guide">
        <div class="km-empty-arrow">↱</div>
        <div style="font-size:16px;font-weight:700;color:#fff;margin-bottom:6px">还没有任何 IPv6 分发节点</div>
        <div style="font-size:13px;max-width:340px">
          点击右上角的 <strong>「+ 添加节点」</strong> 手动创建规则，或在弹窗中开启 <strong>自动发现密钥</strong> 一键批量接入多台服务器。
        </div>
      </div>
    `;
    return;
  }
  if (!peers || peers.length === 0) {
    $("wg-peers-table").innerHTML = `<p class="muted" style="padding:20px;margin:0">没有匹配搜索条件的节点</p>`;
    return;
  }

  const allChecked = peers.length > 0 && peers.every((p) => wgSelectedIds.has(p.id));
  $("wg-peers-table").innerHTML = `
    <table>
      <thead>
        <tr>
          <th style="width:36px;padding-left:14px">
            <input type="checkbox" id="wg-select-all" ${allChecked ? "checked" : ""} title="全选当前列表" />
          </th>
          <th>节点名称</th>
          <th>分配 IPv6 / 子网</th>
          <th>状态 / 连接</th>
          <th>优先度</th>
          <th>最近握手 / 流量</th>
          <th>备注</th>
          <th style="text-align:right;padding-right:14px">操作</th>
        </tr>
      </thead>
      <tbody>
        ${peers.map((p) => {
          const live = liveMap[p.public_key] || {};
          let statusBadge = `<span class="badge badge-warn">停用</span>`;
          if (p.status === "quota_exceeded") {
            statusBadge = `<span class="badge badge-err">已超流量</span>`;
          } else if (p.status === "expired") {
            statusBadge = `<span class="badge badge-err">已废弃 (${staleDays}天)</span>`;
          } else if (p.enabled && p.status === "active") {
            statusBadge = live.online
              ? `<span class="badge badge-ok">在线</span>`
              : `<span class="badge badge-blue">待握手</span>`;
          }
          const hsText = live.latest_handshake > 0
            ? fmtRelativeTime(live.latest_handshake)
            : (p.last_handshake_at ? fmtRelativeTime(p.last_handshake_at) : "从未握手");
          const lastRx = p.last_kernel_rx || 0;
          const lastTx = p.last_kernel_tx || 0;
          const liveRx = live.rx_bytes || 0;
          const liveTx = live.tx_bytes || 0;
          const counterReset = liveRx < lastRx || liveTx < lastTx;
          const totalRx = (p.traffic_used_rx || 0) + (counterReset ? liveRx : (liveRx - lastRx));
          const totalTx = (p.traffic_used_tx || 0) + (counterReset ? liveTx : (liveTx - lastTx));
          const totalUsed = totalRx + totalTx;
          const limitBytes = p.traffic_limit_bytes || 0;
          let trafficHtml = `<div class="muted" style="font-size:11px">-</div>`;
          if (limitBytes > 0) {
            const over = totalUsed >= limitBytes || p.status === "quota_exceeded";
            trafficHtml = `<div style="font-size:11px;color:${over ? "#fca5a5" : "var(--muted)"}">${esc(fmtBytes(totalUsed))} / ${esc(fmtBytes(limitBytes))}</div>`;
          } else if (totalRx || totalTx) {
            trafficHtml = `<div class="muted" style="font-size:11px">↓${esc(fmtBytes(totalRx))} / ↑${esc(fmtBytes(totalTx))}</div>`;
          }
          const checked = wgSelectedIds.has(p.id);
          return `
            <tr>
              <td style="padding-left:14px">
                <input type="checkbox" class="wg-row-check" data-id="${esc(p.id)}" ${checked ? "checked" : ""} />
              </td>
              <td>
                <button type="button" class="km-node-link" onclick="openWGPeerConfig('${esc(p.id)}')" title="点击查看完整配置与部署指令">${esc(p.name)}</button>
                ${p.auto_enrolled ? ` <span class="badge badge-purple" style="margin-left:4px">自动发现</span>` : ""}
                ${p.peer_endpoint ? `<div class="muted" style="font-size:11px;margin-top:2px">对端: <code>${esc(p.peer_endpoint)}</code></div>` : ""}
              </td>
              <td>
                <div class="km-ip-cell">
                  <code title="${esc(p.assigned_cidr)}">${esc(shortenIPv6CIDR(p.assigned_cidr))}</code>
                  ${p.dist_mode === "ipv4_nat" ? `<span class="badge badge-blue">NAT4 出口</span>` : (p.dist_mode === "ipv6_nat" ? `<span class="badge badge-purple">NAT6 出口</span>` : "")}
                  <button type="button" class="icon-btn" title="复制分配地址" onclick="copyText('${esc(p.assigned_cidr)}', '分配地址')">📋</button>
                </div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap">
                  ${statusBadge}
                  ${wgConnectBadge(p)}
                </div>
              </td>
              <td>${wgPriorityBadge(p.priority)}</td>
              <td>
                <div style="font-size:12.5px">${esc(hsText)}</div>
                ${trafficHtml}
              </td>
              <td>
                <div class="muted" title="${esc(p.remark || "")}" style="max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px">${esc(p.remark || "-")}</div>
              </td>
              <td style="text-align:right;padding-right:14px">
                <div class="km-row-actions">
                  <button type="button" class="icon-btn icon-btn-primary" title="查看部署指令与配置" onclick="openWGPeerConfig('${esc(p.id)}')">📥</button>
                  <button type="button" class="icon-btn" title="直接复制一键部署命令" onclick="copyWGPeerDeploy('${esc(p.id)}')">📋</button>
                  <button type="button" class="icon-btn" title="编辑节点" onclick="openWGEditModal('${esc(p.id)}')">✏️</button>
                  <button type="button" class="icon-btn" title="${p.enabled ? "停用节点" : "启用节点"}" onclick="toggleWGPeer('${esc(p.id)}', ${p.enabled ? "false" : "true"})">${p.enabled ? "⏸" : "▶"}</button>
                  <button type="button" class="icon-btn icon-btn-danger" title="删除节点" onclick="deleteWGPeer('${esc(p.id)}')">🗑</button>
                </div>
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;

  const selAll = $("wg-select-all");
  if (selAll) {
    selAll.addEventListener("change", () => {
      peers.forEach((p) => {
        if (selAll.checked) wgSelectedIds.add(p.id);
        else wgSelectedIds.delete(p.id);
      });
      updateWGBatchBar();
      renderWGPeersTable(peers, liveMap, staleDays, totalCount);
    });
  }
  document.querySelectorAll(".wg-row-check").forEach((cb) => {
    cb.addEventListener("change", () => {
      const id = cb.dataset.id;
      if (cb.checked) wgSelectedIds.add(id);
      else wgSelectedIds.delete(id);
      updateWGBatchBar();
      if ($("wg-select-all")) {
        $("wg-select-all").checked = peers.length > 0 && peers.every((p) => wgSelectedIds.has(p.id));
      }
    });
  });
}

window.copyWGPeerDeploy = (id) => {
  const wg = state.wg || {};
  const cfg = wg.config || {};
  const peer = (cfg.peers || []).find((x) => x.id === id);
  if (!peer) return;
  const base = getWGBaseURL();
  if (peer.download_token && !peer.auto_enrolled) {
    copyText(`curl -fsSL "${base}/api/wg/script/${peer.download_token}" | sudo bash`, `节点「${peer.name}」一键部署命令`);
    return;
  }
  if (peer.auto_enrolled && cfg.enroll_enabled && cfg.enroll_secret) {
    copyText(`curl -fsSL "${base}/api/wg/enroll?token=${cfg.enroll_secret}" | sudo bash`, "自动发现一键接入命令");
    return;
  }
  openWGPeerConfig(id);
};

window.openWGEditModal = (id) => {
  const peers = (state.wg && state.wg.config && state.wg.config.peers) || [];
  const p = peers.find((x) => x.id === id);
  if (!p) return;
  $("wg-edit-id").value = p.id;
  $("wg-edit-name").value = p.name || "";
  $("wg-edit-priority").value = p.priority || "auto";
  $("wg-edit-connect-mode").value = p.connect_mode || "auto";
  $("wg-edit-port").value = p.peer_port || 51820;
  $("wg-edit-endpoint").value = p.peer_endpoint || "";
  $("wg-edit-traffic-limit").value = p.traffic_limit_bytes > 0 ? String(Number((p.traffic_limit_bytes / (1024 * 1024 * 1024)).toFixed(3))) : "";
  $("wg-edit-remark").value = p.remark || "";
  $("wg-edit-enabled").checked = Boolean(p.enabled);
  $("wg-edit-reset-traffic").checked = false;
  $("wg-edit-modal").classList.remove("hidden");
  $("wg-edit-name").focus();
};

// Search & Header Modal triggers
$("wg-search").addEventListener("input", () => {
  if (!state.wg) return;
  const cfg = state.wg.config || {};
  const rt = state.wg.runtime || {};
  renderWGPeersTable(getFilteredWGPeers(), rt.live_peers || {}, cfg.stale_days ?? 3, (cfg.peers || []).length);
});
$("btn-wg-open-add").addEventListener("click", openWGAddModal);
$("btn-wg-open-settings").addEventListener("click", () => openWGSettingsModal(false));
$("btn-wg-add-cancel").addEventListener("click", () => $("wg-add-modal").classList.add("hidden"));
$("btn-wg-settings-cancel").addEventListener("click", () => $("wg-settings-modal").classList.add("hidden"));
$("btn-wg-edit-cancel").addEventListener("click", () => $("wg-edit-modal").classList.add("hidden"));

// Auto-Discovery section events inside Add Modal
$("btn-wg-goto-ad-settings").addEventListener("click", () => {
  $("wg-add-modal").classList.add("hidden");
  openWGSettingsModal(true);
});
$("btn-wg-ad-manage").addEventListener("click", () => {
  $("wg-add-modal").classList.add("hidden");
  openWGSettingsModal(true);
});
$("wg-ad-show-opts").addEventListener("change", () => {
  $("wg-ad-opts-panel").classList.toggle("hidden", !$("wg-ad-show-opts").checked);
  refreshAutoDiscoveryBox();
});
["wg-ad-opt-name", "wg-ad-opt-prefix", "wg-ad-opt-priority", "wg-ad-opt-mode", "wg-ad-opt-port", "wg-ad-opt-traffic"].forEach((id) => {
  $(id).addEventListener("input", refreshAutoDiscoveryBox);
  $(id).addEventListener("change", refreshAutoDiscoveryBox);
});
$("btn-copy-ad-cmd").addEventListener("click", () => {
  copyText(buildAutoDiscoveryCommand(), "自动发现一键接入指令");
});

// Auto-Discovery Key controls inside Settings Modal
$("wg-enroll-enabled").addEventListener("change", () => {
  const checked = $("wg-enroll-enabled").checked;
  $("wg-enroll-opts").classList.toggle("hidden", !checked);
  if (checked && !$("wg-enabled").checked) {
    $("wg-enabled").checked = true;
  }
});
$("btn-wg-toggle-secret").addEventListener("click", () => {
  const input = $("wg-enroll-secret");
  const showing = input.type === "text";
  input.type = showing ? "password" : "text";
  $("btn-wg-toggle-secret").textContent = showing ? "显示" : "隐藏";
});
$("btn-wg-copy-secret").addEventListener("click", () => {
  const val = $("wg-enroll-secret").value.trim();
  if (!val) {
    toast("请先保存以生成自动发现密钥", true);
    return;
  }
  copyText(val, "自动发现密钥");
});

// Batch Action Bar handlers
$("btn-wg-batch-clear").addEventListener("click", () => {
  wgSelectedIds.clear();
  renderWGPanel();
});
$("btn-wg-batch-copy-v6").addEventListener("click", () => {
  const peers = ((state.wg && state.wg.config && state.wg.config.peers) || []).filter((p) => wgSelectedIds.has(p.id));
  if (!peers.length) return;
  copyText(peers.map((p) => p.assigned_cidr).join("\n"), `${peers.length} 条 IPv6 地址`);
});
async function batchToggleWGPeers(enabled) {
  const ids = Array.from(wgSelectedIds);
  if (!ids.length) return;
  let ok = 0;
  for (const id of ids) {
    try {
      await api("PUT", `/api/wg/peers/${id}`, { enabled });
      ok++;
    } catch { /* continue */ }
  }
  toast(`已批量${enabled ? "启用" : "停用"} ${ok}/${ids.length} 个节点`);
  loadWGStatus();
}
$("btn-wg-batch-enable").addEventListener("click", () => batchToggleWGPeers(true));
$("btn-wg-batch-disable").addEventListener("click", () => batchToggleWGPeers(false));
$("btn-wg-batch-delete").addEventListener("click", async () => {
  const ids = Array.from(wgSelectedIds);
  if (!ids.length) return;
  if (!confirm(`确定批量删除选中的 ${ids.length} 个分发节点？删除后将立即断开其 WireGuard 连接并释放对应 IPv6。`)) return;
  let ok = 0;
  for (const id of ids) {
    try {
      await api("DELETE", `/api/wg/peers/${id}`);
      wgSelectedIds.delete(id);
      ok++;
    } catch { /* continue */ }
  }
  toast(`已批量删除 ${ok}/${ids.length} 个节点`);
  loadWGStatus();
});

// Backdrop click & Escape key close for WG modals
["wg-add-modal", "wg-settings-modal", "wg-edit-modal", "wg-config-modal"].forEach((id) => {
  $(id).addEventListener("click", (e) => {
    if (e.target === $(id)) $(id).classList.add("hidden");
  });
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  ["wg-add-modal", "wg-settings-modal", "wg-edit-modal", "wg-config-modal"].forEach((id) => {
    $(id).classList.add("hidden");
  });
});

$("wg-peer-connect-mode").addEventListener("change", () => {
  const isRev = $("wg-peer-connect-mode").value === "reverse";
  $("wg-peer-reverse-ep-wrap").classList.toggle("hidden", !isRev);
  $("wg-peer-reverse-port-wrap").classList.toggle("hidden", !isRev);
});

$("btn-wg-probe").addEventListener("click", async () => {
  const btn = $("btn-wg-probe");
  btn.disabled = true;
  btn.textContent = "检测中...";
  try {
    const res = await api("POST", "/api/wg/probe", {
      prefix: $("wg-parent-cidr").value.trim() || $("gen-cidr").value.trim(),
      interface: $("wg-parent-iface").value || $("gen-iface").value,
    });
    if (res.probe && res.probe.passed) {
      toast("检测通过！已开放 IPv6 WireGuard 分发功能");
    } else {
      toast((res.probe && res.probe.message) || "未检测到完整的 IPv6 网段权限", true);
    }
    await loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "检测 /64 权限";
  }
});

async function saveWGConfig(rotateSecret = false, closeOnSuccess = true) {
  const enrollEnabled = $("wg-enroll-enabled").checked;
  const enabled = enrollEnabled ? true : $("wg-enabled").checked;
  const enrollTrafficRaw = $("wg-enroll-traffic-limit").value.trim();
  const payload = {
    enabled,
    interface: $("wg-iface").value.trim() || "wg-v6",
    listen_port: Number($("wg-port").value) || 51820,
    endpoint: $("wg-endpoint").value.trim(),
    panel_base_url: $("wg-panel-url").value.trim(),
    parent_cidr: $("wg-parent-cidr").value.trim(),
    parent_interface: $("wg-parent-iface").value,
    stale_days: Number($("wg-stale-days").value),
    enroll_enabled: enrollEnabled,
    rotate_enroll_secret: rotateSecret,
    enroll_default_prefix: Number($("wg-enroll-prefix").value) || 128,
    enroll_default_priority: $("wg-enroll-priority").value || "auto",
    enroll_max_peers: Number($("wg-enroll-max").value) || 50,
    enroll_default_traffic_limit_gb: enrollTrafficRaw === "" ? 0 : (Number(enrollTrafficRaw) || 0),
  };
  if (!rotateSecret) {
    const customSec = $("wg-enroll-secret").value.trim();
    if (customSec) payload.enroll_secret = customSec;
  }
  try {
    const res = await api("PUT", "/api/wg/config", payload);
    if (res.apply_warning) toast("配置已保存，告警: " + res.apply_warning, true);
    else toast(rotateSecret ? "自动发现密钥已重置" : "WireGuard 配置已保存并生效");
    await loadWGStatus();
    if (rotateSecret) {
      fillWGSettingsModal();
    } else if (closeOnSuccess) {
      $("wg-settings-modal").classList.add("hidden");
    }
  } catch (err) {
    toast(err.message, true);
  }
}

$("wg-settings-form").addEventListener("submit", (e) => {
  e.preventDefault();
  saveWGConfig(false, true);
});
$("btn-rotate-enroll").addEventListener("click", () => {
  if (!confirm("确定随机重置自动发现密钥？旧密钥将立即失效（已接入节点不受影响）。")) return;
  saveWGConfig(true, false);
});

$("btn-wg-refresh").addEventListener("click", loadWGStatus);
$("btn-wg-prune").addEventListener("click", async () => {
  try {
    const res = await api("POST", "/api/wg/peers/prune-expired");
    toast(`已清理 ${res.removed_count || 0} 个已废弃节点`);
    loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  }
});

$("wg-peer-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const connectMode = $("wg-peer-connect-mode").value || "auto";
  const trafficRaw = $("wg-peer-traffic-limit").value.trim();
  try {
    const res = await api("POST", "/api/wg/peers", {
      name: $("wg-peer-name").value.trim(),
      dist_mode: $("wg-peer-dist-mode") ? ($("wg-peer-dist-mode").value || "auto") : "auto",
      prefix_len: Number($("wg-peer-prefix").value) || 128,
      priority: $("wg-peer-priority").value || "auto",
      connect_mode: connectMode,
      peer_endpoint: connectMode === "reverse" ? $("wg-peer-endpoint").value.trim() : "",
      peer_port: Number($("wg-peer-port").value) || 51820,
      traffic_limit_gb: trafficRaw === "" ? 0 : (Number(trafficRaw) || 0),
      remark: $("wg-peer-remark").value.trim(),
    });
    $("wg-peer-form").reset();
    $("wg-peer-connect-mode").dispatchEvent(new Event("change"));
    $("wg-add-modal").classList.add("hidden");
    if (res.apply_warning) toast("节点已创建，告警: " + res.apply_warning, true);
    else toast("节点已创建，正在打开部署命令");
    await loadWGStatus();
    if (res.peer && res.peer.id) {
      openWGPeerConfig(res.peer.id);
    }
  } catch (err) {
    toast(err.message, true);
  }
});

$("wg-edit-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = $("wg-edit-id").value;
  if (!id) return;
  const trafficRaw = $("wg-edit-traffic-limit").value.trim();
  try {
    const res = await api("PUT", `/api/wg/peers/${id}`, {
      name: $("wg-edit-name").value.trim(),
      priority: $("wg-edit-priority").value || "auto",
      connect_mode: $("wg-edit-connect-mode").value || "auto",
      peer_port: Number($("wg-edit-port").value) || 51820,
      peer_endpoint: $("wg-edit-endpoint").value.trim(),
      traffic_limit_gb: trafficRaw === "" ? 0 : (Number(trafficRaw) || 0),
      reset_traffic: $("wg-edit-reset-traffic").checked,
      remark: $("wg-edit-remark").value.trim(),
      enabled: $("wg-edit-enabled").checked,
    });
    $("wg-edit-modal").classList.add("hidden");
    if (res.apply_warning) toast("节点已更新，告警: " + res.apply_warning, true);
    else toast("节点配置已更新");
    loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  }
});

window.openWGPeerConfig = async (id) => {
  try {
    const data = await api("GET", `/api/wg/peers/${id}/config`);
    $("wg-modal-title").textContent = `节点「${data.peer_name}」IPv6 WireGuard 接入配置`;
    const modeLabel = data.negotiated_via || data.connect_mode || "auto";
    const limitLabel = data.traffic_limit_bytes > 0 ? ` | 流量限制: ${fmtBytes(data.traffic_limit_bytes)}` : "";
    $("wg-modal-meta").textContent = `分配地址: ${data.assigned_cidr} | 优先度: ${data.priority} | 连接方式: ${modeLabel}${limitLabel}${data.auto_enrolled ? " | 自动发现接入" : ""}`;
    if (data.online_cmd) {
      $("wg-modal-online").textContent = data.online_cmd;
      $("wg-modal-online-wrap").classList.remove("hidden");
    } else {
      $("wg-modal-online-wrap").classList.add("hidden");
    }
    $("wg-modal-conf").textContent = data.client_config || "";
    $("wg-modal-script").textContent = data.install_script || "";
    $("wg-config-modal").classList.remove("hidden");
  } catch (err) {
    toast(err.message, true);
  }
};

$("btn-wg-copy-online").addEventListener("click", () => copyText($("wg-modal-online").textContent, "在线安装/协商命令"));
$("btn-wg-copy-conf").addEventListener("click", () => copyText($("wg-modal-conf").textContent, "wg-v6.conf 配置"));
$("btn-wg-copy-script").addEventListener("click", () => copyText($("wg-modal-script").textContent, "离线安装脚本"));
$("btn-wg-modal-close").addEventListener("click", () => $("wg-config-modal").classList.add("hidden"));

window.toggleWGPeer = async (id, enabled) => {
  try {
    const res = await api("PUT", `/api/wg/peers/${id}`, { enabled });
    if (res.apply_warning) toast("状态已更新，告警: " + res.apply_warning, true);
    else toast(enabled ? "节点已启用（存活计时已刷新）" : "节点已停用");
    loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  }
};

window.deleteWGPeer = async (id) => {
  if (!confirm("确定删除该分发节点？删除后将立即断开其 WireGuard 连接并释放对应 IPv6。")) return;
  try {
    await api("DELETE", `/api/wg/peers/${id}`);
    wgSelectedIds.delete(id);
    toast("节点已删除");
    loadWGStatus();
  } catch (err) {
    toast(err.message, true);
  }
};

window.bindIP = async (id) => {
  try {
    await api("POST", `/api/ips/${id}/bind`);
    toast("绑定成功");
    loadIPsAndInterfaces();
  } catch (err) { toast(err.message, true); }
};
window.unbindIP = async (id) => {
  try {
    await api("POST", `/api/ips/${id}/unbind`);
    toast("解绑成功");
    loadIPsAndInterfaces();
  } catch (err) { toast(err.message, true); }
};
window.deleteIP = async (id) => {
  if (!confirm("确定删除该 IP？如果是面板绑定的 IP 将同时从网卡解绑。")) return;
  try {
    await api("DELETE", `/api/ips/${id}`);
    toast("已删除");
    loadIPsAndInterfaces();
  } catch (err) { toast(err.message, true); }
};

// Rules
function getListenIPRisk(listenIP) {
  const ip = String(listenIP || "").trim();
  const primaryMap = getPrimaryIPMap();
  if (primaryMap.has(ip)) {
    const p = primaryMap.get(ip);
    const natPart = isNATIPv4(p.address) ? " · NAT" : "";
    return {
      risky: true,
      label: `${p.address}（主IP${natPart} · ${(p.family || "").toUpperCase()}${p.interface ? " · " + p.interface : ""}）`,
    };
  }
  const existingItem = (state.ips || []).find((x) => x.address === ip && x.bind_mode === "existing");
  if (existingItem) {
    const natPart = isNATIPv4(existingItem.address) ? " · NAT" : "";
    return {
      risky: true,
      label: `${existingItem.address}（主IP${natPart} · ${(existingItem.family || "").toUpperCase()}）`,
    };
  }
  if (ip === "" || ip === "0.0.0.0" || ip === "::") {
    return {
      risky: true,
      label: `${ip || "::"}（全地址通配监听，包含服务器主 IP）`,
    };
  }
  return { risky: false, label: ip };
}

function getProtectedPortsSummary(extraExclude) {
  const ports = new Set();
  const st = state.settings;
  if (st) {
    if (st.ssh_port) ports.add(st.ssh_port);
    if (st.panel_port) ports.add(st.panel_port);
    (st.protected_ports || []).forEach((p) => { if (p) ports.add(p); });
  } else {
    ports.add(22);
    ports.add(8090);
  }
  String(extraExclude || "").split(",").forEach((x) => {
    const n = Number(x.trim());
    if (Number.isInteger(n) && n >= 1 && n <= 65535) ports.add(n);
  });
  return Array.from(ports).sort((a, b) => a - b).join(", ");
}

function updatePrimaryAllPortWarning() {
  const warnEl = $("rule-primary-all-warn");
  if (!warnEl) return;
  const mode = $("rule-port-mode").value;
  const listenIP = $("rule-listen-ip").value.trim();
  const risk = getListenIPRisk(listenIP);
  if (mode === "all" && risk.risky) {
    const excluded = getProtectedPortsSummary($("rule-exclude-ports").value);
    warnEl.innerHTML = `<strong>⚠️ 高风险提示：</strong>当前监听地址为 <code>${esc(risk.label)}</code>，且端口模式为 <strong>全部端口 (1-65535)</strong>。除受保护端口（<code>${esc(excluded)}</code>）外，该主 IP 的其余全部入站端口都将转发到目标地址，可能影响本机其他服务，保存时需二次确认。`;
    warnEl.classList.remove("hidden");
  } else {
    warnEl.classList.add("hidden");
    warnEl.innerHTML = "";
  }
}

function confirmPrimaryAllPortRisk(listenIP, excludePorts) {
  const risk = getListenIPRisk(listenIP);
  const excluded = getProtectedPortsSummary(excludePorts);
  const modal = $("risk-modal");
  $("risk-modal-body").innerHTML = `
    <p style="margin:0 0 8px">你正在为 <code>${esc(risk.label)}</code> 配置 <strong>全部端口 (1-65535)</strong> 转发规则：</p>
    <ul style="margin:0 0 8px;padding-left:18px">
      <li>除已保护/排除端口（<code>${esc(excluded)}</code>）外，该主 IP 的所有其余端口流量都将被 DNAT 转发。</li>
      <li>如果该主 IP 上运行了其他本机服务（如 Web/数据库/自建代理），将会被劫持或无法直连；若 SSH 端口不在保护列表中，可能导致失联。</li>
    </ul>
    <p style="margin:0;color:#fde68a">请确认受保护端口无误，并确认你确实要对主 IP 启用全端口转发。</p>
  `;
  modal.classList.remove("hidden");

  return new Promise((resolve) => {
    const btnCancel = $("btn-risk-cancel");
    const btnConfirm = $("btn-risk-confirm");
    const cleanup = (ok) => {
      modal.classList.add("hidden");
      btnCancel.removeEventListener("click", onCancel);
      btnConfirm.removeEventListener("click", onConfirm);
      modal.removeEventListener("click", onBackdrop);
      document.removeEventListener("keydown", onKey);
      resolve(ok);
    };
    const onCancel = () => cleanup(false);
    const onConfirm = () => cleanup(true);
    const onBackdrop = (e) => { if (e.target === modal) cleanup(false); };
    const onKey = (e) => { if (e.key === "Escape") cleanup(false); };

    btnCancel.addEventListener("click", onCancel);
    btnConfirm.addEventListener("click", onConfirm);
    modal.addEventListener("click", onBackdrop);
    document.addEventListener("keydown", onKey);
  });
}

function updateRulePortUI() {
  const mode = $("rule-port-mode").value;
  $("rule-listen-port-wrap").classList.toggle("hidden", mode === "all");
  $("rule-remote-port-wrap").classList.toggle("hidden", mode !== "single");
  if (mode === "single") {
    $("rule-listen-port-label").textContent = "监听端口（如 8080）";
    $("rule-listen-port").placeholder = "8080";
  } else if (mode === "list") {
    $("rule-listen-port-label").textContent = "端口列表（逗号分隔，如 80,443,8443）";
    $("rule-listen-port").placeholder = "80,443,8443";
  } else if (mode === "range") {
    $("rule-listen-port-label").textContent = "端口段（如 10000-10100）";
    $("rule-listen-port").placeholder = "10000-10100";
  }
  updatePrimaryAllPortWarning();
}
$("rule-port-mode").addEventListener("change", updateRulePortUI);
$("rule-exclude-ports").addEventListener("input", updatePrimaryAllPortWarning);
setupComboPicker("rule-listen-ip", "rule-listen-ip-menu", updatePrimaryAllPortWarning, "listen");
setupComboPicker("rule-through-ip", "rule-through-ip-menu", null, "through");

$("btn-new-rule").addEventListener("click", () => {
  $("rule-editor-title").textContent = "新增转发规则";
  $("rule-id").value = "";
  $("rule-form").reset();
  $("rule-enabled").checked = true;
  updateRulePortUI();
  $("rule-editor").classList.remove("hidden");
});

$("btn-cancel-rule").addEventListener("click", () => {
  $("rule-editor").classList.add("hidden");
});

async function loadRules() {
  try {
    const [ruleData, ipData, ifaceData, settingsData, wgData] = await Promise.all([
      api("GET", "/api/rules"),
      api("GET", "/api/ips"),
      api("GET", "/api/network/interfaces"),
      api("GET", "/api/settings"),
      api("GET", "/api/wg/status").catch(() => null),
    ]);
    state.rules = ruleData.rules || [];
    state.ips = ipData.managed_ips || [];
    state.interfaces = ifaceData.interfaces || [];
    state.primaryIPs = ifaceData.primary_ips || [];
    state.settings = settingsData || null;
    if (wgData) state.wg = wgData;
    renderRulesTable();
    renderIPTables();
    updatePrimaryAllPortWarning();
  } catch (err) {
    toast(err.message, true);
  }
}

function renderRulesTable() {
  if (state.rules.length === 0) {
    $("rules-table").innerHTML = `<p class="muted">暂无转发规则，点击右上角“+ 新增转发规则”开始配置</p>`;
    return;
  }
  const primaryMap = getPrimaryIPMap();
  const portLabel = (r) => {
    if (r.port_mode === "all") return `<span class="badge badge-purple">全端口 (1-65535)</span>`;
    if (r.port_mode === "single") {
      const rp = r.remote_port || r.listen_port;
      return `<code>${esc(r.listen_port)} → ${esc(rp)}</code>`;
    }
    return `<code>${esc(r.listen_port)}</code>`;
  };
  $("rules-table").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>状态</th>
          <th>名称</th>
          <th>引擎</th>
          <th>入口监听 IP</th>
          <th>端口</th>
          <th>出口 IP (through)</th>
          <th>转发目标</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        ${state.rules.map((r) => {
          const listenVal = r.listen_ip || "::";
          const isPrimaryListen = primaryMap.has(listenVal);
          return `
          <tr>
            <td>${r.enabled ? `<span class="badge badge-ok">启用</span>` : `<span class="badge badge-warn">停用</span>`}</td>
            <td><strong>${esc(r.name)}</strong><div class="muted" style="font-size:11px">${esc(r.protocol)}</div></td>
            <td><span class="badge ${r.resolved_engine === "nftables" ? "badge-purple" : "badge-blue"}">${esc(r.resolved_engine || r.engine)}</span></td>
            <td><code>${esc(listenVal)}</code>${isPrimaryListen ? ` <span class="badge badge-ok">主IP</span>` : ""}${natBadge(listenVal)}</td>
            <td>${portLabel(r)}</td>
            <td>${r.through_ip ? `<code>${esc(r.through_ip)}</code>${natBadge(r.through_ip)}` : `<span class="muted">默认</span>`}</td>
            <td>
              <code>${esc(r.remote_host)}</code>
              ${r.resolved_remote && r.resolved_remote !== r.remote_host ? `<div class="muted" style="font-size:11px">DDNS: ${esc(r.resolved_remote)}</div>` : ""}
            </td>
            <td class="actions">
              <button class="btn btn-secondary btn-sm" onclick="editRule('${esc(r.id)}')">编辑</button>
              <button class="btn btn-ghost btn-sm" onclick="toggleRule('${esc(r.id)}')">${r.enabled ? "停用" : "启用"}</button>
              <button class="btn btn-danger btn-sm" onclick="deleteRule('${esc(r.id)}')">删除</button>
            </td>
          </tr>
        `;
        }).join("")}
      </tbody>
    </table>
  `;
}

$("rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = $("rule-id").value;
  const payload = {
    name: $("rule-name").value.trim(),
    enabled: $("rule-enabled").checked,
    engine: $("rule-engine").value,
    protocol: $("rule-proto").value,
    port_mode: $("rule-port-mode").value,
    listen_ip: $("rule-listen-ip").value.trim(),
    listen_port: $("rule-listen-port").value.trim(),
    remote_host: $("rule-remote-host").value.trim(),
    remote_port: $("rule-remote-port").value.trim(),
    through_ip: $("rule-through-ip").value.trim(),
    exclude_ports: $("rule-exclude-ports").value.trim(),
  };

  if (payload.port_mode === "all" && getListenIPRisk(payload.listen_ip).risky) {
    const confirmed = await confirmPrimaryAllPortRisk(payload.listen_ip, payload.exclude_ports);
    if (!confirmed) return;
  }

  try {
    const res = id
      ? await api("PUT", `/api/rules/${id}`, payload)
      : await api("POST", "/api/rules", payload);
    $("rule-editor").classList.add("hidden");
    if (res.apply_warning) toast("规则已保存，引擎告警: " + res.apply_warning, true);
    else toast("规则已保存并生效");
    loadRules();
  } catch (err) {
    toast(err.message, true);
  }
});

window.editRule = (id) => {
  const r = state.rules.find((x) => x.id === id);
  if (!r) return;
  $("rule-editor-title").textContent = "编辑转发规则";
  $("rule-id").value = r.id;
  $("rule-name").value = r.name;
  $("rule-engine").value = r.engine || "auto";
  $("rule-proto").value = r.protocol || "tcp+udp";
  $("rule-port-mode").value = r.port_mode || "single";
  $("rule-listen-ip").value = r.listen_ip || "";
  $("rule-listen-port").value = r.listen_port || "";
  $("rule-remote-host").value = r.remote_host || "";
  $("rule-remote-port").value = r.remote_port || "";
  $("rule-through-ip").value = r.through_ip || "";
  $("rule-exclude-ports").value = r.exclude_ports || "";
  $("rule-enabled").checked = Boolean(r.enabled);
  updateRulePortUI();
  $("rule-editor").classList.remove("hidden");
};

window.toggleRule = async (id) => {
  const r = state.rules.find((x) => x.id === id);
  if (!r) return;
  const nextEnabled = !r.enabled;
  if (nextEnabled && r.port_mode === "all" && getListenIPRisk(r.listen_ip).risky) {
    const confirmed = await confirmPrimaryAllPortRisk(r.listen_ip, r.exclude_ports);
    if (!confirmed) return;
  }
  try {
    const res = await api("PUT", `/api/rules/${id}`, { ...r, enabled: nextEnabled });
    if (res.apply_warning) toast("状态已切换，引擎告警: " + res.apply_warning, true);
    else toast("规则状态已更新");
    loadRules();
  } catch (err) { toast(err.message, true); }
};

window.deleteRule = async (id) => {
  if (!confirm("确定删除该转发规则？")) return;
  try {
    await api("DELETE", `/api/rules/${id}`);
    toast("规则已删除");
    loadRules();
  } catch (err) { toast(err.message, true); }
};

// Configs & Logs
async function loadConfigs() {
  try {
    const data = await api("GET", "/api/engine/configs");
    $("preview-realm").textContent = data.realm_toml || "# 暂无 realm 配置";
    $("preview-nft").textContent = data.nft_script || "# 暂无 nftables 配置";
    $("preview-logs").textContent = data.realm_logs || "(暂无日志)";
  } catch (err) {
    toast(err.message, true);
  }
}
$("btn-refresh-configs").addEventListener("click", loadConfigs);

// Settings & Software Management
let softwareBusyId = "";
let softwareChecking = false;

async function loadSoftware(forceCheck = false) {
  if (forceCheck && softwareChecking) return;
  const checkBtn = $("btn-check-software");
  if (forceCheck) {
    softwareChecking = true;
    if (checkBtn) {
      checkBtn.disabled = true;
      checkBtn.textContent = "检查中...";
    }
  }
  try {
    const data = await api("GET", forceCheck ? "/api/software?check=1" : "/api/software");
    const items = data.items || [];
    state.softwareItems = items;
    renderSoftwareTable(items);
    if (forceCheck) {
      const updatable = items.filter((it) => it.installed && it.update_available).length;
      if (updatable > 0) {
        toast(`检查完成：发现 ${updatable} 项软件可更新`);
      } else if (data.check_warning) {
        toast(`检查完成，部分在线源检测失败: ${data.check_warning}`, true);
      } else {
        toast("检查完成：所有已安装软件均为最新版本");
      }
    }
  } catch (err) {
    toast(err.message, true);
  } finally {
    if (forceCheck) {
      softwareChecking = false;
      if (checkBtn) {
        checkBtn.disabled = false;
        checkBtn.textContent = "检查更新";
      }
    }
  }
}

function renderSoftwareTable(items) {
  if (!items || items.length === 0) {
    $("software-table").innerHTML = `<p class="muted">暂无可管理的软件项</p>`;
    return;
  }
  $("software-table").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>软件名称</th>
          <th>用途说明</th>
          <th>安装状态 / 版本</th>
          <th style="text-align:right">操作</th>
        </tr>
      </thead>
      <tbody>
        ${items.map((item) => {
          const busy = softwareBusyId === item.id;
          const canUpdate = Boolean(item.installed && item.update_available);
          const updateBadge = canUpdate
            ? ` <span class="badge badge-purple">可更新${item.latest_version ? ` → ${esc(item.latest_version)}` : ""}</span>`
            : (item.installed && item.latest_version ? ` <span class="muted" style="font-size:11px;margin-left:4px">已是最新</span>` : "");
          const statusBadge = item.installed
            ? `<span class="badge badge-ok">已安装</span>${item.running ? ` <span class="badge badge-blue">运行中</span>` : ""}${updateBadge}`
            : `<span class="badge badge-warn">未安装</span>`;
          const showPrimaryBtn = !item.installed || canUpdate;
          const actionLabel = item.installed ? "更新" : "安装";
          return `
            <tr>
              <td>
                <strong>${esc(item.name)}</strong>
                <div class="muted" style="font-size:11px"><code>${esc(item.id)}</code>${item.path ? ` · <code>${esc(item.path)}</code>` : ""}</div>
              </td>
              <td class="muted" style="font-size:12.5px">${esc(item.description)}</td>
              <td>
                <div>${statusBadge}</div>
                ${item.version ? `<div class="muted" style="font-size:11px;margin-top:3px">${esc(item.version)}</div>` : ""}
                ${(!item.installed && item.latest_version) ? `<div class="muted" style="font-size:11px;margin-top:3px">可用版本: ${esc(item.latest_version)}</div>` : ""}
              </td>
              <td style="text-align:right;white-space:nowrap">
                <div class="actions" style="justify-content:flex-end">
                  ${showPrimaryBtn ? `<button type="button" class="btn ${item.installed ? "btn-secondary" : "btn-primary"} btn-sm" ${busy ? "disabled" : ""} onclick="installSoftware('${esc(item.id)}', '${esc(item.name)}', ${item.installed ? "true" : "false"})">${busy ? "处理中..." : actionLabel}</button>` : ""}
                  ${item.installed ? `<button type="button" class="btn btn-danger btn-sm" ${busy ? "disabled" : ""} onclick="uninstallSoftware('${esc(item.id)}', '${esc(item.name)}')">卸载</button>` : ""}
                </div>
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;
}

window.installSoftware = async (id, name, isUpdate = false) => {
  if (softwareBusyId) return;
  const verb = isUpdate ? "更新" : "安装";
  softwareBusyId = id;
  if (state.softwareItems) renderSoftwareTable(state.softwareItems);
  toast(`正在${verb} ${name}，请稍候...`);
  try {
    const res = await api("POST", `/api/software/${encodeURIComponent(id)}/install`);
    if (res.apply_warning) {
      toast(`${name} ${verb}完成，启动告警: ${res.apply_warning}`, true);
    } else {
      toast(`${name} ${verb}完成${res.version ? ` (${res.version})` : ""}`);
    }
    if (res.items) {
      state.softwareItems = res.items;
      renderSoftwareTable(res.items);
    } else {
      await loadSoftware(false);
    }
  } catch (err) {
    toast(`${name} ${verb}失败: ${err.message}`, true);
  } finally {
    softwareBusyId = "";
    loadSoftware(false);
  }
};

window.uninstallSoftware = async (id, name) => {
  if (softwareBusyId) return;
  const extraWarn = id === "nftables"
    ? "\n⚠️ 卸载 nftables 会停止所有全端口内核转发规则。"
    : (id === "wireguard-tools" ? "\n⚠️ 卸载 wireguard-tools 会停止当前 WireGuard IPv6 分发隧道。" : "");
  if (!confirm(`确定卸载「${name}」吗？${extraWarn}`)) return;
  softwareBusyId = id;
  if (state.softwareItems) renderSoftwareTable(state.softwareItems);
  toast(`正在卸载 ${name}，请稍候...`);
  try {
    const res = await api("POST", `/api/software/${encodeURIComponent(id)}/uninstall`);
    toast(`${name} 已卸载`);
    if (res.items) {
      state.softwareItems = res.items;
      renderSoftwareTable(res.items);
    } else {
      await loadSoftware(false);
    }
  } catch (err) {
    toast(`${name} 卸载失败: ${err.message}`, true);
  } finally {
    softwareBusyId = "";
    loadSoftware(false);
  }
};

$("btn-check-software").addEventListener("click", () => loadSoftware(true));
$("btn-refresh-software").addEventListener("click", () => loadSoftware(false));

async function loadSettings() {
  loadSoftware();
  try {
    const s = await api("GET", "/api/settings");
    state.settings = s;
    const ver = s.panel_version || "dev";
    $("set-panel-version").textContent = `面板版本: ${ver}`;
    $("set-panel-runtime").textContent = [s.os_arch, s.go_version].filter(Boolean).join(" · ");
    if ($("sidebar-version")) {
      $("sidebar-version").textContent = `Realm + nftables · ${ver}`;
    }
    const mergedProtected = Array.from(new Set([
      ...(s.protected_ports || []),
      ...(s.ssh_port ? [s.ssh_port] : []),
    ].filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535))).sort((a, b) => a - b);
    $("set-protected-ports").value = mergedProtected.join(",");
    $("set-realm-path").value = s.realm_binary_path || "/usr/local/bin/realm";
    $("set-dns-mode").value = s.realm_dns_mode || "ipv4_and_ipv6";
    $("set-log-level").value = s.realm_log_level || "warn";
    $("set-ddns-sec").value = s.ddns_interval_sec || 60;
    $("set-auto-boot").checked = Boolean(s.auto_apply_on_boot);
    $("set-cur-pass").value = "";
    $("set-new-user").value = "";
    $("set-new-pass").value = "";
  } catch (err) {
    toast(err.message, true);
  }
}

$("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const protectedPorts = $("set-protected-ports").value
    .split(",")
    .map((x) => Number(x.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  try {
    const res = await api("PUT", "/api/settings", {
      protected_ports: protectedPorts,
      realm_binary_path: $("set-realm-path").value.trim(),
      realm_dns_mode: $("set-dns-mode").value,
      realm_log_level: $("set-log-level").value,
      ddns_interval_sec: Number($("set-ddns-sec").value) || 60,
      auto_apply_on_boot: $("set-auto-boot").checked,
      current_password: $("set-cur-pass").value,
      new_username: $("set-new-user").value.trim(),
      new_password: $("set-new-pass").value,
    });
    if (res.relogin_required || res.session_rotated) {
      $("set-cur-pass").value = "";
      $("set-new-user").value = "";
      $("set-new-pass").value = "";
      $("login-pass").value = "";
      showLogin();
      $("login-error").textContent = "管理员凭据已修改，请使用新密码重新登录";
      $("login-error").classList.remove("hidden");
      $("login-user").focus();
      return;
    }
    toast("设置已保存并重新应用引擎");
    loadSettings();
  } catch (err) {
    toast(err.message, true);
  }
});

async function loadAll() {
  const tab = getTabFromLocation();
  await activateTab(tab, { historyMode: "replace", load: true });
  if (tab === "dashboard") {
    await loadIPsAndInterfaces();
  } else if (tab !== "settings") {
    api("GET", "/api/status")
      .then((statusData) => {
        if (statusData.panel_version && $("sidebar-version")) {
          $("sidebar-version").textContent = `Realm + nftables · ${statusData.panel_version}`;
        }
      })
      .catch(() => {});
  }
}

// Init
(async function init() {
  try {
    const me = await api("GET", "/api/me");
    if (me.authenticated) {
      showApp();
      await loadAll();
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
})();
