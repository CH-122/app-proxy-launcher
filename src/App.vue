<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";

interface AppEntry {
  id: string;
  name: string;
  exePath: string;
  args: string;
  workingDir: string;
  iconBase64: string | null;
  addedAt: number;
  autoProxy: boolean;
}

interface AppConfig {
  proxyAddr: string;
  autoWatch: boolean;
  quickLaunchShortcut: string;
  apps: AppEntry[];
}

interface InstalledAppItem {
  name: string;
  appPath: string;
  exePath: string;
  isElectron: boolean;
}

interface PlatformInfo {
  os: string;
  supportsAutoWatch: boolean;
  autoWatchMode: string;
  supportsInstalledAppScan: boolean;
  defaultShortcut: string;
}

type ProxyState = "stopped" | "proxied" | "unproxied" | "proxy_mismatch";

interface ProcessStatus {
  running: boolean;
  processCount: number;
  rootPid: number | null;
  proxyState: ProxyState;
  activeProxyAddr: string | null;
}

interface LaunchResult {
  pid: number;
  arch: string;
  restarted: boolean;
  alreadyProxied: boolean;
}

interface TakeoverBatchResult {
  succeeded: number;
  failed: string[];
}

interface LogEntry {
  id: number;
  timestampMs: number;
  level: "info" | "warn" | "error";
  source: string;
  message: string;
}

interface LogSnapshot {
  entries: LogEntry[];
  unreadWarnings: number;
  logAddr: string | null;
}

interface ToastItem {
  id: number;
  kind: "success" | "error" | "info";
  message: string;
}

type DrawerTab = "proxy" | "apps" | "logs";

const apps = ref<AppEntry[]>([]);
const proxyAddr = ref("127.0.0.1:7897");
const savedProxyAddr = ref("127.0.0.1:7897");
const autoWatch = ref(true);
const quickLaunchShortcut = ref("Alt+Space");
const savedQuickLaunchShortcut = ref("Alt+Space");
const platformInfo = ref<PlatformInfo>({
  os: "windows",
  supportsAutoWatch: true,
  autoWatchMode: "inject",
  supportsInstalledAppScan: false,
  defaultShortcut: "Alt+Space",
});
const statuses = ref<Record<string, ProcessStatus>>({});
const launchingIds = ref<Record<string, boolean>>({});
const isTakingOverAll = ref(false);
const isDragging = ref(false);
const isTestingProxy = ref(false);
const proxyConnected = ref(false);
const proxyLatencyMs = ref<number | null>(null);
const proxyTestError = ref<string | null>(null);

const appPickerOpen = ref(false);
const installedApps = ref<InstalledAppItem[]>([]);
const installedSearch = ref("");
const selectedAppPaths = ref<string[]>([]);
const isScanningApps = ref(false);
const isAddingSelected = ref(false);
const pickerSearchInput = ref<HTMLInputElement | null>(null);

const editingApp = ref<AppEntry | null>(null);
const editName = ref("");
const editArgs = ref("");
const editWorkingDir = ref("");

const drawerOpen = ref(false);
const drawerTab = ref<DrawerTab>("logs");
const logEntries = ref<LogEntry[]>([]);
const unreadWarnings = ref(0);
const udpLogAddr = ref<string | null>(null);
const logFilter = ref<"all" | "warn">("all");

const toasts = ref<ToastItem[]>([]);
let nextToastId = 1;
let pollTimer: number | null = null;
let healthTimer: number | null = null;
let unlistenDragDrop: (() => void) | null = null;
let unlistenAppsUpdated: UnlistenFn | null = null;

const isMac = computed(() => platformInfo.value.os === "macos");
const isRestartAutoWatch = computed(() => platformInfo.value.autoWatchMode === "restart");

const shortcutDirty = computed(
  () =>
    quickLaunchShortcut.value.trim().length > 0 &&
    quickLaunchShortcut.value.trim() !== savedQuickLaunchShortcut.value
);

const savedExeSet = computed(() => {
  const set = new Set<string>();
  for (const app of apps.value) {
    set.add(isMac.value ? app.exePath : app.exePath.toLowerCase());
  }
  return set;
});

const filteredInstalledApps = computed(() => {
  const q = installedSearch.value.trim().toLowerCase();
  return installedApps.value
    .filter(
      (item) =>
        !q ||
        item.name.toLowerCase().includes(q) ||
        item.appPath.toLowerCase().includes(q)
    )
    .map((item) => ({
      ...item,
      alreadyAdded: savedExeSet.value.has(
        isMac.value ? item.exePath : item.exePath.toLowerCase()
      ),
    }));
});

const unproxiedApps = computed(() =>
  apps.value.filter((app) => {
    const st = statuses.value[app.id];
    return (
      st?.running &&
      (st.proxyState === "unproxied" || st.proxyState === "proxy_mismatch")
    );
  })
);

const runningSummary = computed(() => {
  let runningApps = 0;
  let totalProcesses = 0;
  for (const st of Object.values(statuses.value)) {
    if (st.running && st.proxyState === "proxied") {
      runningApps += 1;
      totalProcesses += st.processCount;
    }
  }
  return { runningApps, totalProcesses };
});

const proxyDirty = computed(() => proxyAddr.value.trim() !== savedProxyAddr.value);

const bottomStatus = computed(() => {
  if (!proxyConnected.value) {
    return {
      healthy: false,
      text: "警告 · Clash 代理端口未连接，请检查端口配置",
    };
  }
  const { runningApps, totalProcesses } = runningSummary.value;
  const unproxiedCount = unproxiedApps.value.length;
  if (runningApps > 0) {
    const extra =
      unproxiedCount > 0 ? ` · 另有 ${unproxiedCount} 个应用待重启接管` : "";
    return {
      healthy: true,
      text: `代理引擎运行中 · 正在代理 ${runningApps} 个应用 (共 ${totalProcesses} 个子进程)${extra}`,
    };
  }
  if (unproxiedCount > 0) {
    return {
      healthy: true,
      text: `发现 ${unproxiedCount} 个应用正在无代理或旧代理下运行，点击「重启并接管代理」即可切换`,
    };
  }
  if (!platformInfo.value.supportsAutoWatch) {
    return {
      healthy: true,
      text: `代理引擎就绪 · 按 ${savedQuickLaunchShortcut.value} 或点击顶部菜单栏图标快速代理启动`,
    };
  }
  if (isRestartAutoWatch.value) {
    if (autoWatch.value) {
      return {
        healthy: true,
        text: "外部自动接管已开启 · 新启动的外部应用将自动重启接管，重开本工具也可自动恢复关联",
      };
    }
    return {
      healthy: true,
      text: `代理引擎就绪 · 按 ${savedQuickLaunchShortcut.value} 快速启动，重启本工具可自动恢复已代理应用关联`,
    };
  }
  if (autoWatch.value) {
    return {
      healthy: true,
      text: "自动监听中 · 外部启动已添加应用时自动注入代理，关闭窗口将最小化至托盘",
    };
  }
  return {
    healthy: true,
    text: "代理引擎就绪 · 自动监听已暂停，点击卡片「启动」以代理运行目标程序",
  };
});

const filteredLogs = computed(() => {
  const list =
    logFilter.value === "warn"
      ? logEntries.value.filter((item) => item.level === "warn" || item.level === "error")
      : logEntries.value;
  return [...list].reverse();
});

function formatLogTime(tsMs: number): string {
  return new Date(tsMs).toLocaleTimeString("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function pushToast(kind: ToastItem["kind"], message: string) {
  const id = nextToastId++;
  toasts.value.push({ id, kind, message });
  window.setTimeout(() => {
    toasts.value = toasts.value.filter((t) => t.id !== id);
  }, 4200);
}

async function loadPlatformInfo() {
  try {
    platformInfo.value = await invoke<PlatformInfo>("get_platform_info");
  } catch {
    // keep default
  }
}

async function loadConfig() {
  try {
    const cfg = await invoke<AppConfig>("get_config");
    proxyAddr.value = cfg.proxyAddr;
    savedProxyAddr.value = cfg.proxyAddr;
    autoWatch.value = cfg.autoWatch ?? platformInfo.value.supportsAutoWatch;
    quickLaunchShortcut.value = cfg.quickLaunchShortcut || "Alt+Space";
    savedQuickLaunchShortcut.value = quickLaunchShortcut.value;
    apps.value = cfg.apps;
  } catch (err) {
    pushToast("error", `加载配置失败: ${String(err)}`);
  }
}

async function saveQuickLaunchShortcut() {
  try {
    const cfg = await invoke<AppConfig>("set_quick_launch_shortcut", {
      shortcut: quickLaunchShortcut.value,
    });
    quickLaunchShortcut.value = cfg.quickLaunchShortcut;
    savedQuickLaunchShortcut.value = cfg.quickLaunchShortcut;
    pushToast("success", `快速启动快捷键已保存为 ${cfg.quickLaunchShortcut}`);
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", String(err));
  }
}

async function probeProxy(silent: boolean) {
  if (!silent) {
    isTestingProxy.value = true;
  }
  try {
    const ms = await invoke<number>("test_proxy_connection", {
      proxyAddr: proxyAddr.value,
    });
    proxyConnected.value = true;
    proxyLatencyMs.value = ms;
    proxyTestError.value = null;
    if (!silent) {
      pushToast("success", `SOCKS5 代理连接正常 (${ms} ms)`);
    }
  } catch (err) {
    proxyConnected.value = false;
    proxyLatencyMs.value = null;
    proxyTestError.value = String(err);
    if (!silent) {
      pushToast("error", String(err));
    }
  } finally {
    if (!silent) {
      isTestingProxy.value = false;
    }
  }
}

async function saveProxy() {
  try {
    const cfg = await invoke<AppConfig>("save_proxy_addr", {
      proxyAddr: proxyAddr.value,
    });
    proxyAddr.value = cfg.proxyAddr;
    savedProxyAddr.value = cfg.proxyAddr;
    pushToast("success", `代理地址已保存为 ${cfg.proxyAddr}`);
    await probeProxy(true);
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", String(err));
  }
}

async function toggleAutoWatch() {
  const next = !autoWatch.value;
  try {
    const cfg = await invoke<AppConfig>("set_auto_watch", { enabled: next });
    autoWatch.value = cfg.autoWatch;
    if (isRestartAutoWatch.value) {
      pushToast(
        "info",
        cfg.autoWatch
          ? "已开启外部自动接管（新外部启动的未代理应用将自动重启接管）"
          : "已暂停外部自动接管（仍会检测并提示一键接管）"
      );
    } else {
      pushToast("info", cfg.autoWatch ? "已开启后台自动监听" : "已暂停后台自动监听");
    }
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `切换自动监听失败: ${String(err)}`);
  }
}

async function toggleAppAutoProxy(app: AppEntry) {
  const next = !app.autoProxy;
  try {
    const cfg = await invoke<AppConfig>("set_app_auto_proxy", {
      id: app.id,
      enabled: next,
    });
    apps.value = cfg.apps;
    pushToast(
      "info",
      `${app.name} ${isRestartAutoWatch.value ? "外部自动接管" : "自动监听"}已${next ? "开启" : "关闭"}`
    );
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `更新应用监听状态失败: ${String(err)}`);
  }
}

async function testProxy() {
  await probeProxy(false);
}

async function fetchLogs(markRead = false) {
  try {
    const snap = await invoke<LogSnapshot>("get_logs", { markRead });
    logEntries.value = snap.entries;
    unreadWarnings.value = snap.unreadWarnings;
    udpLogAddr.value = snap.logAddr;
  } catch {
    // ignore transient log fetch errors
  }
}

async function clearLogs() {
  try {
    const snap = await invoke<LogSnapshot>("clear_logs");
    logEntries.value = snap.entries;
    unreadWarnings.value = snap.unreadWarnings;
  } catch (err) {
    pushToast("error", `清空日志失败: ${String(err)}`);
  }
}

async function openDrawer(tab: DrawerTab) {
  if (drawerOpen.value && drawerTab.value === tab) {
    drawerOpen.value = false;
    return;
  }
  drawerTab.value = tab;
  drawerOpen.value = true;
  await fetchLogs(tab === "logs");
}

function logColorClass(entry: LogEntry): string {
  if (entry.level === "error") return "is-error";
  if (entry.level === "warn") return "is-warn";
  if (entry.source === "socks5" || entry.source === "connectex") return "is-socks";
  if (entry.source === "injector" || entry.source === "process" || entry.source === "watcher") return "is-proc";
  return "is-default";
}

function closeDrawer() {
  drawerOpen.value = false;
}

async function switchDrawerTab(tab: DrawerTab) {
  drawerTab.value = tab;
  if (tab === "logs") {
    await fetchLogs(true);
  }
}

async function addPaths(paths: string[]) {
  const valid = isMac.value
    ? paths.map((p) => p.trim()).filter((p) => p.length > 0)
    : paths.filter((p) => /\.(exe|lnk)$/i.test(p.trim()));
  if (valid.length === 0) {
    pushToast(
      "error",
      isMac.value
        ? "请选择 .app 应用程序或可执行文件"
        : "请拖入或选择 .exe 可执行文件或 .lnk 快捷方式"
    );
    return;
  }
  try {
    const cfg = await invoke<AppConfig>("add_apps_from_paths", { paths: valid });
    apps.value = cfg.apps;
    pushToast("success", `已添加 ${valid.length} 个项目`);
  } catch (err) {
    await loadConfig();
    pushToast("error", String(err));
  }
}

async function openAddApps() {
  if (platformInfo.value.supportsInstalledAppScan) {
    await openAppPicker();
  } else {
    await browseApps();
  }
}

async function openAppPicker() {
  appPickerOpen.value = true;
  installedSearch.value = "";
  selectedAppPaths.value = [];
  isScanningApps.value = true;
  try {
    installedApps.value = await invoke<InstalledAppItem[]>("list_installed_apps");
  } catch (err) {
    pushToast("error", `扫描本机应用失败: ${String(err)}`);
  } finally {
    isScanningApps.value = false;
    await nextTick();
    pickerSearchInput.value?.focus();
  }
}

function closeAppPicker() {
  appPickerOpen.value = false;
}

function togglePickApp(appPath: string) {
  if (selectedAppPaths.value.includes(appPath)) {
    selectedAppPaths.value = selectedAppPaths.value.filter((p) => p !== appPath);
  } else {
    selectedAppPaths.value = [...selectedAppPaths.value, appPath];
  }
}

async function addSingleInstalledApp(item: InstalledAppItem) {
  await addPaths([item.appPath]);
}

async function confirmPickedApps() {
  if (selectedAppPaths.value.length === 0 || isAddingSelected.value) return;
  isAddingSelected.value = true;
  try {
    await addPaths(selectedAppPaths.value);
    closeAppPicker();
  } finally {
    isAddingSelected.value = false;
  }
}

async function browseAppsFromPicker() {
  closeAppPicker();
  await browseApps();
}

async function browseApps() {
  try {
    const selected = await open(
      isMac.value
        ? {
            multiple: true,
            title: "选择 macOS 应用程序 (.app) 或可执行文件",
          }
        : {
            multiple: true,
            title: "选择应用程序或快捷方式",
            filters: [
              {
                name: "Windows 应用或快捷方式",
                extensions: ["exe", "lnk"],
              },
            ],
          }
    );
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    if (paths.length > 0) {
      await addPaths(paths);
    }
  } catch (err) {
    pushToast("error", `打开文件对话框失败: ${String(err)}`);
  }
}

async function launchApp(app: AppEntry) {
  if (launchingIds.value[app.id]) return;
  if (proxyDirty.value) {
    await saveProxy();
  }
  launchingIds.value = { ...launchingIds.value, [app.id]: true };
  try {
    const res = await invoke<LaunchResult>("launch_app", { id: app.id });
    if (res.alreadyProxied) {
      pushToast("info", `${app.name} 已在代理下运行 (PID ${res.pid})，已置前应用窗口`);
    } else if (res.restarted) {
      pushToast("success", `已重启并代理接管 ${app.name} (PID ${res.pid} · ${res.arch})`);
    } else {
      pushToast("success", `已启动 ${app.name} (PID ${res.pid} · ${res.arch})`);
    }
    await pollStatuses();
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `启动失败: ${String(err)}`);
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } finally {
    const next = { ...launchingIds.value };
    delete next[app.id];
    launchingIds.value = next;
  }
}

async function restartAppWithProxy(app: AppEntry) {
  if (launchingIds.value[app.id]) return;
  if (proxyDirty.value) {
    await saveProxy();
  }
  launchingIds.value = { ...launchingIds.value, [app.id]: true };
  try {
    const res = await invoke<LaunchResult>("restart_app_with_proxy", { id: app.id });
    pushToast("success", `已重启并代理接管 ${app.name} (PID ${res.pid} · ${res.arch})`);
    await pollStatuses();
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `重启接管失败: ${String(err)}`);
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } finally {
    const next = { ...launchingIds.value };
    delete next[app.id];
    launchingIds.value = next;
  }
}

async function takeoverAllUnproxied() {
  if (isTakingOverAll.value) return;
  if (proxyDirty.value) {
    await saveProxy();
  }
  isTakingOverAll.value = true;
  try {
    const res = await invoke<TakeoverBatchResult>("takeover_all_unproxied");
    if (res.succeeded > 0 && res.failed.length === 0) {
      pushToast("success", `已重启并接管 ${res.succeeded} 个应用`);
    } else if (res.succeeded > 0) {
      pushToast(
        "info",
        `已接管 ${res.succeeded} 个应用，${res.failed.length} 个失败: ${res.failed.join("; ")}`
      );
    } else if (res.failed.length > 0) {
      pushToast("error", `接管失败: ${res.failed.join("; ")}`);
    } else {
      pushToast("info", "当前没有需要重启接管的应用");
    }
    await pollStatuses();
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `批量接管失败: ${String(err)}`);
  } finally {
    isTakingOverAll.value = false;
  }
}

async function stopApp(app: AppEntry) {
  try {
    const killed = await invoke<number>("stop_app", { id: app.id });
    pushToast("info", `已结束 ${app.name} (${killed} 个进程)`);
    await pollStatuses();
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch (err) {
    pushToast("error", `结束进程失败: ${String(err)}`);
  }
}

async function removeApp(app: AppEntry) {
  try {
    const cfg = await invoke<AppConfig>("remove_app", { id: app.id });
    apps.value = cfg.apps;
    pushToast("info", `已移除 ${app.name}`);
  } catch (err) {
    pushToast("error", `移除失败: ${String(err)}`);
  }
}

function openEditModal(app: AppEntry) {
  editingApp.value = app;
  editName.value = app.name;
  editArgs.value = app.args;
  editWorkingDir.value = app.workingDir;
}

function closeEditModal() {
  editingApp.value = null;
}

async function saveEditModal() {
  if (!editingApp.value) return;
  try {
    const cfg = await invoke<AppConfig>("update_app_entry", {
      id: editingApp.value.id,
      name: editName.value,
      args: editArgs.value,
      workingDir: editWorkingDir.value,
    });
    apps.value = cfg.apps;
    pushToast("success", "应用配置已更新");
    closeEditModal();
  } catch (err) {
    pushToast("error", `更新失败: ${String(err)}`);
  }
}

async function pollStatuses() {
  try {
    statuses.value = await invoke<Record<string, ProcessStatus>>("poll_running_statuses");
    await fetchLogs(drawerOpen.value && drawerTab.value === "logs");
  } catch {
    // ignore transient poll errors
  }
}

onMounted(async () => {
  await loadPlatformInfo();
  await loadConfig();
  await Promise.all([pollStatuses(), probeProxy(true), fetchLogs(false)]);

  pollTimer = window.setInterval(pollStatuses, 2000);
  healthTimer = window.setInterval(() => probeProxy(true), 5000);

  unlistenAppsUpdated = await listen("apps-updated", async () => {
    await loadConfig();
    await pollStatuses();
  });

  unlistenDragDrop = await getCurrentWebview().onDragDropEvent(async (event) => {
    if (event.payload.type === "enter" || event.payload.type === "over") {
      isDragging.value = true;
    } else if (event.payload.type === "leave") {
      isDragging.value = false;
    } else if (event.payload.type === "drop") {
      isDragging.value = false;
      if (event.payload.paths && event.payload.paths.length > 0) {
        await addPaths(event.payload.paths);
      }
    }
  });
});

onUnmounted(() => {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
  }
  if (healthTimer !== null) {
    clearInterval(healthTimer);
  }
  if (unlistenDragDrop) {
    unlistenDragDrop();
  }
  if (unlistenAppsUpdated) {
    unlistenAppsUpdated();
  }
});
</script>

<template>
  <div class="shell">
    <!-- Drag overlay -->
    <div v-if="isDragging" class="drag-overlay">
      <div class="drag-overlay-box">
        <div class="drag-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
            <path d="M12 16V4m0 0-4 4m4-4 4 4" stroke-linecap="round" stroke-linejoin="round" />
            <path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" stroke-linecap="round" />
          </svg>
        </div>
        <h2>释放即可添加应用</h2>
        <p>
          {{
            isMac
              ? "支持 macOS 应用程序（.app）与可执行文件"
              : "支持 Windows 可执行文件（.exe）与桌面快捷方式（.lnk）"
          }}
        </p>
      </div>
    </div>

    <!-- Top Header + Proxy Config Bar -->
    <div class="topbar-wrap">
      <header class="topbar">
        <div class="brand">
          <div class="brand-logo">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M12 2 3 7v6c0 5.25 3.83 9.74 9 11 5.17-1.26 9-5.75 9-11V7l-9-5Z" />
              <path d="m9.5 12 2 2 3.5-4" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </div>
          <div>
            <div class="brand-title-row">
              <h1>AppProxy Launcher</h1>
              <span v-if="runningSummary.runningApps > 0" class="active-badge">
                <span class="pulse-dot"></span>
                {{ runningSummary.runningApps }} 个应用运行中 · {{ runningSummary.totalProcesses }} 进程
              </span>
            </div>
            <p class="brand-sub">
              {{
                isMac
                  ? `环境变量 + Electron 参数代理 · 全局快捷键 ${savedQuickLaunchShortcut} 快速启动`
                  : "免驱动 · 按应用独立走代理 · 子进程自动跟随"
              }}
            </p>
          </div>
        </div>

        <div class="proxy-bar">
          <div class="proxy-input-wrap">
            <span class="proxy-label">SOCKS5 代理</span>
            <input
              v-model="proxyAddr"
              type="text"
              class="proxy-input"
              placeholder="127.0.0.1:7897"
              @keyup.enter="saveProxy"
            />
            <span v-if="proxyLatencyMs !== null" class="latency-pill ok">
              {{ proxyLatencyMs }} ms
            </span>
            <span v-else-if="proxyTestError" class="latency-pill err" :title="proxyTestError">
              不可达
            </span>
          </div>

          <button
            class="btn btn-secondary"
            :disabled="!proxyDirty"
            @click="saveProxy"
          >
            保存
          </button>

          <button
            class="btn btn-secondary"
            :disabled="isTestingProxy"
            @click="testProxy"
          >
            {{ isTestingProxy ? "测试中..." : "测试代理" }}
          </button>

          <button
            v-if="platformInfo.supportsAutoWatch"
            class="btn btn-watch"
            :class="{ 'is-active': autoWatch }"
            :title="
              isRestartAutoWatch
                ? autoWatch
                  ? '检测到外部新启动未代理应用时将自动重启接管，点击暂停'
                  : '开启后，外部新启动已添加应用时将自动重启并注入代理'
                : autoWatch
                  ? '后台自动监听外部启动的应用，点击可暂停'
                  : '自动监听已暂停，点击开启'
            "
            @click="toggleAutoWatch"
          >
            <span class="watch-dot"></span>
            {{
              isRestartAutoWatch
                ? autoWatch
                  ? "外部自动接管: 开"
                  : "外部自动接管: 关"
                : autoWatch
                  ? "自动监听: 开"
                  : "自动监听: 关"
            }}
          </button>

          <button class="btn btn-primary" @click="openAddApps">
            + 添加应用
          </button>
        </div>
      </header>
    </div>

    <!-- Main Content -->
    <main class="main-area">
      <!-- Empty State Dropzone -->
      <div v-if="apps.length === 0" class="empty-dropzone" @click="openAddApps">
        <div class="empty-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6">
            <rect x="3" y="3" width="18" height="18" rx="4" />
            <path d="M12 8v8m-4-4h8" stroke-linecap="round" />
          </svg>
        </div>
        <h2>{{ isMac ? "选择本机应用或拖入 .app 到此处" : "拖入 .exe 或 .lnk 文件到此处" }}</h2>
        <p>
          {{
            isMac
              ? `点击此区域从本机应用列表挑选软件，或随时按 ${savedQuickLaunchShortcut} 呼出 Spotlight 快速启动框带代理启动。`
              : "或者点击此区域选择本地应用程序。添加后即可在后台自动监听其启动并强制走代理，也可在此直接点击启动。"
          }}
        </p>
      </div>

      <template v-else>
        <!-- Unproxied / Proxy-Mismatch Takeover Alert Banner -->
        <div v-if="unproxiedApps.length > 0" class="takeover-banner">
          <div class="takeover-banner-left">
            <span class="pulse-dot is-warn"></span>
            <div>
              <strong>
                检测到 {{ unproxiedApps.length }} 个应用当前未走最新代理运行
              </strong>
              <p>
                {{ unproxiedApps.map((a) => a.name).join("、") }}
                · 可一键优雅重启并以最新代理 {{ savedProxyAddr }} 重新接管
              </p>
            </div>
          </div>
          <button
            class="btn btn-warning"
            :disabled="isTakingOverAll"
            @click="takeoverAllUnproxied"
          >
            {{
              isTakingOverAll
                ? "接管中..."
                : `全部重启并接管 (${unproxiedApps.length})`
            }}
          </button>
        </div>

        <!-- Apps Grid -->
        <div class="apps-grid">
          <article
            v-for="app in apps"
            :key="app.id"
            class="app-card"
            :class="{
              running:
                statuses[app.id]?.running &&
                statuses[app.id]?.proxyState === 'proxied',
              'needs-takeover':
                statuses[app.id]?.running &&
                (statuses[app.id]?.proxyState === 'unproxied' ||
                  statuses[app.id]?.proxyState === 'proxy_mismatch'),
            }"
          >
            <div class="app-card-top">
              <div class="app-icon-box">
                <img v-if="app.iconBase64" :src="app.iconBase64" :alt="app.name" class="app-icon" />
                <svg
                  v-else
                  class="app-icon-fallback"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.8"
                >
                  <rect x="3" y="4" width="18" height="16" rx="3" />
                  <path d="m8 9 3 3-3 3m5 0h3" stroke-linecap="round" stroke-linejoin="round" />
                </svg>
              </div>

              <div class="app-meta">
                <div class="app-name-row">
                  <h3 class="app-name" :title="app.name">{{ app.name }}</h3>
                  <span
                    v-if="
                      statuses[app.id]?.running &&
                      statuses[app.id]?.proxyState === 'proxied'
                    "
                    class="status-pill is-running"
                    :title="`Root PID: ${statuses[app.id]?.rootPid ?? '-'} | Proxy: ${statuses[app.id]?.activeProxyAddr ?? savedProxyAddr}`"
                  >
                    <span class="pulse-dot"></span>
                    已代理运行中 · {{ statuses[app.id]?.processCount }} 进程
                  </span>
                  <span
                    v-else-if="
                      statuses[app.id]?.running &&
                      statuses[app.id]?.proxyState === 'unproxied'
                    "
                    class="status-pill is-warning"
                    :title="`Root PID: ${statuses[app.id]?.rootPid ?? '-'}`"
                  >
                    <span class="pulse-dot is-warn"></span>
                    外部运行中 · 未代理
                  </span>
                  <span
                    v-else-if="
                      statuses[app.id]?.running &&
                      statuses[app.id]?.proxyState === 'proxy_mismatch'
                    "
                    class="status-pill is-warning"
                    :title="`当前进程代理: ${statuses[app.id]?.activeProxyAddr ?? '未知'} -> 新配置: ${savedProxyAddr}`"
                  >
                    <span class="pulse-dot is-warn"></span>
                    代理已变更 · 需重启
                  </span>
                  <span v-else class="status-pill is-idle">未运行</span>
                </div>

                <p class="app-path" :title="app.exePath">{{ app.exePath }}</p>

                <div v-if="app.args" class="app-args" :title="app.args">
                  参数: <code>{{ app.args }}</code>
                </div>
              </div>
            </div>

            <div class="app-actions">
              <button
                v-if="!statuses[app.id]?.running"
                class="btn btn-launch"
                :disabled="Boolean(launchingIds[app.id])"
                @click="launchApp(app)"
              >
                {{ launchingIds[app.id] ? (isMac ? "启动中..." : "注入启动中...") : "启动" }}
              </button>

              <button
                v-else-if="statuses[app.id]?.proxyState === 'unproxied'"
                class="btn btn-warning"
                :disabled="Boolean(launchingIds[app.id])"
                @click="restartAppWithProxy(app)"
              >
                {{ launchingIds[app.id] ? "接管中..." : "重启并接管代理" }}
              </button>

              <button
                v-else-if="statuses[app.id]?.proxyState === 'proxy_mismatch'"
                class="btn btn-warning"
                :disabled="Boolean(launchingIds[app.id])"
                @click="restartAppWithProxy(app)"
              >
                {{ launchingIds[app.id] ? "重启中..." : "重启以应用新代理" }}
              </button>

              <button
                v-else-if="isMac && statuses[app.id]?.proxyState === 'proxied'"
                class="btn btn-secondary btn-sm"
                :disabled="Boolean(launchingIds[app.id])"
                @click="restartAppWithProxy(app)"
              >
                {{ launchingIds[app.id] ? "重启中..." : "重启代理" }}
              </button>

              <button
                v-if="statuses[app.id]?.running"
                class="btn btn-danger-soft"
                @click="stopApp(app)"
              >
                结束进程树
              </button>

              <button
                v-if="platformInfo.supportsAutoWatch"
                class="btn btn-auto-pill"
                :class="{ 'is-on': app.autoProxy && autoWatch }"
                :title="
                  isRestartAutoWatch
                    ? app.autoProxy
                      ? '开启全局外部自动接管时，该软件从外部启动将自动重启并注入代理（点击关闭）'
                      : '仅手动重启接管或通过启动器启动时走代理（点击允许自动接管）'
                    : app.autoProxy
                      ? '从外部启动该软件时自动注入代理（点击关闭）'
                      : '仅手动从此处启动时走代理（点击开启自动监听）'
                "
                @click="toggleAppAutoProxy(app)"
              >
                <span class="watch-dot"></span>
                {{ app.autoProxy ? "自动接管" : "仅手动" }}
              </button>

              <div class="spacer"></div>

              <button class="btn btn-ghost" @click="openEditModal(app)">编辑</button>
              <button class="btn btn-ghost danger-text" @click="removeApp(app)">移除</button>
            </div>
          </article>
        </div>
      </template>
    </main>

    <!-- Bottom Status Bar (30px height, max 3 visual elements) -->
    <footer class="statusbar">
      <div class="statusbar-left">
        <span
          class="statusbar-dot"
          :class="bottomStatus.healthy ? 'is-ok' : 'is-err'"
        ></span>
        <span class="statusbar-text">{{ bottomStatus.text }}</span>
      </div>

      <button class="statusbar-link" @click="openDrawer('logs')">
        <span>查看实时流量日志 →</span>
        <span
          v-if="unreadWarnings > 0"
          class="statusbar-warn-dot"
          :title="`${unreadWarnings} 条异常提示`"
        ></span>
      </button>
    </footer>

    <!-- Settings & Live Logs Drawer -->
    <div v-if="drawerOpen" class="drawer-backdrop" @click.self="closeDrawer">
      <aside class="drawer-panel">
        <div class="drawer-header">
          <h3>全局设置与管理</h3>
          <button class="drawer-close-btn" title="关闭" @click="closeDrawer">×</button>
        </div>

        <nav class="drawer-tabs">
          <button
            class="drawer-tab"
            :class="{ active: drawerTab === 'proxy' }"
            @click="switchDrawerTab('proxy')"
          >
            1. 代理与网络
          </button>
          <button
            class="drawer-tab"
            :class="{ active: drawerTab === 'apps' }"
            @click="switchDrawerTab('apps')"
          >
            2. 应用列表管理
          </button>
          <button
            class="drawer-tab"
            :class="{ active: drawerTab === 'logs' }"
            @click="switchDrawerTab('logs')"
          >
            3. 通用与日志
          </button>
        </nav>

        <div class="drawer-body">
          <!-- Tab 1: Proxy & Network -->
          <section v-if="drawerTab === 'proxy'" class="drawer-section">
            <div class="info-card">
              <div class="info-row">
                <span class="info-label">当前代理端口</span>
                <span class="info-value mono">{{ savedProxyAddr }}</span>
              </div>
              <div class="info-row">
                <span class="info-label">健康状态</span>
                <span class="info-value" :class="proxyConnected ? 'text-ok' : 'text-err'">
                  {{
                    proxyConnected
                      ? `已连通 (${proxyLatencyMs ?? 0} ms)`
                      : "未连通 · 请确认本地代理已开启"
                  }}
                </span>
              </div>
              <div class="info-row">
                <span class="info-label">代理方式</span>
                <span class="info-value">
                  {{
                    isMac
                      ? "HTTP/ALL_PROXY 环境变量 + Electron --proxy-server"
                      : "connect / WSAConnect / ConnectEx + Fake-IP"
                  }}
                </span>
              </div>
              <div v-if="platformInfo.supportsAutoWatch || udpLogAddr" class="info-row">
                <span class="info-label">遥测通道</span>
                <span class="info-value mono">{{ udpLogAddr ?? "未启用" }}</span>
              </div>
              <div v-if="proxyTestError" class="info-error">{{ proxyTestError }}</div>
            </div>

            <label class="field">
              <span>修改 SOCKS5 代理地址</span>
              <input v-model="proxyAddr" type="text" placeholder="127.0.0.1:7897" />
            </label>

            <div class="drawer-actions">
              <button class="btn btn-secondary" :disabled="isTestingProxy" @click="testProxy">
                {{ isTestingProxy ? "测试中..." : "立即检测连通性" }}
              </button>
              <button class="btn btn-primary" :disabled="!proxyDirty" @click="saveProxy">
                保存地址
              </button>
            </div>

            <div class="drawer-divider"></div>

            <label class="field">
              <span>Spotlight 快速启动全局快捷键（如 Alt+Space、CommandOrControl+Shift+P）</span>
              <input
                v-model="quickLaunchShortcut"
                type="text"
                placeholder="Alt+Space"
                @keyup.enter="saveQuickLaunchShortcut"
              />
            </label>

            <div class="drawer-actions">
              <button
                class="btn btn-primary"
                :disabled="!shortcutDirty"
                @click="saveQuickLaunchShortcut"
              >
                保存快捷键
              </button>
            </div>
          </section>

          <!-- Tab 2: Apps Management -->
          <section v-else-if="drawerTab === 'apps'" class="drawer-section apps-manage-section">
            <div class="logs-toolbar">
              <span class="drawer-subtitle">已添加 {{ apps.length }} 个应用配置</span>
              <button class="btn btn-primary btn-sm" @click="openAddApps">+ 添加应用</button>
            </div>

            <div v-if="apps.length === 0" class="logs-empty">
              {{
                isMac
                  ? "暂无应用配置，点击右上角「+ 添加应用」选择软件，或拖入 .app。"
                  : "暂无应用配置，点击右上角「+ 添加应用」或拖入 .exe / .lnk 文件。"
              }}
            </div>

            <div v-else class="drawer-app-list">
              <div v-for="app in apps" :key="app.id" class="drawer-app-row">
                <div class="drawer-app-info">
                  <div class="drawer-app-name">{{ app.name }}</div>
                  <div class="drawer-app-path" :title="app.exePath">{{ app.exePath }}</div>
                </div>
                <div class="drawer-app-ops">
                  <button class="btn btn-ghost" @click="openEditModal(app)">编辑</button>
                  <button class="btn btn-ghost danger-text" @click="removeApp(app)">移除</button>
                </div>
              </div>
            </div>
          </section>

          <!-- Tab 3: General & Live Logs -->
          <section v-else class="drawer-section logs-section">
            <div class="logs-toolbar">
              <span class="drawer-subtitle">实时连接与进程拦截日志</span>
              <div class="filter-group">
                <button
                  class="filter-btn"
                  :class="{ active: logFilter === 'all' }"
                  @click="logFilter = 'all'"
                >
                  全部 ({{ logEntries.length }})
                </button>
                <button
                  class="filter-btn"
                  :class="{ active: logFilter === 'warn' }"
                  @click="logFilter = 'warn'"
                >
                  异常警告
                </button>
                <button class="btn btn-ghost" @click="fetchLogs(true)">刷新</button>
                <button class="btn btn-ghost danger-text" @click="clearLogs">清空</button>
              </div>
            </div>

            <div class="logs-terminal">
              <div v-if="filteredLogs.length === 0" class="logs-terminal-empty">
                暂无日志记录。通过「启动」代理运行应用后，Fake-IP 分配、SOCKS5 / ConnectEx 建连与子进程传染状态会实时显示在此处。
              </div>

              <div
                v-for="entry in filteredLogs"
                :key="entry.id"
                class="log-line"
                :class="logColorClass(entry)"
              >
                <span class="log-time">[{{ formatLogTime(entry.timestampMs) }}]</span>
                <span class="log-msg">{{ entry.message }}</span>
              </div>
            </div>
          </section>
        </div>
      </aside>
    </div>

    <!-- Installed Apps Picker Modal (macOS) -->
    <div v-if="appPickerOpen" class="modal-backdrop" @click.self="closeAppPicker">
      <div class="modal-card picker-modal">
        <div class="picker-header">
          <h3>选择 macOS 应用程序</h3>
          <button class="drawer-close-btn" title="关闭" @click="closeAppPicker">×</button>
        </div>

        <input
          ref="pickerSearchInput"
          v-model="installedSearch"
          type="text"
          class="picker-search"
          placeholder="搜索已安装应用名称或路径…"
        />

        <div class="picker-list">
          <div v-if="isScanningApps" class="picker-empty">正在扫描 /Applications 与 ~/Applications…</div>
          <div v-else-if="filteredInstalledApps.length === 0" class="picker-empty">
            未找到匹配应用，可点击左下角「浏览本地文件…」手动选择
          </div>
          <div
            v-for="item in filteredInstalledApps"
            :key="item.appPath"
            class="picker-row"
            :class="{ selected: selectedAppPaths.includes(item.appPath), disabled: item.alreadyAdded }"
            @click="!item.alreadyAdded && togglePickApp(item.appPath)"
          >
            <input
              type="checkbox"
              class="picker-checkbox"
              :checked="item.alreadyAdded || selectedAppPaths.includes(item.appPath)"
              :disabled="item.alreadyAdded"
              @click.stop="!item.alreadyAdded && togglePickApp(item.appPath)"
            />
            <div class="picker-meta">
              <div class="picker-name-row">
                <span class="picker-name">{{ item.name }}</span>
                <span v-if="item.isElectron" class="picker-tag">Electron / Chromium</span>
                <span v-if="item.alreadyAdded" class="picker-tag added">已添加</span>
              </div>
              <div class="picker-path">{{ item.appPath }}</div>
            </div>
            <button
              v-if="!item.alreadyAdded"
              class="btn btn-ghost btn-sm"
              @click.stop="addSingleInstalledApp(item)"
            >
              + 添加
            </button>
          </div>
        </div>

        <div class="picker-footer">
          <button class="btn btn-secondary" @click="browseAppsFromPicker">浏览本地文件…</button>
          <div class="spacer"></div>
          <button class="btn btn-secondary" @click="closeAppPicker">取消</button>
          <button
            class="btn btn-primary"
            :disabled="selectedAppPaths.length === 0 || isAddingSelected"
            @click="confirmPickedApps"
          >
            {{ isAddingSelected ? "添加中..." : `添加选中 (${selectedAppPaths.length})` }}
          </button>
        </div>
      </div>
    </div>

    <!-- Edit Modal -->
    <div v-if="editingApp" class="modal-backdrop" @click.self="closeEditModal">
      <div class="modal-card">
        <h3>编辑启动配置</h3>
        <label class="field">
          <span>显示名称</span>
          <input v-model="editName" type="text" />
        </label>
        <label class="field">
          <span>启动参数 (Command Line Arguments)</span>
          <input v-model="editArgs" type="text" placeholder="例如 --incognito" />
        </label>
        <label class="field">
          <span>工作目录 (Working Directory)</span>
          <input v-model="editWorkingDir" type="text" />
        </label>
        <div class="modal-footer">
          <button class="btn btn-secondary" @click="closeEditModal">取消</button>
          <button class="btn btn-primary" @click="saveEditModal">保存修改</button>
        </div>
      </div>
    </div>

    <!-- Toast Stack -->
    <div class="toast-stack">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="`toast-${t.kind}`">
        {{ t.message }}
      </div>
    </div>
  </div>
</template>

<style scoped>
.shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  position: relative;
  overflow: hidden;
}

.topbar-wrap {
  padding: 18px 22px 0;
  flex-shrink: 0;
}

.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 15px 18px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 14px;
}

.brand {
  display: flex;
  align-items: center;
  gap: 14px;
}

.brand-logo {
  width: 42px;
  height: 42px;
  border-radius: 11px;
  background: linear-gradient(135deg, #6366f1, #3b82f6);
  display: grid;
  place-items: center;
  color: #fff;
  flex-shrink: 0;
  box-shadow: 0 6px 18px rgba(99, 102, 241, 0.3);
}

.brand-logo svg {
  width: 22px;
  height: 22px;
}

.brand-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.brand h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.brand-sub {
  margin: 3px 0 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.active-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  font-weight: 500;
  padding: 2px 9px;
  border-radius: 999px;
  color: #34d399;
  background: rgba(16, 185, 129, 0.14);
  border: 1px solid rgba(16, 185, 129, 0.28);
}

.proxy-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.proxy-input-wrap {
  display: flex;
  align-items: center;
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  border-radius: 9px;
  padding: 4px 10px;
  gap: 8px;
}

.proxy-input-wrap:focus-within {
  border-color: var(--border-accent);
}

.proxy-label {
  font-size: 12px;
  color: var(--text-muted);
  white-space: nowrap;
}

.proxy-input {
  background: transparent;
  border: none;
  outline: none;
  color: var(--text-primary);
  width: 148px;
  font-family: "Cascadia Code", "Consolas", monospace;
  font-size: 13px;
}

.latency-pill {
  font-size: 11px;
  padding: 2px 7px;
  border-radius: 999px;
  font-weight: 500;
}

.latency-pill.ok {
  background: rgba(16, 185, 129, 0.16);
  color: #34d399;
}

.latency-pill.err {
  background: rgba(239, 68, 68, 0.16);
  color: #f87171;
}

.main-area {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 16px 22px;
}

.empty-dropzone {
  height: 100%;
  min-height: 280px;
  border: 2px dashed rgba(148, 163, 184, 0.22);
  border-radius: 16px;
  background: rgba(18, 24, 38, 0.55);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 36px;
  cursor: pointer;
  transition: border-color 0.2s, background 0.2s;
}

.empty-dropzone:hover {
  border-color: var(--border-accent);
  background: rgba(24, 33, 51, 0.72);
}

.empty-icon {
  width: 56px;
  height: 56px;
  border-radius: 14px;
  background: rgba(99, 102, 241, 0.14);
  color: var(--accent-hover);
  display: grid;
  place-items: center;
  margin-bottom: 14px;
}

.empty-icon svg {
  width: 28px;
  height: 28px;
}

.empty-dropzone h2 {
  margin: 0 0 8px;
  font-size: 17px;
  font-weight: 600;
}

.empty-dropzone p {
  margin: 0;
  max-width: 460px;
  font-size: 13px;
  line-height: 1.6;
  color: var(--text-secondary);
}

.takeover-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
  padding: 12px 16px;
  border-radius: 12px;
  background: rgba(245, 158, 11, 0.1);
  border: 1px solid rgba(245, 158, 11, 0.35);
}

.takeover-banner-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.takeover-banner-left strong {
  display: block;
  font-size: 13px;
  color: #fde68a;
}

.takeover-banner-left p {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.apps-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
  gap: 14px;
  padding-bottom: 6px;
}

.app-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 14px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  transition: border-color 0.2s, transform 0.15s, background 0.2s;
}

.app-card:hover {
  background: var(--bg-surface-hover);
  border-color: rgba(148, 163, 184, 0.26);
}

.app-card.running {
  border-color: rgba(16, 185, 129, 0.36);
}

.app-card.needs-takeover {
  border-color: rgba(245, 158, 11, 0.45);
}

.app-card-top {
  display: flex;
  gap: 14px;
  align-items: flex-start;
}

.app-icon-box {
  width: 48px;
  height: 48px;
  border-radius: 11px;
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  display: grid;
  place-items: center;
  flex-shrink: 0;
  overflow: hidden;
}

.app-icon {
  width: 38px;
  height: 38px;
  object-fit: contain;
}

.app-icon-fallback {
  width: 24px;
  height: 24px;
  color: var(--text-muted);
}

.app-meta {
  flex: 1;
  min-width: 0;
}

.app-name-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.app-name {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 999px;
  white-space: nowrap;
  flex-shrink: 0;
}

.status-pill.is-running {
  color: #34d399;
  background: rgba(16, 185, 129, 0.14);
}

.status-pill.is-warning {
  color: #fbbf24;
  background: rgba(245, 158, 11, 0.15);
}

.status-pill.is-idle {
  color: var(--text-muted);
  background: rgba(148, 163, 184, 0.1);
}

.pulse-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--emerald);
  box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
  animation: pulse 1.8s infinite;
  flex-shrink: 0;
}

.pulse-dot.is-warn {
  background: var(--warning);
  box-shadow: 0 0 0 0 rgba(245, 158, 11, 0.7);
  animation: pulse-warn 1.8s infinite;
}

@keyframes pulse {
  0% {
    box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.65);
  }
  70% {
    box-shadow: 0 0 0 6px rgba(16, 185, 129, 0);
  }
  100% {
    box-shadow: 0 0 0 0 rgba(16, 185, 129, 0);
  }
}

@keyframes pulse-warn {
  0% {
    box-shadow: 0 0 0 0 rgba(245, 158, 11, 0.65);
  }
  70% {
    box-shadow: 0 0 0 6px rgba(245, 158, 11, 0);
  }
  100% {
    box-shadow: 0 0 0 0 rgba(245, 158, 11, 0);
  }
}

.app-path {
  margin: 5px 0 0;
  font-size: 12px;
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  font-family: "Cascadia Code", "Consolas", monospace;
  user-select: text;
}

.app-args {
  margin-top: 6px;
  font-size: 11.5px;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.app-args code {
  background: var(--bg-primary);
  padding: 1px 6px;
  border-radius: 5px;
  color: #cbd5e1;
}

.app-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  padding-top: 4px;
  border-top: 1px solid rgba(148, 163, 184, 0.08);
}

.spacer {
  flex: 1;
}

/* Bottom Status Bar (strict 30px height, max 3 visual elements) */
.statusbar {
  height: 30px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 22px;
  background: var(--bg-surface);
  border-top: 1px solid var(--border);
}

.statusbar-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.statusbar-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}

.statusbar-dot.is-ok {
  background: var(--success);
  box-shadow: 0 0 0 2px rgba(16, 185, 129, 0.18);
}

.statusbar-dot.is-err {
  background: var(--danger);
  box-shadow: 0 0 0 2px rgba(239, 68, 68, 0.22);
}

.statusbar-text {
  font-size: 11.5px;
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.statusbar-link {
  position: relative;
  display: inline-flex;
  align-items: center;
  background: transparent;
  border: none;
  padding: 2px 4px;
  font-size: 11.5px;
  font-weight: 500;
  color: #60a5fa;
  text-decoration: underline;
  text-underline-offset: 3px;
  text-decoration-color: rgba(96, 165, 250, 0.55);
  cursor: pointer;
  white-space: nowrap;
  transition: color 0.15s, text-decoration-color 0.15s;
}

.statusbar-link:hover {
  color: #93c5fd;
  text-decoration-color: #93c5fd;
}

.statusbar-warn-dot {
  position: absolute;
  top: 0;
  right: -5px;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--warning);
}

/* Drawer */
.drawer-backdrop {
  position: fixed;
  inset: 0 0 30px 0;
  z-index: 45;
  background: rgba(2, 6, 23, 0.58);
  backdrop-filter: blur(4px);
  display: flex;
  justify-content: flex-end;
}

.drawer-panel {
  width: min(490px, 90vw);
  height: 100%;
  background: var(--bg-surface);
  border-left: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  box-shadow: -12px 0 36px rgba(0, 0, 0, 0.45);
}

.drawer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px 12px;
}

.drawer-header h3 {
  margin: 0;
  font-size: 15.5px;
  font-weight: 600;
}

.drawer-close-btn {
  background: transparent;
  border: none;
  color: var(--text-secondary);
  font-size: 18px;
  line-height: 1;
  width: 28px;
  height: 28px;
  border-radius: 6px;
  cursor: pointer;
  display: grid;
  place-items: center;
}

.drawer-close-btn:hover {
  background: rgba(148, 163, 184, 0.12);
  color: var(--text-primary);
}

.drawer-tabs {
  display: flex;
  gap: 20px;
  padding: 0 20px;
  border-bottom: 1px solid var(--border-subtle);
}

.drawer-tab {
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  padding: 9px 2px 10px;
  font-size: 13px;
  color: var(--text-secondary);
  cursor: pointer;
  margin-bottom: -1px;
  transition: color 0.15s, border-color 0.15s;
}

.drawer-tab:hover {
  color: var(--text-primary);
}

.drawer-tab.active {
  color: #60a5fa;
  border-bottom-color: #3b82f6;
  font-weight: 500;
}

.drawer-body {
  flex: 1;
  min-height: 0;
  padding: 16px 20px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.drawer-section {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.drawer-subtitle {
  font-size: 12.5px;
  color: var(--text-secondary);
}

.apps-manage-section,
.logs-section {
  height: 100%;
  min-height: 0;
}

.btn-sm {
  padding: 5px 10px;
  font-size: 12px;
}

.drawer-app-list {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.drawer-app-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
}

.drawer-app-info {
  flex: 1;
  min-width: 0;
}

.drawer-app-name {
  font-size: 13px;
  font-weight: 500;
  color: var(--text-primary);
}

.drawer-app-path {
  font-size: 11.5px;
  color: var(--text-muted);
  font-family: "Cascadia Code", "Consolas", monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 2px;
}

.drawer-app-ops {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.info-card {
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  border-radius: 10px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.info-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  font-size: 12.5px;
}

.info-label {
  color: var(--text-muted);
  flex-shrink: 0;
}

.info-value {
  color: var(--text-primary);
  text-align: right;
  word-break: break-all;
}

.mono {
  font-family: "Cascadia Code", "Consolas", monospace;
}

.text-ok {
  color: #34d399;
}

.text-err {
  color: #f87171;
}

.info-error {
  font-size: 11.5px;
  color: #fca5a5;
  background: rgba(239, 68, 68, 0.1);
  border-radius: 6px;
  padding: 6px 8px;
}

.drawer-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.logs-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.filter-group {
  display: flex;
  align-items: center;
  gap: 6px;
}

.filter-btn {
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  border-radius: 7px;
  padding: 4px 10px;
  font-size: 12px;
  color: var(--text-secondary);
  cursor: pointer;
}

.filter-btn.active {
  border-color: var(--border-accent);
  color: var(--text-primary);
  background: var(--bg-elevated);
}

.logs-empty {
  flex: 1;
  display: grid;
  place-items: center;
  text-align: center;
  padding: 24px;
  font-size: 12.5px;
  color: var(--text-muted);
  border: 1px dashed var(--border-subtle);
  border-radius: 10px;
}

.logs-terminal {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  background: #060a14;
  border: 1px solid rgba(148, 163, 184, 0.16);
  border-radius: 10px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-family: "Cascadia Code", "Consolas", monospace;
  font-size: 12px;
  line-height: 1.55;
  user-select: text;
}

.logs-terminal-empty {
  margin: auto 0;
  text-align: center;
  padding: 20px;
  color: var(--text-muted);
  font-family: "Segoe UI", "Microsoft YaHei UI", sans-serif;
}

.log-line {
  word-break: break-all;
}

.log-line .log-time {
  margin-right: 6px;
  opacity: 0.9;
}

.log-line.is-default {
  color: #e2e8f0;
}

.log-line.is-socks {
  color: #4ade80;
}

.log-line.is-proc {
  color: #60a5fa;
}

.log-line.is-warn {
  color: #fbbf24;
}

.log-line.is-error {
  color: #f87171;
}

.btn {
  border: 1px solid transparent;
  border-radius: 8px;
  padding: 7px 13px;
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: background 0.15s, border-color 0.15s, opacity 0.15s;
}

.btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--accent);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--accent-hover);
}

.btn-secondary {
  background: var(--bg-elevated);
  border-color: var(--border-subtle);
  color: var(--text-primary);
}

.btn-secondary:hover:not(:disabled) {
  background: #232f47;
}

.btn-launch {
  background: rgba(99, 102, 241, 0.18);
  border-color: rgba(99, 102, 241, 0.35);
  color: #c7d2fe;
}

.btn-launch:hover:not(:disabled) {
  background: rgba(99, 102, 241, 0.3);
}

.btn-danger-soft {
  background: rgba(239, 68, 68, 0.14);
  border-color: rgba(239, 68, 68, 0.3);
  color: #fca5a5;
}

.btn-danger-soft:hover:not(:disabled) {
  background: rgba(239, 68, 68, 0.24);
}

.btn-warning {
  background: rgba(245, 158, 11, 0.2);
  border-color: rgba(245, 158, 11, 0.45);
  color: #fde68a;
}

.btn-warning:hover:not(:disabled) {
  background: rgba(245, 158, 11, 0.32);
}

.btn-ghost {
  background: transparent;
  color: var(--text-secondary);
  padding: 6px 9px;
}

.btn-ghost:hover:not(:disabled) {
  background: rgba(148, 163, 184, 0.1);
  color: var(--text-primary);
}

.danger-text:hover:not(:disabled) {
  color: #f87171;
}

.drag-overlay {
  position: fixed;
  inset: 0;
  z-index: 50;
  background: rgba(11, 15, 23, 0.82);
  backdrop-filter: blur(6px);
  display: grid;
  place-items: center;
  padding: 32px;
}

.drag-overlay-box {
  width: 100%;
  max-width: 480px;
  padding: 40px 28px;
  border-radius: 18px;
  border: 2px dashed var(--accent-hover);
  background: rgba(27, 36, 54, 0.9);
  text-align: center;
}

.drag-icon {
  width: 52px;
  height: 52px;
  margin: 0 auto 12px;
  color: var(--accent-hover);
}

.drag-overlay-box h2 {
  margin: 0 0 6px;
  font-size: 18px;
}

.drag-overlay-box p {
  margin: 0;
  font-size: 13px;
  color: var(--text-secondary);
}

.modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 40;
  background: rgba(2, 6, 23, 0.7);
  backdrop-filter: blur(4px);
  display: grid;
  place-items: center;
  padding: 20px;
}

.modal-card {
  width: 100%;
  max-width: 460px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 14px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.modal-card h3 {
  margin: 0;
  font-size: 16px;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field span {
  font-size: 12px;
  color: var(--text-secondary);
}

.field input {
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 8px 10px;
  color: var(--text-primary);
  outline: none;
  font-size: 13px;
}

.field input:focus {
  border-color: var(--border-accent);
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 4px;
}

.toast-stack {
  position: fixed;
  right: 20px;
  bottom: 42px;
  z-index: 60;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: 360px;
}

.toast {
  padding: 10px 14px;
  border-radius: 10px;
  font-size: 12.5px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-elevated);
  color: var(--text-primary);
  box-shadow: 0 10px 24px rgba(0, 0, 0, 0.35);
}

.toast-success {
  border-color: rgba(16, 185, 129, 0.45);
}

.toast-error {
  border-color: rgba(239, 68, 68, 0.5);
  color: #fecaca;
}

.toast-info {
  border-color: rgba(99, 102, 241, 0.45);
}

.btn-watch {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(148, 163, 184, 0.12);
  border: 1px solid var(--border-subtle);
  color: var(--text-secondary);
}

.btn-watch.is-active {
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(16, 185, 129, 0.4);
  color: #6ee7b7;
}

.watch-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  opacity: 0.55;
}

.btn-watch.is-active .watch-dot,
.btn-auto-pill.is-on .watch-dot {
  opacity: 1;
  box-shadow: 0 0 6px currentColor;
}

.btn-auto-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 10px;
  font-size: 12px;
  border-radius: 7px;
  background: rgba(148, 163, 184, 0.1);
  border: 1px solid var(--border-subtle);
  color: var(--text-secondary);
}

.btn-auto-pill.is-on {
  background: rgba(16, 185, 129, 0.12);
  border-color: rgba(16, 185, 129, 0.35);
  color: #6ee7b7;
}

.drawer-divider {
  height: 1px;
  background: var(--border-subtle);
  margin: 4px 0;
}

.picker-modal {
  max-width: 580px;
  max-height: 78vh;
}

.picker-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.picker-search {
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 9px 12px;
  color: var(--text-primary);
  outline: none;
  font-size: 13px;
}

.picker-search:focus {
  border-color: var(--border-accent);
}

.picker-list {
  flex: 1;
  min-height: 220px;
  max-height: 44vh;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.picker-empty {
  margin: auto 0;
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
  padding: 28px 12px;
}

.picker-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 10px;
  border-radius: 9px;
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  cursor: pointer;
}

.picker-row:hover:not(.disabled) {
  border-color: rgba(148, 163, 184, 0.3);
}

.picker-row.selected {
  border-color: var(--border-accent);
  background: rgba(99, 102, 241, 0.12);
}

.picker-row.disabled {
  opacity: 0.6;
  cursor: default;
}

.picker-checkbox {
  width: 15px;
  height: 15px;
  accent-color: var(--accent);
  flex-shrink: 0;
}

.picker-meta {
  flex: 1;
  min-width: 0;
}

.picker-name-row {
  display: flex;
  align-items: center;
  gap: 7px;
}

.picker-name {
  font-size: 13.5px;
  font-weight: 500;
}

.picker-tag {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 999px;
  background: rgba(96, 165, 250, 0.15);
  color: #93c5fd;
}

.picker-tag.added {
  background: rgba(16, 185, 129, 0.15);
  color: #34d399;
}

.picker-path {
  font-size: 11.5px;
  color: var(--text-muted);
  font-family: "Cascadia Code", "SF Mono", "Consolas", monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 2px;
}

.picker-footer {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
