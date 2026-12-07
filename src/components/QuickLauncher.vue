<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";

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

type ProxyState = "stopped" | "proxied" | "unproxied" | "proxy_mismatch";

interface ProcessStatus {
  running: boolean;
  processCount: number;
  rootPid: number | null;
  proxyState: ProxyState;
  activeProxyAddr: string | null;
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

type LauncherItem =
  | {
      key: string;
      kind: "saved";
      app: AppEntry;
      title: string;
      subtitle: string;
      iconBase64: string | null;
      running: boolean;
      proxyState: ProxyState;
      isElectron: boolean;
    }
  | {
      key: string;
      kind: "installed";
      installed: InstalledAppItem;
      title: string;
      subtitle: string;
      iconBase64: null;
      running: boolean;
      proxyState: ProxyState;
      isElectron: boolean;
    };

const query = ref("");
const selectedIndex = ref(0);
const apps = ref<AppEntry[]>([]);
const installedApps = ref<InstalledAppItem[]>([]);
const statuses = ref<Record<string, ProcessStatus>>({});
const proxyAddr = ref("127.0.0.1:7897");
const proxyOk = ref<boolean | null>(null);
const launchingKey = ref<string | null>(null);
const errorMsg = ref<string | null>(null);
const platformInfo = ref<PlatformInfo>({
  os: "windows",
  supportsAutoWatch: true,
  autoWatchMode: "inject",
  supportsInstalledAppScan: false,
  defaultShortcut: "Alt+Space",
});

const searchInput = ref<HTMLInputElement | null>(null);
const itemRefs = ref<HTMLElement[]>([]);
let unlistenOpened: UnlistenFn | null = null;
let unlistenAppsUpdated: UnlistenFn | null = null;

const savedExeSet = computed(() => {
  const set = new Set<string>();
  for (const app of apps.value) {
    set.add(
      platformInfo.value.os === "windows"
        ? app.exePath.toLowerCase()
        : app.exePath
    );
  }
  return set;
});

const savedItems = computed<LauncherItem[]>(() => {
  const q = query.value.trim().toLowerCase();
  return apps.value
    .filter(
      (a) =>
        !q ||
        a.name.toLowerCase().includes(q) ||
        a.exePath.toLowerCase().includes(q)
    )
    .map((app) => {
      const st = statuses.value[app.id];
      return {
        key: `saved:${app.id}`,
        kind: "saved",
        app,
        title: app.name,
        subtitle: app.exePath,
        iconBase64: app.iconBase64,
        running: Boolean(st?.running),
        proxyState: st?.proxyState ?? "stopped",
        isElectron: false,
      };
    });
});

const installedItems = computed<LauncherItem[]>(() => {
  if (!platformInfo.value.supportsInstalledAppScan) return [];
  const q = query.value.trim().toLowerCase();
  const limit = q ? 20 : 8;
  return installedApps.value
    .filter((item) => {
      const key =
        platformInfo.value.os === "windows"
          ? item.exePath.toLowerCase()
          : item.exePath;
      if (savedExeSet.value.has(key)) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.appPath.toLowerCase().includes(q)
      );
    })
    .slice(0, limit)
    .map((installed) => ({
      key: `installed:${installed.appPath}`,
      kind: "installed",
      installed,
      title: installed.name,
      subtitle: installed.appPath,
      iconBase64: null,
      running: false,
      proxyState: "stopped",
      isElectron: installed.isElectron,
    }));
});

const allItems = computed<LauncherItem[]>(() => [
  ...savedItems.value,
  ...installedItems.value,
]);

watch(allItems, (items) => {
  if (items.length === 0) {
    selectedIndex.value = 0;
  } else if (selectedIndex.value >= items.length) {
    selectedIndex.value = 0;
  }
});

watch(selectedIndex, async () => {
  await nextTick();
  const el = itemRefs.value[selectedIndex.value];
  if (el) {
    el.scrollIntoView({ block: "nearest" });
  }
});

async function refreshState() {
  errorMsg.value = null;
  try {
    const [info, cfg, running] = await Promise.all([
      invoke<PlatformInfo>("get_platform_info"),
      invoke<AppConfig>("get_config"),
      invoke<Record<string, ProcessStatus>>("poll_running_statuses"),
    ]);
    platformInfo.value = info;
    apps.value = cfg.apps;
    proxyAddr.value = cfg.proxyAddr;
    statuses.value = running;

    if (info.supportsInstalledAppScan && installedApps.value.length === 0) {
      installedApps.value = await invoke<InstalledAppItem[]>("list_installed_apps");
    }

    try {
      await invoke<number>("test_proxy_connection", {
        proxyAddr: cfg.proxyAddr,
      });
      proxyOk.value = true;
    } catch {
      proxyOk.value = false;
    }
  } catch (err) {
    errorMsg.value = String(err);
  }
}

async function hideWindow() {
  try {
    await getCurrentWindow().hide();
  } catch {
    // ignore hide errors
  }
}

async function launchItem(item: LauncherItem | undefined) {
  if (!item || launchingKey.value) return;
  launchingKey.value = item.key;
  errorMsg.value = null;
  try {
    if (item.kind === "saved") {
      await invoke("launch_app", { id: item.app.id });
    } else {
      await invoke("quick_launch_path", { path: item.installed.appPath });
    }
    await hideWindow();
  } catch (err) {
    errorMsg.value = `启动失败: ${String(err)}`;
  } finally {
    launchingKey.value = null;
  }
}

function handleKeydown(e: KeyboardEvent) {
  const count = allItems.value.length;
  if (e.key === "Escape") {
    e.preventDefault();
    void hideWindow();
    return;
  }
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (count > 0) {
      selectedIndex.value = (selectedIndex.value + 1) % count;
    }
    return;
  }
  if (e.key === "ArrowUp") {
    e.preventDefault();
    if (count > 0) {
      selectedIndex.value = (selectedIndex.value - 1 + count) % count;
    }
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    void launchItem(allItems.value[selectedIndex.value]);
  }
}

function setItemRef(el: unknown, idx: number) {
  if (el instanceof HTMLElement) {
    itemRefs.value[idx] = el;
  }
}

onMounted(async () => {
  await refreshState();
  await nextTick();
  searchInput.value?.focus();

  unlistenOpened = await listen("quick-launcher-opened", async () => {
    query.value = "";
    selectedIndex.value = 0;
    await refreshState();
    await nextTick();
    searchInput.value?.focus();
    searchInput.value?.select();
  });

  unlistenAppsUpdated = await listen("apps-updated", async () => {
    await refreshState();
  });
});

onUnmounted(() => {
  if (unlistenOpened) {
    unlistenOpened();
  }
  if (unlistenAppsUpdated) {
    unlistenAppsUpdated();
  }
});
</script>

<template>
  <div class="ql-shell" @keydown="handleKeydown">
    <!-- Search Input Bar -->
    <div class="ql-search-bar">
      <svg class="ql-search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-3.5-3.5" stroke-linecap="round" />
      </svg>
      <input
        ref="searchInput"
        v-model="query"
        type="text"
        class="ql-input"
        :placeholder="
          platformInfo.supportsInstalledAppScan
            ? '搜索已添加应用或本机应用程序，回车走代理启动…'
            : '搜索已添加应用，回车走代理启动…'
        "
        autofocus
      />
      <button class="ql-esc-badge" title="关闭 (Esc)" @click="hideWindow">Esc</button>
    </div>

    <div v-if="errorMsg" class="ql-error">
      {{ errorMsg }}
    </div>

    <!-- Results List -->
    <div class="ql-results">
      <div v-if="allItems.length === 0" class="ql-empty">
        <p v-if="query.trim()">未找到匹配「{{ query }}」的应用</p>
        <p v-else>暂无可用应用，请先在主窗口添加软件</p>
      </div>

      <template v-else>
        <div v-if="savedItems.length > 0" class="ql-section-label">
          已配置应用 ({{ savedItems.length }})
        </div>
        <div
          v-for="(item, idx) in savedItems"
          :key="item.key"
          :ref="(el) => setItemRef(el, idx)"
          class="ql-row"
          :class="{ active: selectedIndex === idx }"
          @mouseenter="selectedIndex = idx"
          @click="launchItem(item)"
        >
          <div class="ql-icon-box">
            <img v-if="item.iconBase64" :src="item.iconBase64" :alt="item.title" class="ql-icon-img" />
            <svg v-else class="ql-icon-fallback" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
              <rect x="3" y="4" width="18" height="16" rx="3" />
              <path d="m8 9 3 3-3 3m5 0h3" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </div>

          <div class="ql-meta">
            <div class="ql-title-row">
              <span class="ql-title">{{ item.title }}</span>
              <span v-if="item.running && item.proxyState === 'proxied'" class="ql-pill running">已代理</span>
              <span v-else-if="item.running && item.proxyState === 'unproxied'" class="ql-pill warning">未代理</span>
              <span v-else-if="item.running && item.proxyState === 'proxy_mismatch'" class="ql-pill warning">代理已变更</span>
              <span v-if="launchingKey === item.key" class="ql-pill launching">启动中…</span>
            </div>
            <div class="ql-sub">{{ item.subtitle }}</div>
          </div>

          <span class="ql-action-hint">
            {{
              item.running && item.proxyState === "proxied"
                ? "↵ 置前窗口"
                : item.running
                  ? "↵ 重启并接管"
                  : "↵ 代理启动"
            }}
          </span>
        </div>

        <div v-if="installedItems.length > 0" class="ql-section-label">
          本机已安装应用 · 回车自动添加并代理启动
        </div>
        <div
          v-for="(item, i) in installedItems"
          :key="item.key"
          :ref="(el) => setItemRef(el, savedItems.length + i)"
          class="ql-row"
          :class="{ active: selectedIndex === savedItems.length + i }"
          @mouseenter="selectedIndex = savedItems.length + i"
          @click="launchItem(item)"
        >
          <div class="ql-icon-box">
            <svg class="ql-icon-fallback" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
              <rect x="3" y="4" width="18" height="16" rx="3" />
              <path d="M8 12h8m-4-4v8" stroke-linecap="round" />
            </svg>
          </div>

          <div class="ql-meta">
            <div class="ql-title-row">
              <span class="ql-title">{{ item.title }}</span>
              <span v-if="item.isElectron" class="ql-pill electron">Electron / Chromium</span>
              <span v-if="launchingKey === item.key" class="ql-pill launching">启动中…</span>
            </div>
            <div class="ql-sub">{{ item.subtitle }}</div>
          </div>

          <span class="ql-action-hint">↵ 添加并启动</span>
        </div>
      </template>
    </div>

    <!-- Footer -->
    <footer class="ql-footer">
      <div class="ql-proxy-status">
        <span
          class="ql-dot"
          :class="proxyOk === true ? 'ok' : proxyOk === false ? 'err' : ''"
        ></span>
        <span>SOCKS5 {{ proxyAddr }}</span>
      </div>
      <div class="ql-hints">
        <span>↑↓ 选择</span>
        <span>Enter 代理启动</span>
        <span>Esc 关闭</span>
      </div>
    </footer>
  </div>
</template>

<style scoped>
.ql-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  background: rgba(15, 21, 35, 0.98);
  border: 1px solid rgba(148, 163, 184, 0.24);
  border-radius: 14px;
  overflow: hidden;
  color: var(--text-primary);
}

.ql-search-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--border-subtle);
  background: rgba(18, 24, 38, 0.9);
}

.ql-search-icon {
  width: 20px;
  height: 20px;
  color: var(--accent-hover);
  flex-shrink: 0;
}

.ql-input {
  flex: 1;
  background: transparent;
  border: none;
  outline: none;
  color: var(--text-primary);
  font-size: 16px;
  line-height: 1.4;
}

.ql-input::placeholder {
  color: var(--text-muted);
  font-size: 14px;
}

.ql-esc-badge {
  background: rgba(148, 163, 184, 0.14);
  border: 1px solid rgba(148, 163, 184, 0.2);
  border-radius: 6px;
  color: var(--text-secondary);
  font-size: 11px;
  padding: 3px 8px;
  cursor: pointer;
}

.ql-esc-badge:hover {
  color: var(--text-primary);
  background: rgba(148, 163, 184, 0.24);
}

.ql-error {
  padding: 8px 16px;
  font-size: 12px;
  color: #fecaca;
  background: rgba(239, 68, 68, 0.16);
  border-bottom: 1px solid rgba(239, 68, 68, 0.3);
}

.ql-results {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 8px;
}

.ql-empty {
  height: 100%;
  display: grid;
  place-items: center;
  color: var(--text-muted);
  font-size: 13px;
}

.ql-section-label {
  padding: 6px 10px 4px;
  font-size: 11px;
  font-weight: 600;
  color: var(--text-muted);
  letter-spacing: 0.02em;
}

.ql-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 9px 12px;
  border-radius: 10px;
  cursor: pointer;
  border: 1px solid transparent;
  transition: background 0.12s, border-color 0.12s;
}

.ql-row.active {
  background: rgba(99, 102, 241, 0.18);
  border-color: rgba(99, 102, 241, 0.42);
}

.ql-icon-box {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: var(--bg-primary);
  border: 1px solid var(--border-subtle);
  display: grid;
  place-items: center;
  flex-shrink: 0;
  overflow: hidden;
}

.ql-icon-img {
  width: 26px;
  height: 26px;
  object-fit: contain;
}

.ql-icon-fallback {
  width: 18px;
  height: 18px;
  color: var(--text-secondary);
}

.ql-meta {
  flex: 1;
  min-width: 0;
}

.ql-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.ql-title {
  font-size: 14px;
  font-weight: 500;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ql-sub {
  font-size: 11.5px;
  color: var(--text-muted);
  font-family: "Cascadia Code", "SF Mono", "Consolas", monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 2px;
}

.ql-pill {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 999px;
  flex-shrink: 0;
}

.ql-pill.running {
  background: rgba(16, 185, 129, 0.16);
  color: #34d399;
}

.ql-pill.warning {
  background: rgba(245, 158, 11, 0.16);
  color: #fbbf24;
}

.ql-pill.electron {
  background: rgba(96, 165, 250, 0.15);
  color: #93c5fd;
}

.ql-pill.launching {
  background: rgba(99, 102, 241, 0.25);
  color: #c7d2fe;
}

.ql-action-hint {
  font-size: 11.5px;
  color: var(--text-muted);
  opacity: 0;
  flex-shrink: 0;
}

.ql-row.active .ql-action-hint {
  opacity: 1;
  color: #c7d2fe;
}

.ql-footer {
  height: 32px;
  padding: 0 14px;
  border-top: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  color: var(--text-secondary);
}

.ql-proxy-status {
  display: flex;
  align-items: center;
  gap: 7px;
  font-family: "Cascadia Code", "SF Mono", "Consolas", monospace;
}

.ql-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--text-muted);
}

.ql-dot.ok {
  background: var(--emerald);
}

.ql-dot.err {
  background: var(--danger);
}

.ql-hints {
  display: flex;
  gap: 12px;
  color: var(--text-muted);
}
</style>
