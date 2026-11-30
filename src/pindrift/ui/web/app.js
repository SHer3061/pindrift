"use strict";

const state = {
  data: null,
  servers: [],
  sources: [],
  stats: {},
  prefs: null,
  view: "overview",
  selectedServer: null,
  selectedSource: null,
  selectedSkill: null,
  skills: [],
  skillResults: {},
  detailTab: "overview",
  filter: "all",
  query: "",
  activity: [],
  busy: false,
  language: "en",
  previewLanguage: null,
};

const I18N = {
  en: {
    "app.subtitle": "MCP drift monitor",
    "nav.overview": "Overview",
    "nav.servers": "Servers",
    "nav.sources": "Sources",
    "nav.settings": "Settings",
    "safety.title": "Read-only by default",
    "safety.copy": "Check probes only pinned servers.",
    "search.placeholder": "Search servers",
    "action.scan": "Scan",
    "action.check": "Check",
    "hint.scan": "Reads configs only — no server is run.",
    "hint.check": "Compares now with the saved baseline to find changes.",
    "hint.pin": "Saves current state as baseline and runs the server once.",
    "hint.approve": "Accepts changes and updates the saved baseline.",
    "hint.test": "Parses this config file and shows how many servers it has.",
    "hint.add": "Registers a config file in a client pindrift does not know yet.",
    "hint.remove": "Unregisters a custom config file; built-in sources cannot be removed.",
    "guide.title": "What the buttons do",
    "hint.help": "Open help and a quick-start guide",
    "help.title": "How to use pindrift",
    "help.intro": "pindrift remembers a server's approved state and tells you when it changes. Nothing is deleted or changed here — reading is always safe.",
    "help.steps": "A simple routine",
    "help.step1": "1. Scan — see which servers are configured. Runs nothing.",
    "help.step2": "2. Open a server and read its Tools — this is what the model actually sees.",
    "help.step3": "3. Pin the servers you trust — saves the current state and runs each once.",
    "help.step4": "4. Later, Check — compares now with the saved state. If something changed, read Findings, then Approve if it was intended.",
    "help.buttons": "What each button does",
    "help.states": "What the status words mean",
    "help.close": "Got it",
    "help.skills": "Skills are instruction files and scripts for an agent. pindrift reads and hashes them, never runs them.",
    "hint.metric.ok": "How many match the saved baseline.",
    "hint.metric.drift": "How many changed since the saved baseline.",
    "hint.metric.new": "Discovered but never pinned yet.",
    "hint.metric.missing": "Pinned before but no longer in any config.",
    "hint.metric.unknown": "Could not be verified — not the same as clean.",
    "hint.state.ok": "Matches the saved baseline.",
    "hint.state.drift": "Differs from the saved baseline; open Findings to see what changed.",
    "hint.state.new": "Discovered but not pinned; not probed by a check.",
    "hint.state.missing": "Pinned before but not found in any config now.",
    "hint.state.unknown": "Could not be verified; do not treat this as clean.",
    "hint.state.unchecked": "No check has compared this server yet.",
    "page.overview": "Overview",
    "page.servers": "Servers",
    "page.sources": "Sources",
    "page.settings": "Settings",
    "nav.skills": "Skills",
    "page.skills": "Skills",
    "skills.title": "Agent skills",
    "skills.copy": "Instruction files and scripts that tell an agent what to do. Read-only: nothing here is run.",
    "skills.name": "Skill",
    "skills.client": "Client",
    "skills.path": "Path",
    "skills.empty.title": "No skills found",
    "skills.empty.copy": "Run Scan to look for SKILL.md files.",
    "skills.pin": "Remember",
    "skills.detail.name": "Name",
    "skills.detail.description": "Description",
    "skills.detail.files": "Files hashed",
    "skills.detail.sha": "Directory hash",
    "skills.detail.findings": "Findings",
    "skills.detail.no_findings": "No findings.",
    "skills.detail.not_checked": "Run Check to compare this skill with the saved state.",
    "skills.summary": "Skills: {total} scanned · {pinned} pinned · {drift} changed",
    "toast.check_all": "Check done: {drift} server(s) changed, {skillDrift} skill(s) changed, {unknown} unverified",
    "hero.eyebrow": "MCP surface",
    "hero.title": "Know what your agents can do.",
    "hero.copy": "pindrift pins the state you approved and shows what changed — tool by tool, capability by capability.",
    "hero.check": "Run a check",
    "hero.servers": "Browse servers",
    "metric.ok": "OK",
    "metric.drift": "Drift",
    "metric.new": "New",
    "metric.unknown": "Unknown",
    "metric.missing": "Missing",
    "metric.empty": "Not checked yet",
    "baseline.kicker": "Baseline",
    "baseline.none": "No baseline yet",
    "baseline.review": "Review servers",
    "baseline.check": "Check now",
    "baseline.meta": "{total} target(s) · {pinned} pinned · {unpinned} unpinned",
    "activity.kicker": "This session",
    "activity.empty": "No actions yet. Scan or check to begin.",
    "overview.servers": "Servers at a glance",
    "overview.viewall": "View all",
    "filter.all": "All",
    "filter.drift": "Drift",
    "filter.pinned": "Pinned",
    "filter.unpinned": "Unpinned",
    "table.server": "Server",
    "table.clients": "Clients",
    "table.state": "State",
    "table.transport": "Transport",
    "servers.empty.title": "No servers found",
    "servers.empty.copy": "Run Scan to read the configured MCP clients.",
    "servers.empty.scan": "No servers discovered yet. Run Scan.",
    "servers.count": "{shown} of {total}",
    "detail.select.title": "Select a server",
    "detail.select.copy": "Its tools, capabilities and findings will appear here.",
    "detail.pin": "Pin",
    "detail.approve": "Approve",
    "detail.approve_first": "Approve (pin first)",
    "detail.tab.overview": "Overview",
    "detail.tab.tools": "Tools",
    "detail.tab.findings": "Findings",
    "detail.no_manifest": "Manifest not captured. Check probes pinned servers; pin captures the first manifest.",
    "detail.no_tools": "No tool manifest captured for this server.",
    "detail.run_check": "Run Check to compare this server with the baseline.",
    "detail.no_findings": "No findings.",
    "detail.capabilities": "Capabilities",
    "detail.pinned": "Pinned",
    "detail.config": "Config",
    "detail.artifact": "Artifact",
    "detail.artifact_sha": "Artifact sha",
    "detail.tools": "Tools",
    "detail.tools_sha": "Tools sha",
    "detail.probe_error": "Probe error",
    "detail.aliases": "Aliases",
    "detail.tools_captured": "{n} captured",
    "detail.not_captured": "not captured",
    "detail.parameters": "parameters: {list}",
    "detail.content_risk": "content risk: {level}",
    "source.client": "Client",
    "source.scope": "Scope",
    "source.origin": "Origin",
    "source.status": "Status",
    "source.path": "Path",
    "sources.title": "Config sources",
    "sources.meta_initial": "Built-in and manually registered files.",
    "sources.meta": "{n} source(s) · {custom} custom",
    "sources.test": "Test",
    "sources.remove": "Remove",
    "sources.add": "Add source",
    "sources.detail_hint": "Select a source to inspect it.",
    "sources.detail_format": "format: {format} · {status} · supported: {supported}",
    "sources.status.ok": "ok",
    "sources.status.missing": "missing",
    "sources.status.unsupported": "unsupported",
    "settings.title": "Workspace",
    "settings.copy": "These preferences are stored in ~/.pindrift/ui.json.",
    "settings.root": "Project root",
    "settings.timeout": "Probe timeout (seconds)",
    "settings.failon": "Fail on",
    "settings.theme": "Theme",
    "settings.language": "Language",
    "settings.include": "Include project-scoped configs",
    "settings.dedupe": "Dedupe identical servers across clients",
    "settings.save": "Save settings",
    "settings.reset": "Reset",
    "theme.system": "system",
    "theme.light": "light",
    "theme.dark": "dark",
    "language.system": "system",
    "language.en": "English",
    "language.zh": "中文",
    "status.loading": "Loading…",
    "status.connecting": "Connecting to pindrift…",
    "status.loaded": "loaded {n} server(s)",
    "status.bridge_unavailable": "Bridge unavailable",
    "status.checked": "checked {n} target(s)",
    "status.wrote": "wrote {n} pin(s)",
    "status.settings": "settings applied",
    "status.scan_complete": "Scan complete",
    "busy.working": "Working…",
    "busy.scanning": "Scanning configuration sources",
    "busy.scanning_copy": "No server is executed during a scan.",
    "busy.checking": "Checking against the baseline",
    "busy.checking_copy": "Only servers with a pin are probed.",
    "busy.pinning": "Pinning server(s)",
    "busy.approving": "Approving current state",
    "busy.probing": "Probing selected servers once.",
    "state.ok": "ok",
    "state.drift": "drift",
    "state.new": "new",
    "state.missing": "missing",
    "state.unknown": "unknown",
    "state.unchecked": "unchecked",
    "state.yes": "yes",
    "state.no": "no",
    "severity.info": "info",
    "severity.low": "low",
    "severity.medium": "medium",
    "severity.high": "high",
    "severity.critical": "critical",
    "modal.pin_title": "Pin server",
    "modal.approve_title": "Approve current state",
    "modal.pin_copy": "This records the current state as trusted and probes the server once, which executes it.",
    "modal.approve_copy": "This replaces the existing pin with the current state. Review the findings before approving.",
    "modal.cancel": "Cancel",
    "modal.remove_title": "Remove source",
    "modal.remove_copy": "Remove {path} from the registry?",
    "modal.add_title": "Add config source",
    "modal.add_copy": "Register a JSON, JSONC or TOML config for a client that is not built in. The path must be absolute.",
    "modal.add_client": "Client",
    "modal.add_path": "Config path",
    "modal.add_scope": "Scope",
    "modal.add_format": "Format",
    "modal.add_container": "Container key",
    "modal.add_browse": "Browse",
    "modal.add_save": "Add source",
    "modal.source_test": "Source test",
    "modal.remove": "Remove",
    "modal.close": "Close",
    "toast.scan_complete": "Scan complete",
    "toast.check_complete": "Check complete: {drift} drift, {unknown} unknown",
    "toast.source_added": "Source added",
    "toast.source_removed": "Source removed",
    "toast.settings_saved": "Settings saved",
    "toast.pinned": "Pinned {n} server(s)",
    "toast.approved": "Approved {n} server(s)",
    "toast.select_server": "Select a server first",
    "toast.pin_first": "Pin the server before approving a change",
    "toast.select_source": "Select a custom source first",
    "toast.no_pins": "No pins yet. Select a server and Pin it first.",
    "activity.workspace_loaded": "Loaded workspace",
    "activity.scanned": "Scanned {n} server(s)",
    "activity.checked": "Check: {drift} drift · {ok} ok · {unknown} unknown",
    "activity.pinned": "Pinned {n} server(s)",
    "activity.approved": "Approved {n} server(s)",
    "activity.source_added": "Added source {client}",
    "activity.settings": "Updated workspace settings",
    "common.na": "n/a",
  },
  zh: {
    "app.subtitle": "MCP 漂移监控",
    "nav.overview": "总览",
    "nav.servers": "服务器",
    "nav.sources": "配置源",
    "nav.settings": "设置",
    "safety.title": "默认只读",
    "safety.copy": "检查只探测已固定的服务器。",
    "search.placeholder": "搜索服务器",
    "action.scan": "扫描",
    "action.check": "检查",
    "hint.scan": "只读取配置，不运行任何服务器。",
    "hint.check": "把现在的状态和记住的状态对比，找出变化。",
    "hint.pin": "记住当前状态，会运行服务器一次。",
    "hint.approve": "接受变化，更新记住的状态。",
    "hint.test": "读取这个配置文件，看看里面有几个服务器。",
    "hint.add": "登记一个 pindrift 还不认识的客户端配置文件。",
    "hint.remove": "取消登记一个自定义配置文件；内置配置源不能移除。",
    "guide.title": "这些按钮是干什么的",
    "hint.help": "打开帮助和快速上手说明",
    "help.title": "如何使用 pindrift",
    "help.intro": "pindrift 会记住服务器的「已批准状态」，并在它变化时告诉你。这里不会删除或修改任何东西——只读取总是安全的。",
    "help.steps": "简单上手四步",
    "help.step1": "1. 扫描 — 看看配置了哪些服务器，不运行任何东西。",
    "help.step2": "2. 打开一个服务器，看「工具」标签 — 这是模型真正读到的内容。",
    "help.step3": "3. 固定你信任的服务器 — 记住当前状态，每个会运行一次。",
    "help.step4": "4. 之后点检查 — 把现在和记住的状态对比。有变化就打开「发现项」看证据，确认是自己的改动再点批准。",
    "help.buttons": "每个按钮做什么",
    "help.states": "状态词是什么意思",
    "help.close": "知道了",
    "help.skills": "技能是给智能体的说明文件和脚本。pindrift 只读取并计算它们的哈希，从不运行它们。",
    "hint.metric.ok": "和记住的状态一致的服务器数量。",
    "hint.metric.drift": "和记住的状态相比有变化的数量。",
    "hint.metric.new": "发现了但还没记住的服务器数量。",
    "hint.metric.missing": "以前记住过、现在配置文件里找不到了的数量。",
    "hint.metric.unknown": "没能确认状态的数量，不等于没问题。",
    "hint.state.ok": "和记住的状态一致。",
    "hint.state.drift": "和记住的状态不一样了；打开「发现项」看具体变化。",
    "hint.state.new": "刚发现、还没记住；检查不会运行它。",
    "hint.state.missing": "以前记住过，现在配置文件里找不到了。",
    "hint.state.unknown": "没能确认状态，不要当成没问题。",
    "hint.state.unchecked": "还没有检查过这个服务器。",
    "page.overview": "总览",
    "page.servers": "服务器",
    "page.sources": "配置源",
    "page.settings": "设置",
    "nav.skills": "技能",
    "page.skills": "技能",
    "skills.title": "Agent 技能",
    "skills.copy": "告诉智能体做什么的说明文件和脚本。只读：这里不会运行任何东西。",
    "skills.name": "技能",
    "skills.client": "客户端",
    "skills.path": "路径",
    "skills.empty.title": "没有发现技能",
    "skills.empty.copy": "点击扫描，查找 SKILL.md 文件。",
    "skills.pin": "记住",
    "skills.detail.name": "名称",
    "skills.detail.description": "描述",
    "skills.detail.files": "已哈希文件数",
    "skills.detail.sha": "目录哈希",
    "skills.detail.findings": "发现项",
    "skills.detail.no_findings": "没有发现项。",
    "skills.detail.not_checked": "点击检查，把这个技能和记住的状态对比。",
    "skills.summary": "技能：扫描 {total} 个 · 已固定 {pinned} 个 · 有变化 {drift} 个",
    "toast.check_all": "检查完成：{drift} 个服务器有变化，{skillDrift} 个技能有变化，{unknown} 个没查清",
    "hero.eyebrow": "MCP 暴露面",
    "hero.title": "看清你的智能体能做什么。",
    "hero.copy": "pindrift 固定你批准过的状态，并展示每个工具、每项能力发生了什么变化。",
    "hero.check": "立即检查",
    "hero.servers": "浏览服务器",
    "metric.ok": "没变化",
    "metric.drift": "有变化",
    "metric.new": "新发现",
    "metric.unknown": "没查清",
    "metric.missing": "不见了",
    "metric.empty": "还没检查",
    "baseline.kicker": "信任基线",
    "baseline.none": "尚未建立基线",
    "baseline.review": "查看服务器",
    "baseline.check": "立即检查",
    "baseline.meta": "{total} 个目标 · {pinned} 个已固定 · {unpinned} 个未固定",
    "activity.kicker": "本次会话",
    "activity.empty": "还没有操作。先扫描或检查。",
    "overview.servers": "服务器概览",
    "overview.viewall": "查看全部",
    "filter.all": "全部",
    "filter.drift": "漂移",
    "filter.pinned": "已固定",
    "filter.unpinned": "未固定",
    "table.server": "服务器",
    "table.clients": "客户端",
    "table.state": "状态",
    "table.transport": "传输",
    "servers.empty.title": "没有发现服务器",
    "servers.empty.copy": "点击扫描，读取已配置的 MCP 客户端。",
    "servers.empty.scan": "还没有发现服务器，先扫描。",
    "servers.count": "{shown}/{total}",
    "detail.select.title": "选择一个服务器",
    "detail.select.copy": "这里会显示它的工具、能力和发现项。",
    "detail.pin": "固定",
    "detail.approve": "批准",
    "detail.approve_first": "批准（请先固定）",
    "detail.tab.overview": "概览",
    "detail.tab.tools": "工具",
    "detail.tab.findings": "发现项",
    "detail.no_manifest": "尚未捕获工具清单。检查会探测已固定的服务器；固定会捕获第一份清单。",
    "detail.no_tools": "这个服务器还没有工具清单。",
    "detail.run_check": "运行检查才会与基线比较。",
    "detail.no_findings": "没有发现项。",
    "detail.capabilities": "能力",
    "detail.pinned": "已固定",
    "detail.config": "配置",
    "detail.artifact": "产物",
    "detail.artifact_sha": "产物 SHA",
    "detail.tools": "工具",
    "detail.tools_sha": "工具 SHA",
    "detail.probe_error": "探测错误",
    "detail.aliases": "别名",
    "detail.tools_captured": "{n} 个已捕获",
    "detail.not_captured": "未捕获",
    "detail.parameters": "参数：{list}",
    "detail.content_risk": "内容风险：{level}",
    "source.client": "客户端",
    "source.scope": "作用域",
    "source.origin": "来源",
    "source.status": "状态",
    "source.path": "路径",
    "sources.title": "配置源",
    "sources.meta_initial": "内置源和手动注册的文件。",
    "sources.meta": "{n} 个配置源 · {custom} 个自定义",
    "sources.test": "测试",
    "sources.remove": "移除",
    "sources.add": "添加配置源",
    "sources.detail_hint": "选择一个配置源查看详情。",
    "sources.detail_format": "格式：{format} · {status} · 支持：{supported}",
    "sources.status.ok": "正常",
    "sources.status.missing": "缺失",
    "sources.status.unsupported": "不支持",
    "settings.title": "工作区",
    "settings.copy": "这些偏好保存在 ~/.pindrift/ui.json。",
    "settings.root": "项目根目录",
    "settings.timeout": "探测超时（秒）",
    "settings.failon": "失败阈值",
    "settings.theme": "主题",
    "settings.language": "语言",
    "settings.include": "包含项目级配置",
    "settings.dedupe": "合并多个客户端中的相同服务器",
    "settings.save": "保存设置",
    "settings.reset": "重置",
    "theme.system": "跟随系统",
    "theme.light": "浅色",
    "theme.dark": "深色",
    "language.system": "跟随系统",
    "language.en": "English",
    "language.zh": "中文",
    "status.loading": "加载中…",
    "status.connecting": "正在连接 pindrift…",
    "status.loaded": "已加载 {n} 个服务器",
    "status.bridge_unavailable": "界面桥接不可用",
    "status.checked": "已检查 {n} 个目标",
    "status.wrote": "已写入 {n} 条固定记录",
    "status.settings": "设置已应用",
    "status.scan_complete": "扫描完成",
    "busy.working": "处理中…",
    "busy.scanning": "正在扫描配置源",
    "busy.scanning_copy": "扫描不会执行任何服务器。",
    "busy.checking": "正在与基线比较",
    "busy.checking_copy": "只探测已经固定的服务器。",
    "busy.pinning": "正在固定服务器",
    "busy.approving": "正在批准当前状态",
    "busy.probing": "将执行选中的服务器一次。",
    "state.ok": "没变化",
    "state.drift": "有变化",
    "state.new": "新发现",
    "state.missing": "不见了",
    "state.unknown": "没查清",
    "state.unchecked": "还没查",
    "state.yes": "是",
    "state.no": "否",
    "severity.info": "提示",
    "severity.low": "低",
    "severity.medium": "中",
    "severity.high": "高",
    "severity.critical": "严重",
    "modal.pin_title": "固定服务器",
    "modal.approve_title": "批准当前状态",
    "modal.pin_copy": "这会把当前状态记录为信任状态，并执行服务器一次以捕获工具清单。",
    "modal.approve_copy": "这会用当前状态替换已有的固定记录。批准前请先查看发现项。",
    "modal.cancel": "取消",
    "modal.remove_title": "移除配置源",
    "modal.remove_copy": "从注册表中移除 {path}？",
    "modal.add_title": "添加配置源",
    "modal.add_copy": "为未内置的客户端注册 JSON、JSONC 或 TOML 配置。路径必须是绝对路径。",
    "modal.add_client": "客户端",
    "modal.add_path": "配置路径",
    "modal.add_scope": "作用域",
    "modal.add_format": "格式",
    "modal.add_container": "容器键",
    "modal.add_browse": "浏览",
    "modal.add_save": "添加配置源",
    "modal.source_test": "配置源测试",
    "modal.remove": "移除",
    "modal.close": "关闭",
    "toast.scan_complete": "扫描完成，没有运行任何服务器",
    "toast.check_complete": "检查完成：{drift} 个有变化，{unknown} 个没查清",
    "toast.source_added": "配置源已添加",
    "toast.source_removed": "配置源已移除",
    "toast.settings_saved": "设置已保存",
    "toast.pinned": "已记住 {n} 个服务器（各运行一次）",
    "toast.approved": "已用当前状态更新 {n} 个服务器，变化被接受",
    "toast.select_server": "请先选择一个服务器",
    "toast.pin_first": "批准变化前请先固定服务器",
    "toast.select_source": "请先选择一个自定义配置源",
    "toast.no_pins": "还没有固定记录。请先选择服务器并点击固定。",
    "activity.workspace_loaded": "工作区已加载",
    "activity.scanned": "已扫描 {n} 个服务器",
    "activity.checked": "检查：{drift} 个漂移 · {ok} 个正常 · {unknown} 个未知",
    "activity.pinned": "已固定 {n} 个服务器",
    "activity.approved": "已批准 {n} 个服务器",
    "activity.source_added": "已添加配置源 {client}",
    "activity.settings": "已更新工作区设置",
    "common.na": "暂无",
  },
};

const $ = (id) => document.getElementById(id);

function resolveLanguage(preference) {
  if (preference === "en" || preference === "zh") return preference;
  const locales = navigator.languages && navigator.languages.length
    ? navigator.languages
    : [navigator.language || "en"];
  return locales.some((locale) => String(locale).toLowerCase().startsWith("zh")) ? "zh" : "en";
}

function t(key, params) {
  const table = I18N[state.language] || I18N.en;
  let template = table[key];
  if (template === undefined) template = I18N.en[key];
  if (template === undefined) template = key;
  return template.replace(/\{(\w+)\}/g, (_, name) => {
    if (params && Object.prototype.hasOwnProperty.call(params, name)) return String(params[name]);
    return "";
  });
}

function applyLanguage() {
  const preference = state.previewLanguage !== null
    ? state.previewLanguage
    : (state.prefs ? state.prefs.language : "system");
  state.language = resolveLanguage(preference);
  document.documentElement.lang = state.language === "zh" ? "zh-CN" : "en";
  document.title = state.language === "zh" ? "pindrift · MCP 漂移监控" : "pindrift · MCP drift monitor";
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    node.textContent = t(node.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
    node.placeholder = t(node.dataset.i18nPlaceholder);
  });
  document.querySelectorAll("[data-i18n-title]").forEach((node) => {
    node.title = t(node.dataset.i18nTitle);
  });
  const langButton = $("langBtn");
  if (langButton) langButton.textContent = state.language === "zh" ? "EN" : "中文";
  const languageSelect = $("prefLanguage");
  if (languageSelect) languageSelect.value = preference;
  const page = state.view || "overview";
  $("pageTitle").textContent = t(`page.${page}`);
}

async function toggleLanguage() {
  if (!state.prefs) return;
  state.previewLanguage = null;
  state.prefs = Object.assign({}, state.prefs, { language: state.language === "zh" ? "en" : "zh" });
  applyLanguage();
  renderAll();
  try {
    const result = await api("save_prefs", state.prefs);
    if (result && result.prefs) state.prefs = result.prefs;
    applyLanguage();
    renderAll();
  } catch (error) {
    toast(error.message, true);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function apiReady() {
  if (window.pywebview && window.pywebview.api) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("pywebview bridge did not become ready")), 8000);
    window.addEventListener("pywebviewready", () => {
      clearTimeout(timer);
      resolve();
    }, { once: true });
  });
}

async function api(method, ...args) {
  if (!window.pywebview || !window.pywebview.api || typeof window.pywebview.api[method] !== "function") {
    throw new Error(`bridge method unavailable: ${method}`);
  }
  const response = await window.pywebview.api[method](...args);
  if (!response || response.ok !== true) {
    const error = response && response.error ? response.error : {};
    const message = error.message || "request failed";
    const hint = error.hint ? ` ${error.hint}` : "";
    throw new Error(message + hint);
  }
  return response.data;
}

function setStatus(text, right) {
  $("statusText").textContent = text;
  if (right !== undefined) $("statusRight").textContent = right;
}

function toast(message, bad) {
  const node = el("div", "toast" + (bad ? " bad" : ""), message);
  $("toastHost").appendChild(node);
  setTimeout(() => {
    node.style.opacity = "0";
    setTimeout(() => node.remove(), 250);
  }, 3200);
}

function showError(message) {
  const banner = $("errorBanner");
  banner.textContent = message || "";
  banner.classList.toggle("hidden", !message);
}

function clearError() {
  showError("");
}

function addActivity(key, params, kind) {
  state.activity.unshift({
    key,
    params: params || {},
    kind: kind || "",
    at: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  });
  state.activity = state.activity.slice(0, 12);
  renderActivity();
}

function themeValue(value) {
  if (value === "system") {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  return value === "dark" ? "dark" : "light";
}

function applyTheme(value) {
  document.documentElement.dataset.theme = themeValue(value || "system");
}

function setView(view) {
  state.view = view;
  document.querySelectorAll(".nav-item").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((section) => {
    section.classList.toggle("active", section.id === `view-${view}`);
  });
  const titles = { overview: t("page.overview"), servers: t("page.servers"), skills: t("page.skills"), sources: t("page.sources"), settings: t("page.settings") };
  $("pageTitle").textContent = titles[view] || t("page.overview");
  if (view === "servers") renderServerTable();
  if (view === "skills") renderSkills();
  if (view === "sources") renderSources();
  if (view === "settings") fillSettings();
}

function setBusy(visible) {
  state.busy = visible;
  $("busy").classList.toggle("hidden", !visible);
  ["scanBtn", "checkBtn"].forEach((id) => { $(id).disabled = visible; });
}

function busy(title, copy) {
  $("busyTitle").textContent = title;
  $("busyCopy").textContent = copy || "";
  $("progressBar").style.width = "0%";
  $("progressBar").parentElement.classList.add("indeterminate");
  setBusy(true);
}

function busyProgress(done, total, current) {
  const bar = $("progressBar");
  bar.parentElement.classList.remove("indeterminate");
  const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
  bar.style.width = `${pct}%`;
  $("busyCopy").textContent = total > 0 ? `${done}/${total} · ${current}` : current || "";
}

function hideBusy() {
  setBusy(false);
}

function metricCard(key, label) {
  const raw = state.stats ? state.stats[key] : null;
  const empty = raw === null || raw === undefined;
  const card = el("div", `metric ${key}` + (empty ? " metric-empty" : ""));
  card.dataset.i18nTitle = `hint.metric.${key}`;
  card.title = t(`hint.metric.${key}`);
  card.appendChild(el("div", "metric-label", label));
  card.appendChild(el("div", "metric-value", empty ? t("metric.empty") : raw));
  return card;
}

function renderMetrics() {
  const host = $("metrics");
  clear(host);
  [["ok", "metric.ok"], ["drift", "metric.drift"], ["new", "metric.new"], ["unknown", "metric.unknown"], ["missing", "metric.missing"]]
    .forEach(([key, label]) => host.appendChild(metricCard(key, t(label))));
}

function renderActivity() {
  const host = $("activityList");
  clear(host);
  if (!state.activity.length) {
    host.appendChild(el("div", "activity-empty", t("activity.empty")));
    return;
  }
  state.activity.forEach((item) => {
    const row = el("div", `activity-item ${item.kind}`);
    row.appendChild(el("div", "activity-dot"));
    const body = el("div");
    body.appendChild(document.createTextNode(t(item.key, item.params)));
    body.appendChild(el("span", "activity-time", item.at));
    row.appendChild(body);
    host.appendChild(row);
  });
}

function renderOverview() {
  renderMetrics();
  renderActivity();
  renderOverviewServers();
  const baseline = state.data ? state.data.baselineLabel : "";
  $("baselineValue").textContent = baseline && baseline.includes("no baseline") ? t("baseline.none") : (baseline || t("baseline.none"));
  const total = state.stats.total || 0;
  const pinned = state.stats.pinned || 0;
  $("baselineMeta").textContent = t("baseline.meta", { total, pinned, unpinned: Math.max(total - pinned, 0) });
  const summary = $("skillsSummary");
  if (summary) {
    const skills = state.skills || [];
    summary.textContent = t("skills.summary", {
      total: skills.length,
      pinned: skills.filter((s) => s.pinned).length,
      drift: skills.filter((s) => s.state === "drift").length,
    });
    summary.classList.toggle("hidden", skills.length === 0);
  }
  if (state.data && state.data.app) {
    $("versionLabel").textContent = `pindrift ${state.data.app.version}`;
    $("statusRight").textContent = `pindrift ${state.data.app.version}`;
  }
}

function renderOverviewServers() {
  const body = $("overviewRows");
  if (!body) return;
  clear(body);
  if (!state.servers.length) {
    const row = el("tr");
    const cell = el("td", "muted", t("servers.empty.scan"));
    cell.colSpan = 4;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  const priority = { drift: 0, unknown: 1, new: 2, missing: 3, ok: 4 };
  const servers = state.servers.slice().sort((a, b) => {
    const left = priority[a.state] === undefined ? 5 : priority[a.state];
    const right = priority[b.state] === undefined ? 5 : priority[b.state];
    return left - right || a.id.localeCompare(b.id);
  }).slice(0, 5);
  servers.forEach((server) => {
    const row = el("tr");
    row.addEventListener("click", () => {
      setView("servers");
      state.filter = "all";
      document.querySelectorAll("#serverFilters .seg").forEach((item) => {
        item.classList.toggle("active", item.dataset.filter === "all");
      });
      renderServerTable();
      selectServer(server.id);
    });
    row.appendChild(el("td", "server-name", server.id));
    row.appendChild(el("td", "muted", (server.clients || []).join(", ")));
    const stateCell = el("td");
    stateCell.appendChild(statePill(server));
    row.appendChild(stateCell);
    row.appendChild(el("td", "muted", server.transport));
    body.appendChild(row);
  });
}

function statePill(server) {
  const value = server.state === null || server.state === undefined ? "unchecked" : server.state;
  const pill = el("span", `pill state-${value}`, t(`state.${value}`));
  pill.dataset.i18nTitle = `hint.state.${value}`;
  pill.title = t(`hint.state.${value}`);
  return pill;
}

function filteredServers() {
  const query = state.query.trim().toLowerCase();
  return state.servers.filter((server) => {
    const matchesQuery = !query || [server.id, server.name, ...(server.clients || [])]
      .join(" ").toLowerCase().includes(query);
    if (!matchesQuery) return false;
    if (state.filter === "pinned") return server.pinned;
    if (state.filter === "unpinned") return !server.pinned;
    if (state.filter === "drift") return server.state === "drift";
    return true;
  });
}

function selectServer(id) {
  state.selectedServer = id;
  state.detailTab = "overview";
  document.querySelectorAll("#serverRows tr").forEach((row) => {
    row.classList.toggle("selected", row.dataset.id === id);
  });
  renderDetail();
}

function renderServerTable() {
  const body = $("serverRows");
  clear(body);
  const rows = filteredServers();
  $("serverCount").textContent = t("servers.count", { shown: rows.length, total: state.servers.length });
  $("serverEmpty").classList.toggle("hidden", rows.length > 0);

  rows.forEach((server) => {
    const row = el("tr");
    row.dataset.id = server.id;
    if (server.id === state.selectedServer) row.classList.add("selected");
    row.addEventListener("click", () => selectServer(server.id));

    const name = el("td", "server-name", server.id);
    const clients = el("td", "muted", (server.clients || []).join(", ") || server.id.split(":")[0]);
    const stateCell = el("td");
    stateCell.appendChild(statePill(server));
    const transport = el("td", "muted", server.transport || "unknown");
    row.append(name, clients, stateCell, transport);
    body.appendChild(row);
  });

  if (state.selectedServer && rows.some((server) => server.id === state.selectedServer)) {
    renderDetail();
  } else if (!rows.length) {
    state.selectedServer = null;
    renderDetail();
  }
}

function findSelectedServer() {
  return state.servers.find((server) => server.id === state.selectedServer) || null;
}

function kvRow(term, value) {
  const dt = el("dt", "", term);
  const dd = el("dd", "", value === null || value === undefined || value === "" ? "—" : value);
  return [dt, dd];
}

function renderDetail() {
  const host = $("serverDetail");
  clear(host);
  const server = findSelectedServer();
  if (!server) {
    const empty = el("div", "detail-empty");
    empty.appendChild(el("div", "empty-title", t("detail.select.title")));
    empty.appendChild(el("div", "empty-copy", t("detail.select.copy")));
    host.appendChild(empty);
    return;
  }

  const head = el("div", "detail-head");
  const headRow = el("div", "detail-head-row");
  const titleWrap = el("div");
  titleWrap.appendChild(el("div", "detail-title", server.id));
  titleWrap.appendChild(el("div", "detail-sub", `${(server.clients || []).join(", ")} · ${server.transport}`));
  headRow.appendChild(titleWrap);
  headRow.appendChild(statePill(server));
  head.appendChild(headRow);

  const actions = el("div", "detail-actions");
  const pin = el("button", "btn ghost", t("detail.pin"));
  pin.type = "button";
  pin.dataset.i18nTitle = "hint.pin";
  pin.title = t("hint.pin");
  pin.addEventListener("click", () => startWrite("pin"));
  const approve = el("button", "btn ghost", server.pinned ? t("detail.approve") : t("detail.approve_first"));
  approve.type = "button";
  approve.dataset.i18nTitle = "hint.approve";
  approve.title = t("hint.approve");
  approve.disabled = !server.pinned;
  approve.addEventListener("click", () => startWrite("approve"));
  actions.append(pin, approve);
  head.appendChild(actions);
  host.appendChild(head);

  const tabs = el("div", "tabs");
  [["overview", "detail.tab.overview"], ["tools", "detail.tab.tools"], ["findings", "detail.tab.findings"]].forEach(([key, label]) => {
    const tab = el("button", "tab" + (state.detailTab === key ? " active" : ""), t(label));
    tab.type = "button";
    tab.addEventListener("click", () => { state.detailTab = key; renderDetail(); });
    tabs.appendChild(tab);
  });
  host.appendChild(tabs);

  const body = el("div", "detail-body");
  if (state.detailTab === "overview") renderOverviewTab(body, server);
  if (state.detailTab === "tools") renderToolsTab(body, server);
  if (state.detailTab === "findings") renderFindingsTab(body, server);
  host.appendChild(body);
}

function renderOverviewTab(host, server) {
  const capabilities = server.capabilities || [];
  if (capabilities.length) {
    const capSection = el("div", "section-gap");
    capSection.appendChild(el("div", "mini-title", t("detail.capabilities")));
    const chips = el("div", "chip-row");
    capabilities.forEach((cap) => {
      chips.appendChild(el("span", `pill risk-${cap.risk}`, `${cap.label} · ${cap.facet}`));
    });
    capSection.appendChild(chips);
    host.appendChild(capSection);
  }

  const kv = el("dl", "kv");
  const rows = [
    [t("detail.pinned"), server.pinned ? t("state.yes") : t("state.no")],
    [t("detail.config"), server.configPath],
    [t("detail.artifact"), `${server.artifact.kind} ${server.artifact.target}`.trim()],
    [t("detail.artifact_sha"), server.artifact.sha256 || t("state.unknown")],
    [t("detail.tools"), server.hasManifest ? t("detail.tools_captured", { n: server.tools.length }) : t("detail.not_captured")],
    [t("detail.tools_sha"), server.toolsHash || t("common.na")],
    [t("detail.probe_error"), server.probeError || t("common.na")],
    [t("detail.aliases"), (server.aliases || []).join(", ")],
  ];
  rows.forEach(([term, value]) => {
    const [dt, dd] = kvRow(term, value);
    if ([t("detail.config"), t("detail.artifact_sha"), t("detail.artifact"), t("detail.tools_sha")].includes(term)) {
      dd.classList.add("mono");
    }
    kv.append(dt, dd);
  });
  host.appendChild(kv);

  if (!server.hasManifest) {
    const note = el("div", "no-findings", t("detail.no_manifest"));
    host.appendChild(note);
  }
}

function renderToolsTab(host, server) {
  if (!server.tools || !server.tools.length) {
    host.appendChild(el("div", "no-findings", t("detail.no_tools")));
    return;
  }
  server.tools.forEach((tool) => {
    const item = el("div", "tool-item");
    item.appendChild(el("div", "tool-name", tool.name));
    if (tool.description) item.appendChild(el("div", "tool-desc", tool.description));
    if (tool.properties && tool.properties.length) {
      item.appendChild(el("div", "tool-meta", t("detail.parameters", { list: tool.properties.join(", ") })));
    }
    if (tool.capabilities && tool.capabilities.length) {
      const chips = el("div", "chip-row");
      tool.capabilities.forEach((cap) => {
        chips.appendChild(el("span", `pill risk-${cap.risk}`, `${cap.label} · ${cap.facet}`));
      });
      item.appendChild(chips);
    }
    if (tool.contentRisk && tool.contentRisk.severity) {
      item.appendChild(el("div", "tool-meta", t("detail.content_risk", { level: t(`severity.${tool.contentRisk.severity}`) })));
      if (tool.contentRisk.summary.length) {
        const pre = el("pre", "evidence", tool.contentRisk.summary.join("\n"));
        item.appendChild(pre);
      }
    }
    host.appendChild(item);
  });
}

function renderFindingsTab(host, server) {
  if (!server.findings || !server.findings.length) {
    host.appendChild(el("div", "no-findings",
      server.state === null ? t("detail.run_check") : t("detail.no_findings")));
    return;
  }
  server.findings.forEach((finding) => {
    const item = el("div", `finding sev-${finding.severity}`);
    item.appendChild(el("div", "finding-title", `[${t(`severity.${finding.severity}`)}] ${finding.title}`));
    if (finding.detail) item.appendChild(el("div", "finding-detail", finding.detail));
    if (finding.evidence && finding.evidence.length) {
      item.appendChild(el("pre", "evidence", finding.evidence.join("\n")));
    }
    host.appendChild(item);
  });
}

function renderSkills() {
  const body = $("skillRows");
  if (!body) return;
  clear(body);
  $("skillEmpty").classList.toggle("hidden", state.skills.length > 0);
  state.skills.forEach((skill) => {
    const row = el("tr");
    row.dataset.id = skill.id;
    if (skill.id === state.selectedSkill) row.classList.add("selected");
    row.addEventListener("click", () => {
      state.selectedSkill = skill.id;
      renderSkills();
    });
    row.appendChild(el("td", "server-name", skill.name));
    const stateCell = el("td");
    const value = skill.state === null || skill.state === undefined ? "unchecked" : skill.state;
    const pill = el("span", `pill state-${value}`, t(`state.${value}`));
    pill.dataset.i18nTitle = `hint.state.${value}`;
    pill.title = t(`hint.state.${value}`);
    stateCell.appendChild(pill);
    row.append(el("td", "muted", skill.client), el("td", "muted path-cell", skill.path));
    body.appendChild(row);
  });
  renderSkillDetail();
}

function renderSkillDetail() {
  const host = $("skillDetail");
  if (!host) return;
  clear(host);
  const skill = state.skills.find((s) => s.id === state.selectedSkill);
  if (!skill) {
    const empty = el("div", "detail-empty");
    empty.appendChild(el("div", "empty-title", t("detail.select.title")));
    empty.appendChild(el("div", "empty-copy", t("detail.select.copy")));
    host.appendChild(empty);
    return;
  }
  const head = el("div", "detail-head");
  const titleWrap = el("div");
  titleWrap.appendChild(el("div", "detail-title", skill.name));
  titleWrap.appendChild(el("div", "detail-sub", `${skill.client} · ${skill.id}`));
  head.appendChild(titleWrap);
  if (skill.pinned) {
    const pinBtn = el("button", "btn ghost", t("skills.pin"));
    pinBtn.type = "button";
    pinBtn.disabled = true;
    head.appendChild(pinBtn);
  }
  host.appendChild(head);

  const kv = el("dl", "kv");
  [
    [t("skills.detail.name"), skill.name],
    [t("skills.detail.description"), skill.description],
    [t("skills.detail.path"), skill.path],
    [t("skills.detail.files"), skill.files],
    [t("skills.detail.sha"), skill.sha256 || t("common.na")],
  ].forEach(([term, value]) => {
    const [dt, dd] = kvRow(term, value);
    kv.append(dt, dd);
  });
  host.appendChild(kv);
  if (skill.readError) host.appendChild(el("div", "no-findings", skill.readError));

  host.appendChild(el("div", "mini-title", t("skills.detail.findings")));
  if (!skill.findings || !skill.findings.length) {
    host.appendChild(el("div", "no-findings",
      skill.state === null ? t("skills.detail.not_checked") : t("skills.detail.no_findings")));
  } else {
    skill.findings.forEach((finding) => {
      const item = el("div", `finding sev-${finding.severity}`);
      item.appendChild(el("div", "finding-title", `[${t(`severity.${finding.severity}`)}] ${finding.title}`));
      if (finding.detail) item.appendChild(el("div", "finding-detail", finding.detail));
      if (finding.evidence && finding.evidence.length) {
        item.appendChild(el("pre", "evidence", finding.evidence.join("\n")));
      }
      host.appendChild(item);
    });
  }
}

async function checkSkills() {
  if (state.busy) return;
  clearError();
  busy(t("busy.checking"), t("skills.copy"));
  try {
    const payload = await api("check_skills");
    state.skills = payload.skills;
    renderSkills();
    toast(t("toast.check_complete", { drift: 0, unknown: 0 }));
  } catch (error) {
    showError(error.message);
    toast(error.message, true);
  } finally {
    hideBusy();
  }
}

function renderSources() {
  const body = $("sourceRows");
  if (!body) return;
  clear(body);
  $("sourceMeta").textContent = t("sources.meta", { n: state.sources.length, custom: state.sources.filter((source) => source.custom).length });
  state.sources.forEach((source) => {
    const row = el("tr");
    row.dataset.id = source.id || "";
    if (source.id && source.id === state.selectedSource) row.classList.add("selected");
    row.appendChild(el("td", "", source.client));
    row.appendChild(el("td", "muted", source.scope));
    row.appendChild(el("td", "muted", source.origin));
    const statusKey = !source.supported ? "unsupported" : source.exists ? "ok" : "missing";
    row.appendChild(el("td", "", t(`sources.status.${statusKey}`)));
    row.appendChild(el("td", "path-cell", source.path));
    row.addEventListener("click", () => {
      state.selectedSource = source.id || null;
      renderSources();
      renderSourceDetail(source);
    });
    body.appendChild(row);
  });
  if (!state.sources.length) {
    $("sourceDetail").textContent = t("sources.detail_hint");
  }
}

function renderSourceDetail(source) {
  const host = $("sourceDetail");
  const lines = [
    `${source.client} · ${source.scope} · ${source.origin}`,
    source.path,
    t("sources.detail_format", {
      format: source.format,
      status: t("sources.status." + (source.exists ? "ok" : "missing")),
      supported: source.supported ? t("state.yes") : t("state.no"),
    }),
  ];
  if (source.note) lines.push(source.note);
  host.textContent = lines.join("\n");
}

function fillSettings() {
  if (!state.prefs) return;
  $("prefRoot").value = state.prefs.root || "";
  $("prefTimeout").value = state.prefs.timeout || 20;
  $("prefFailOn").value = state.prefs.failOn || "high";
  $("prefTheme").value = state.prefs.theme || "system";
  $("prefLanguage").value = state.previewLanguage !== null
    ? state.previewLanguage
    : (state.prefs.language || "system");
  $("prefProject").checked = state.prefs.includeProject !== false;
  $("prefDedupe").checked = state.prefs.dedupe !== false;
}

function applyPayload(payload) {
  if (!payload) return;
  const previous = state.data || {};
  state.data = Object.assign({}, previous, payload);
  if (!payload.sources || payload.sources.length === 0) {
    state.data.sources = previous.sources || state.sources;
  }
  if (payload.servers) state.servers = payload.servers;
  if (payload.skills) state.skills = payload.skills;
  if (payload.sources && payload.sources.length) state.sources = payload.sources;
  if (payload.stats) state.stats = payload.stats;
  if (payload.prefs) state.prefs = payload.prefs;
  if (payload.app && payload.app.version) {
    $("versionLabel").textContent = `pindrift ${payload.app.version}`;
    $("statusRight").textContent = `pindrift ${payload.app.version}`;
  }
  renderAll();
  const errors = (payload.errors || []).filter((error) => error.level !== "info");
  showError(errors.map((error) => `${error.client}: ${error.message}`).join(" · "));
}

function renderAll() {
  renderOverview();
  renderServerTable();
  renderSkills();
  renderSources();
  fillSettings();
}

async function scan() {
  if (state.busy) return;
  clearError();
  busy(t("busy.scanning"), t("busy.scanning_copy"));
  try {
    const payload = await api("scan");
    applyPayload(payload);
    try {
      const skillPayload = await api("skills");
      state.skills = skillPayload.skills || [];
      renderSkills();
      renderOverview();
    } catch (_) {
      // Skills are best-effort; a scan of servers must not fail because of them.
    }
    addActivity("activity.scanned", { n: state.servers.length }, "ok");
    setStatus(t("status.loaded", { n: state.servers.length }), `pindrift ${state.data.app ? state.data.app.version : ""}`);
    toast(t("toast.scan_complete"));
  } catch (error) {
    showError(error.message);
    toast(error.message, true);
  } finally {
    hideBusy();
  }
}

async function pollJob(jobId, label) {
  const deadline = Date.now() + 10 * 60 * 1000;
  let last = null;
  for (;;) {
    const job = await api("job_status", jobId);
    last = job;
    if (job.total > 0) busyProgress(job.done, job.total, job.current);
    else $("busyCopy").textContent = job.current || label;
    if (job.state === "done") return job.result;
    if (job.state === "failed") throw new Error(job.error ? job.error.message : `${label} failed`);
    if (Date.now() > deadline) throw new Error(`${label} timed out`);
    await sleep(350);
  }
  return last;
}

async function check() {
  if (state.busy) return;
  clearError();
  busy(t("busy.checking"), t("busy.checking_copy"));
  try {
    const start = await api("start_check");
    const result = await pollJob(start.jobId, "Check");
    applyPayload(result);
    // A Check covers every monitored entity, not just MCP servers.
    let skillDrift = 0;
    try {
      const skillPayload = await api("check_skills");
      state.skills = skillPayload.skills || [];
      skillDrift = state.skills.filter((s) => s.state === "drift").length;
      renderSkills();
      renderOverview();
    } catch (_) {
      skillDrift = 0;
    }
    addActivity(
      "activity.checked",
      { drift: result.stats.drift, ok: result.stats.ok, unknown: result.stats.unknown },
      result.stats.drift > 0 || skillDrift > 0 ? "bad" : "ok",
    );
    toast(
      t("toast.check_all", {
        drift: result.stats.drift,
        skillDrift,
        unknown: result.stats.unknown,
      }),
    );
    setStatus(t("status.checked", { n: result.stats.total }), `exit ${result.exitCode}`);
  } catch (error) {
    showError(error.message);
    toast(error.message, true);
  } finally {
    hideBusy();
  }
}

function openModal(builder) {
  const host = $("modalHost");
  clear(host);
  host.classList.remove("hidden");
  builder(host);
  const first = host.querySelector("button, input, select");
  if (first) first.focus();
}

function closeModal() {
  const host = $("modalHost");
  host.classList.add("hidden");
  clear(host);
}

function openHelpModal() {
  openModal((host) => {
    const modal = el("div", "modal help-modal");
    modal.appendChild(el("div", "modal-title", t("help.title")));
    modal.appendChild(el("div", "modal-copy", t("help.intro")));

    modal.appendChild(el("div", "help-section-title", t("help.steps")));
    const steps = el("div", "help-steps");
    ["help.step1", "help.step2", "help.step3", "help.step4"].forEach((key) => {
      steps.appendChild(el("div", "help-step", t(key)));
    });
    modal.appendChild(steps);

    modal.appendChild(el("div", "help-section-title", t("help.buttons")));
    const actions = el("div", "help-rows");
    [
      ["action.scan", "hint.scan"],
      ["action.check", "hint.check"],
      ["detail.pin", "hint.pin"],
      ["detail.approve", "hint.approve"],
    ].forEach(([name, hint]) => {
      const row = el("div", "help-row");
      row.appendChild(el("span", "help-row-name", t(name)));
      row.appendChild(el("span", "help-row-copy", t(hint)));
      actions.appendChild(row);
    });
    modal.appendChild(actions);

    modal.appendChild(el("div", "help-section-title", t("help.states")));
    const states = el("div", "help-rows");
    ["ok", "drift", "new", "missing", "unknown", "unchecked"].forEach((value) => {
      const row = el("div", "help-row");
      row.appendChild(el("span", `pill state-${value}`, t(`state.${value}`)));
      row.appendChild(el("span", "help-row-copy", t(`hint.state.${value}`)));
      states.appendChild(row);
    });
    modal.appendChild(states);

    modal.appendChild(el("div", "modal-copy", t("help.skills")));

    const actionsBar = el("div", "modal-actions");
    const close = el("button", "btn primary", t("help.close"));
    close.type = "button";
    close.addEventListener("click", closeModal);
    actionsBar.appendChild(close);
    modal.appendChild(actionsBar);

    host.appendChild(modal);
  });
}

function confirmWrite(mode) {
  const server = findSelectedServer();
  if (!server) {
    toast(t("toast.select_server"), true);
    return;
  }
  if (mode === "approve" && !server.pinned) {
    toast(t("toast.pin_first"), true);
    return;
  }
  const titleKey = mode === "pin" ? "modal.pin_title" : "modal.approve_title";
  const copyKey = mode === "pin" ? "modal.pin_copy" : "modal.approve_copy";
  openModal((host) => {
    const modal = el("div", "modal");
    modal.appendChild(el("div", "modal-title", t(titleKey)));
    modal.appendChild(el("div", "modal-copy", t(copyKey)));
    const list = el("ul", "modal-list");
    list.appendChild(el("li", "", `${server.id} (${server.transport})`));
    modal.appendChild(list);
    const actions = el("div", "modal-actions");
    const cancel = el("button", "btn ghost", t("modal.cancel"));
    cancel.type = "button";
    cancel.addEventListener("click", closeModal);
    const ok = el("button", "btn primary", t(titleKey));
    ok.type = "button";
    ok.addEventListener("click", () => {
      closeModal();
      runWrite(mode, [server.id]);
    });
    actions.append(cancel, ok);
    modal.appendChild(actions);
    host.appendChild(modal);
  });
}

async function runWrite(mode, ids) {
  if (state.busy) return;
  clearError();
  busy(mode === "pin" ? t("busy.pinning") : t("busy.approving"), t("busy.probing"));
  try {
    const start = await api("start_write", { ids, mode, confirm: true });
    const result = await pollJob(start.jobId, mode);
    hideBusy();
    await scan();
    const activityKey = mode === "pin" ? "activity.pinned" : "activity.approved";
    const toastKey = mode === "pin" ? "toast.pinned" : "toast.approved";
    addActivity(activityKey, { n: result.written.length }, "ok");
    toast(t(toastKey, { n: result.written.length }));
    setStatus(t("status.wrote", { n: result.written.length }));
  } catch (error) {
    showError(error.message);
    toast(error.message, true);
  } finally {
    hideBusy();
  }
}

function startWrite(mode) {
  confirmWrite(mode);
}

function openSourceModal() {
  openModal((host) => {
    const modal = el("div", "modal");
    modal.appendChild(el("div", "modal-title", t("modal.add_title")));
    modal.appendChild(el("div", "modal-copy", t("modal.add_copy")));
    const form = el("form", "modal-form");
    form.id = "sourceForm";

    function field(label, input) {
      const wrap = el("label");
      wrap.appendChild(el("span", "", label));
      wrap.appendChild(input);
      form.appendChild(wrap);
    }

    const client = el("input"); client.placeholder = "my-agent";
    field(t("modal.add_client"), client);
    const pathRow = el("div", "path-row");
    const pathInput = el("input"); pathInput.placeholder = "C:\\Users\\me\\.my-agent\\mcp.json";
    const browse = el("button", "btn ghost", t("modal.add_browse")); browse.type = "button";
    browse.addEventListener("click", async () => {
      try {
        const result = await api("pick_file");
        if (result.path) pathInput.value = result.path;
      } catch (error) { toast(error.message, true); }
    });
    pathRow.append(pathInput, browse);
    field(t("modal.add_path"), pathRow);
    const scope = el("select");
    ["user", "project"].forEach((value) => {
      const option = el("option", "", value); option.value = value; scope.appendChild(option);
    });
    field(t("modal.add_scope"), scope);
    const format = el("select");
    ["json", "jsonc", "toml"].forEach((value) => {
      const option = el("option", "", value); option.value = value; format.appendChild(option);
    });
    field(t("modal.add_format"), format);
    const container = el("input"); container.placeholder = "mcpServers";
    field(t("modal.add_container"), container);

    const actions = el("div", "modal-actions");
    const cancel = el("button", "btn ghost", t("modal.cancel")); cancel.type = "button";
    cancel.addEventListener("click", closeModal);
    const save = el("button", "btn primary", t("modal.add_save")); save.type = "submit";
    save.setAttribute("form", "sourceForm");
    actions.append(cancel, save);
    modal.appendChild(form);
    modal.appendChild(actions);
    host.appendChild(modal);

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const rows = await api("add_source", {
          client: client.value,
          path: pathInput.value,
          scope: scope.value,
          format: format.value,
          container: container.value || null,
        });
        state.sources = rows;
        renderSources();
        closeModal();
        toast(t("toast.source_added"));
        addActivity("activity.source_added", { client: client.value }, "ok");
      } catch (error) {
        toast(error.message, true);
      }
    });
  });
}

async function removeSource() {
  const source = state.sources.find((item) => item.id && item.id === state.selectedSource);
  if (!source) {
    toast(t("toast.select_source"), true);
    return;
  }
  openModal((host) => {
    const modal = el("div", "modal");
    modal.appendChild(el("div", "modal-title", t("modal.remove_title")));
    modal.appendChild(el("div", "modal-copy", t("modal.remove_copy", { path: source.path })));
    const actions = el("div", "modal-actions");
    const cancel = el("button", "btn ghost", t("modal.cancel")); cancel.type = "button";
    cancel.addEventListener("click", closeModal);
    const ok = el("button", "btn primary", t("modal.remove")); ok.type = "button";
    ok.addEventListener("click", async () => {
      try {
        const rows = await api("remove_source", source.id);
        state.sources = rows;
        state.selectedSource = null;
        renderSources();
        closeModal();
        toast(t("toast.source_removed"));
      } catch (error) { toast(error.message, true); }
    });
    actions.append(cancel, ok);
    modal.appendChild(actions);
    host.appendChild(modal);
  });
}

async function testSource() {
  const source = state.sources.find((item) => item.id && item.id === state.selectedSource);
  if (!source) {
    toast(t("toast.select_source"), true);
    return;
  }
  try {
    const result = await api("test_source", source.id);
    openModal((host) => {
      const modal = el("div", "modal");
      modal.appendChild(el("div", "modal-title", t("modal.source_test")));
      modal.appendChild(el("div", "modal-copy", result.lines.join("\n")));
      const actions = el("div", "modal-actions");
      const close = el("button", "btn primary", t("modal.close")); close.type = "button";
      close.addEventListener("click", closeModal);
      actions.appendChild(close);
      modal.appendChild(actions);
      host.appendChild(modal);
    });
  } catch (error) {
    toast(error.message, true);
  }
}

async function saveSettings(event) {
  event.preventDefault();
  try {
    const result = await api("save_prefs", {
      root: $("prefRoot").value,
      timeout: Number($("prefTimeout").value),
      failOn: $("prefFailOn").value,
      theme: $("prefTheme").value,
      language: $("prefLanguage").value,
      includeProject: $("prefProject").checked,
      dedupe: $("prefDedupe").checked,
    });
    state.previewLanguage = null;
    state.prefs = result.prefs;
    applyTheme(state.prefs.theme);
    applyLanguage();
    renderAll();
    toast(t("toast.settings_saved"));
    addActivity("activity.settings", {}, "ok");
    await scan();
  } catch (error) {
    toast(error.message, true);
    showError(error.message);
  }
}

function updateSearch(value) {
  state.query = value;
  renderServerTable();
}

function bind() {
  document.querySelectorAll(".nav-item").forEach((button) => {
    button.addEventListener("click", () => setView(button.dataset.view));
  });
  document.querySelectorAll("[data-view-jump]").forEach((button) => {
    button.addEventListener("click", () => setView(button.dataset.viewJump));
  });
  document.querySelectorAll("[data-action]").forEach((button) => {
    button.addEventListener("click", () => {
      if (button.dataset.action === "check") check();
      if (button.dataset.action === "servers") setView("servers");
    });
  });
  $("scanBtn").addEventListener("click", scan);
  $("checkBtn").addEventListener("click", check);
  $("skillsCheckBtn").addEventListener("click", checkSkills);
  $("helpBtn").addEventListener("click", openHelpModal);
  $("langBtn").addEventListener("click", toggleLanguage);
  $("overviewCheck").addEventListener("click", check);
  $("searchInput").addEventListener("input", (event) => updateSearch(event.target.value));
  $("serverFilters").addEventListener("click", (event) => {
    const button = event.target.closest("[data-filter]");
    if (!button) return;
    state.filter = button.dataset.filter;
    document.querySelectorAll("#serverFilters .seg").forEach((item) => {
      item.classList.toggle("active", item === button);
    });
    renderServerTable();
  });
  $("addSourceBtn").addEventListener("click", openSourceModal);
  $("removeSourceBtn").addEventListener("click", removeSource);
  $("testSourceBtn").addEventListener("click", testSource);
  $("settingsForm").addEventListener("submit", saveSettings);
  $("resetSettings").addEventListener("click", () => {
    state.previewLanguage = null;
    fillSettings();
    applyTheme(state.prefs ? state.prefs.theme : "system");
    applyLanguage();
  });
  $("prefTheme").addEventListener("change", (event) => applyTheme(event.target.value));
  $("prefLanguage").addEventListener("change", (event) => {
    state.previewLanguage = event.target.value;
    applyLanguage();
    renderAll();
  });

  document.addEventListener("keydown", (event) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === "Escape") closeModal();
    // A modal owns the keyboard; shortcuts must not stack a second one on top.
    if (!$("modalHost").classList.contains("hidden")) return;
    const tag = event.target.tagName;
    const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (!typing && event.key === "/") {
      event.preventDefault();
      $("searchInput").focus();
    }
    if (!typing && event.key === "c") check();
    if (!typing && event.key === "s") scan();
    if (!typing && event.key === "p") startWrite("pin");
    if (!typing && event.key === "a") startWrite("approve");
  });

  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if (state.prefs && state.prefs.theme === "system") applyTheme("system");
    });
  }
}

async function boot() {
  bind();
  setStatus(t("status.connecting"));
  try {
    await apiReady();
    const payload = await api("bootstrap");
    applyPayload(payload);
    try {
      const skillPayload = await api("skills");
      state.skills = skillPayload.skills || [];
    } catch (_) {
      state.skills = [];
    }
    applyLanguage();
    applyTheme(payload.prefs ? payload.prefs.theme : "system");
    renderAll();
    addActivity("activity.workspace_loaded", {}, "ok");
    setStatus(t("status.loaded", { n: state.servers.length }));
    const errors = (payload.errors || []).filter((error) => error.level !== "info");
    if (errors.length) showError(errors.map((error) => `${error.client}: ${error.message}`).join(" · "));
  } catch (error) {
    showError(error.message);
    setStatus(t("status.bridge_unavailable"));
    toast(error.message, true);
  }
}

boot();
