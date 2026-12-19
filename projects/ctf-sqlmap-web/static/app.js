const $ = (selector, root = document) => root.querySelector(selector);

const STATUS_LABELS = {
  idle: "等待运行",
  queued: "排队中",
  running: "运行中",
  completed: "已完成",
  failed: "失败",
  timeout: "超时",
  cancelled: "已取消",
  interrupted: "已中断",
};

const TERMINAL_STATES = new Set(["completed", "failed", "timeout", "cancelled", "interrupted"]);
const MODE_LABELS = {
  detect: "探测",
  dump: "Dump",
};

const healthPill = $("#health-pill");
const healthText = $("#health-text");
const scopePill = $("#scope-pill");
const scopeNote = $("#scope-note");
const form = $("#run-form");
const targetInput = $("#target-url");
const authorized = $("#authorized");
const formError = $("#form-error");
const runButton = $("#run-btn");
const runButtonLabel = $("#run-btn-label");
const modeHint = $("#mode-hint");
const rowLimit = $("#row-limit");
const statusBadge = $("#job-status");
const cancelButton = $("#cancel-btn");
const targetBar = $("#target-bar");
const targetShown = $("#target-shown");
const jobTimer = $("#job-timer");
const findings = $("#findings");
const flagsList = $("#flags-list");
const metaChips = $("#meta-chips");
const terminal = $("#terminal");
const terminalEmpty = $("#terminal-empty");
const historyList = $("#history-list");
const copyLogsButton = $("#copy-logs");
const reconBtn = $("#recon-btn");
const reconStatus = $("#recon-status");
const reconResult = $("#recon-result");
const probeSendBtn = $("#probe-send-btn");
const probeMethod = $("#probe-method");
const probeUrl = $("#probe-url");
const probeExtraHeaders = $("#probe-extra-headers");
const probeBody = $("#probe-body");
const probeFollow = $("#probe-follow");
const probeStatus = $("#probe-status");
const probeResult = $("#probe-result");
let probeUrlDirty = false;

const state = {
  health: null,
  currentId: null,
  currentJob: null,
  lastSeq: 0,
  logText: [],
  pollTimer: null,
  submitting: false,
  cancelRequested: false,
  jobs: [],
};

function currentMode() {
  const checked = form.querySelector('input[name="mode"]:checked');
  return checked ? checked.value : "detect";
}

function isTerminal(status) {
  return TERMINAL_STATES.has(status);
}

function setFormError(message) {
  formError.textContent = message;
  formError.hidden = false;
}

function clearFormError() {
  formError.textContent = "";
  formError.hidden = true;
}

async function api(path, options = {}) {
  const headers = { Accept: "application/json", ...(options.headers || {}) };
  if (options.body) {
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, { ...options, headers });
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const message = data && data.error && data.error.message
      ? data.error.message
      : `请求失败（HTTP ${response.status}）`;
    throw new Error(message);
  }
  return data;
}

function refreshRunButton() {
  const active = state.submitting
    || (state.currentJob && ["queued", "running"].includes(state.currentJob.status));
  const ready = Boolean(state.health && state.health.sqlmap_available);
  runButton.disabled = !ready || active;
  if (state.submitting) {
    runButtonLabel.textContent = "正在提交…";
  } else if (active) {
    runButtonLabel.textContent = "任务运行中…";
  } else {
    runButtonLabel.textContent = currentMode() === "dump" ? "开始 Dump" : "开始探测";
  }
}

function updateModeUi() {
  const mode = currentMode();
  if (mode === "dump") {
    modeHint.textContent = "执行 --dump-all --exclude-sysdbs，尝试直接提取 flag；耗时可能较长。";
  } else {
    modeHint.textContent = "枚举数据库，确认注入类型。不会 dump 表数据。";
  }
  rowLimit.disabled = mode !== "dump";
  refreshRunButton();
}

function renderHealth() {
  const health = state.health;
  if (!health) {
    return;
  }
  const ready = Boolean(health.sqlmap_available);
  healthPill.classList.toggle("is-ready", ready);
  healthPill.classList.toggle("is-bad", !ready);
  healthText.textContent = ready ? "SQLMap 就绪" : "SQLMap 未找到";
  healthPill.title = health.sqlmap_path || "SQLMap 路径未配置";

  const allowed = health.allowed_hosts || [];
  const publicTargetsAllowed = Boolean(health.allow_public_targets);
  scopePill.classList.toggle("pill-open", publicTargetsAllowed);
  if (publicTargetsAllowed) {
    scopePill.textContent = "公网目标已允许";
    scopePill.title = "已启用 ALLOW_PUBLIC_TARGETS；仍需你确认目标已获授权";
  } else if (allowed.length > 0) {
    scopePill.textContent = `白名单 ${allowed.length} 个主机`;
    scopePill.title = allowed.join(", ");
  } else {
    scopePill.textContent = health.allow_private_networks ? "仅本机 / 内网" : "仅允许白名单";
    scopePill.title = "可通过 ALLOWED_HOSTS 添加公网 CTF 靶场";
  }

  if (publicTargetsAllowed) {
    scopeNote.textContent = "目标范围：本机、私有网络及任意公网目标（已开启 CTF 模式；仍需你确认授权）。";
  } else if (allowed.length > 0) {
    scopeNote.textContent = `目标范围：白名单（${allowed.join(", ")}）+ 本机/私有网络策略`;
  } else {
    scopeNote.textContent = "目标范围：本机回环、私有网络；公网 CTF 域名需加入 ALLOWED_HOSTS。";
  }

  if (!ready) {
    setFormError(`找不到 SQLMap：${health.sqlmap_path}。请设置 SQLMAP_PATH 后重启服务。`);
  }
}

async function loadHealth() {
  try {
    const health = await api("/api/health");
    state.health = health;
    renderHealth();
  } catch (error) {
    healthPill.classList.add("is-bad");
    healthText.textContent = "后端不可用";
    scopePill.textContent = "无法连接";
    setFormError(`无法连接后端：${error.message}`);
  } finally {
    refreshRunButton();
  }
}

function formatLocal(iso) {
  if (!iso) {
    return "";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

function formatDuration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours > 0) {
    return `${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
  }
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function displayTarget(url) {
  try {
    const parsed = new URL(url);
    return `${parsed.host}${parsed.pathname}${parsed.search}`;
  } catch {
    return url;
  }
}

function updateTimer() {
  const job = state.currentJob;
  if (!job) {
    jobTimer.textContent = "";
    return;
  }
  if (!job.started_at) {
    jobTimer.textContent = job.status === "queued" ? "排队中" : "";
    return;
  }
  const started = new Date(job.started_at).getTime();
  const finished = job.finished_at ? new Date(job.finished_at).getTime() : Date.now();
  if (!Number.isFinite(started) || !Number.isFinite(finished)) {
    jobTimer.textContent = "";
    return;
  }
  jobTimer.textContent = formatDuration(finished - started);
}

function renderHistory() {
  historyList.replaceChildren();
  if (!state.jobs.length) {
    const empty = document.createElement("p");
    empty.className = "empty-small";
    empty.textContent = "还没有运行记录。";
    historyList.append(empty);
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const job of state.jobs) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "history-item";
    item.dataset.jobId = job.id;
    if (job.id === state.currentId) {
      item.classList.add("is-active");
    }

    const dot = document.createElement("span");
    dot.className = "status-dot";
    dot.dataset.state = job.status;
    dot.setAttribute("aria-hidden", "true");

    const main = document.createElement("span");
    main.className = "history-main";

    const target = document.createElement("span");
    target.className = "history-target";
    target.textContent = displayTarget(job.target_url);
    target.title = job.target_url;

    const meta = document.createElement("span");
    meta.className = "history-meta";

    const statusText = document.createElement("span");
    statusText.textContent = STATUS_LABELS[job.status] || job.status;
    meta.append(statusText);

    const modeText = document.createElement("span");
    modeText.textContent = MODE_LABELS[job.mode] || job.mode;
    meta.append(modeText);

    const timeText = document.createElement("span");
    timeText.textContent = formatLocal(job.created_at);
    meta.append(timeText);

    if (Array.isArray(job.flags) && job.flags.length > 0) {
      const flagText = document.createElement("span");
      flagText.textContent = `${job.flags.length} flag`;
      meta.append(flagText);
    }

    main.append(target, meta);

    const chevron = document.createElement("span");
    chevron.className = "history-chevron";
    chevron.setAttribute("aria-hidden", "true");
    chevron.textContent = "›";

    item.append(dot, main, chevron);
    item.addEventListener("click", () => {
      openJob(job.id);
    });
    fragment.append(item);
  }
  historyList.append(fragment);
}

async function refreshHistory() {
  try {
    const data = await api("/api/jobs");
    state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
    renderHistory();
    return state.jobs;
  } catch {
    state.jobs = [];
    renderHistory();
    return [];
  }
}

function resetOutput({ keepJobId = false } = {}) {
  stopPolling();
  if (!keepJobId) {
    state.currentId = null;
  }
  state.currentJob = null;
  state.lastSeq = 0;
  state.logText = [];
  state.cancelRequested = false;
  terminal.replaceChildren(terminalEmpty);
  terminalEmpty.hidden = false;
  terminal.scrollTop = 0;
  findings.hidden = true;
  flagsList.replaceChildren();
  metaChips.replaceChildren();
  targetBar.hidden = true;
  targetShown.textContent = "";
  jobTimer.textContent = "";
  cancelButton.hidden = true;
  cancelButton.disabled = false;
  cancelButton.textContent = "停止任务";
  copyLogsButton.disabled = true;
  statusBadge.dataset.state = "idle";
  statusBadge.textContent = STATUS_LABELS.idle;
  refreshRunButton();
}

function classifyLogLine(text, flags) {
  if (flags.some((flag) => text.includes(flag))) {
    return "is-flag";
  }
  if (/\[(CRITICAL|ERROR|FATAL)\]/i.test(text) || /\[runner\].*(失败|终止|取消|超过)/.test(text)) {
    return "is-error";
  }
  if (/\[WARNING\]/i.test(text)) {
    return "is-warn";
  }
  if (/\[runner\].*(完成|找到)/.test(text) || /sqlmap identified the following injection point/i.test(text)) {
    return "is-ok";
  }
  if (/\[INFO\]/i.test(text)) {
    return "is-info";
  }
  return "";
}

function appendLogs(logs) {
  if (!logs || !logs.length) {
    return;
  }
  const stickToBottom = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 100;
  terminalEmpty.hidden = true;
  const flags = state.currentJob && Array.isArray(state.currentJob.flags)
    ? state.currentJob.flags
    : [];
  const fragment = document.createDocumentFragment();
  for (const entry of logs) {
    const line = document.createElement("div");
    line.className = "log-line";
    const extraClass = classifyLogLine(entry.text, flags);
    if (extraClass) {
      line.classList.add(extraClass);
    }
    line.textContent = entry.text;
    fragment.append(line);
    state.logText.push(entry.text);
  }
  terminal.append(fragment);
  copyLogsButton.disabled = state.logText.length === 0;
  if (stickToBottom) {
    terminal.scrollTop = terminal.scrollHeight;
  }
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to the legacy path.
    }
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.className = "clipboard-helper";
  document.body.append(area);
  area.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  }
  area.remove();
  return copied;
}

async function copyFlag(button, flag) {
  const copied = await copyText(flag);
  if (!copied) {
    return;
  }
  button.classList.add("is-copied");
  window.setTimeout(() => button.classList.remove("is-copied"), 1200);
}

function makeMetaChip(label, value) {
  const chip = document.createElement("span");
  chip.className = "meta-chip";
  chip.title = value;
  chip.append(`${label}: `);
  const strong = document.createElement("strong");
  strong.textContent = value;
  chip.append(strong);
  return chip;
}

function renderFindings(job) {
  const flags = Array.isArray(job.flags) ? job.flags : [];
  const summary = job.summary || {};
  const parameters = Array.isArray(summary.injection_parameters)
    ? summary.injection_parameters
    : [];
  const terminalState = isTerminal(job.status);
  const show = flags.length > 0
    || Boolean(summary.dbms)
    || parameters.length > 0
    || job.error
    || (terminalState && job.status === "completed");

  findings.hidden = !show;
  if (!show) {
    findings.hidden = true;
    return;
  }

  flagsList.replaceChildren();
  if (flags.length > 0) {
    for (const flag of flags) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "flag-chip";
      button.textContent = flag;
      button.title = "点击复制 flag";
      button.addEventListener("click", () => {
        copyFlag(button, flag);
      });
      flagsList.append(button);
    }
  } else if (job.status === "completed") {
    const empty = document.createElement("span");
    empty.className = "flag-empty";
    empty.textContent = job.mode === "dump"
      ? "未匹配到 flag 候选，请查看日志，必要时填写自定义 Flag 正则。"
      : "探测完成。确认注入后，可切换到「Dump 全部」提取数据。";
    flagsList.append(empty);
  }

  metaChips.replaceChildren();
  if (summary.dbms) {
    metaChips.append(makeMetaChip("DBMS", summary.dbms));
  }
  for (const parameter of parameters.slice(0, 6)) {
    metaChips.append(makeMetaChip("参数", parameter));
  }
  if (job.error) {
    metaChips.append(makeMetaChip("错误", job.error));
  }
}

function applyJobDetail(data) {
  const job = data.job;
  state.currentJob = job;
  state.lastSeq = Number.isFinite(data.next_seq) ? data.next_seq : state.lastSeq;

  statusBadge.dataset.state = job.status;
  statusBadge.textContent = STATUS_LABELS[job.status] || job.status;
  statusBadge.title = job.error || "";

  targetBar.hidden = false;
  targetShown.textContent = job.target_url;
  targetShown.title = job.target_url;

  if (isTerminal(job.status)) {
    state.cancelRequested = false;
  }
  cancelButton.hidden = !["queued", "running"].includes(job.status);
  cancelButton.disabled = state.cancelRequested;
  cancelButton.textContent = state.cancelRequested ? "正在停止…" : "停止任务";

  appendLogs(data.logs || []);
  renderFindings(job);
  updateTimer();
  refreshRunButton();
}

function stopPolling() {
  if (state.pollTimer) {
    window.clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

async function pollJob(jobId) {
  if (state.currentId !== jobId) {
    return;
  }
  try {
    const data = await api(`/api/jobs/${encodeURIComponent(jobId)}?since=${state.lastSeq}`);
    if (state.currentId !== jobId) {
      return;
    }
    applyJobDetail(data);
    if (isTerminal(data.job.status)) {
      state.pollTimer = null;
      refreshHistory();
      return;
    }
    state.pollTimer = window.setTimeout(() => pollJob(jobId), 700);
  } catch (error) {
    if (state.currentId !== jobId) {
      return;
    }
    setFormError(`刷新任务状态失败：${error.message}`);
    state.pollTimer = window.setTimeout(() => pollJob(jobId), 2000);
  }
}

async function openJob(jobId) {
  stopPolling();
  resetOutput({ keepJobId: true });
  state.currentId = jobId;
  state.lastSeq = 0;
  state.logText = [];
  statusBadge.dataset.state = "queued";
  statusBadge.textContent = "加载中";
  renderHistory();

  try {
    const data = await api(`/api/jobs/${encodeURIComponent(jobId)}?since=0`);
    if (state.currentId !== jobId) {
      return;
    }
    applyJobDetail(data);
    if (!isTerminal(data.job.status)) {
      state.pollTimer = window.setTimeout(() => pollJob(jobId), 500);
    }
  } catch (error) {
    if (state.currentId === jobId) {
      setFormError(`加载任务失败：${error.message}`);
    }
  }
}

function buildPayload() {
  const data = new FormData(form);
  return {
    target_url: String(data.get("target_url") || "").trim(),
    mode: currentMode(),
    cookie: String(data.get("cookie") || "").trim(),
    post_data: String(data.get("post_data") || "").trim(),
    headers: String(data.get("headers") || "").trim(),
    dbms: String(data.get("dbms") || ""),
    technique: String(data.get("technique") || "").trim(),
    level: Number(data.get("level") || 2),
    risk: Number(data.get("risk") || 1),
    threads: Number(data.get("threads") || 2),
    http_timeout: Number(data.get("http_timeout") || 10),
    retries: Number(data.get("retries") || 1),
    row_limit: Number(data.get("row_limit") || 100),
    forms: $("#forms").checked,
    random_agent: $("#random-agent").checked,
    tamper: String(data.get("tamper") || "").trim(),
    auto_waf: $("#auto-waf").checked,
    flag_regex: String(data.get("flag_regex") || "").trim(),
    authorized: authorized.checked,
  };
}

async function submitJob(event) {
  event.preventDefault();
  clearFormError();

  if (!authorized.checked) {
    setFormError("请先确认这是 CTF、靶场或已获授权的测试目标。");
    authorized.focus();
    return;
  }
  if (!targetInput.value.trim()) {
    setFormError("请输入目标 URL。");
    targetInput.focus();
    return;
  }
  if (!state.health || !state.health.sqlmap_available) {
    setFormError("SQLMap 尚未就绪，请检查服务端配置。");
    return;
  }

  const payload = buildPayload();
  state.submitting = true;
  refreshRunButton();
  try {
    const data = await api("/api/jobs", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    stopPolling();
    state.currentId = data.job.id;
    state.currentJob = null;
    state.lastSeq = 0;
    state.logText = [];
    state.cancelRequested = false;
    terminal.replaceChildren(terminalEmpty);
    terminalEmpty.hidden = false;
    findings.hidden = true;
    flagsList.replaceChildren();
    metaChips.replaceChildren();
    targetBar.hidden = true;
    copyLogsButton.disabled = true;
    state.submitting = false;
    applyJobDetail(data);
    refreshRunButton();
    refreshHistory();
    state.pollTimer = window.setTimeout(() => pollJob(data.job.id), 400);
  } catch (error) {
    state.submitting = false;
    setFormError(error.message);
    refreshRunButton();
  }
}

async function cancelJob() {
  if (!state.currentId || state.cancelRequested) {
    return;
  }
  state.cancelRequested = true;
  cancelButton.disabled = true;
  cancelButton.textContent = "正在停止…";
  try {
    const data = await api(`/api/jobs/${encodeURIComponent(state.currentId)}/cancel`, {
      method: "POST",
    });
    if (state.currentId === data.job.id) {
      applyJobDetail(data);
      if (isTerminal(data.job.status)) {
        refreshHistory();
      } else {
        stopPolling();
        state.pollTimer = window.setTimeout(() => pollJob(data.job.id), 400);
      }
    }
  } catch (error) {
    state.cancelRequested = false;
    setFormError(`停止任务失败：${error.message}`);
    refreshRunButton();
  }
}

async function copyLogs() {
  const text = state.logText.join("\n");
  if (!text) {
    return;
  }
  const copied = await copyText(text);
  copyLogsButton.textContent = copied ? "已复制" : "复制失败";
  window.setTimeout(() => {
    copyLogsButton.textContent = "复制日志";
  }, 1200);
}

function setLabStatus(element, message, kind = "") {
  element.textContent = message;
  element.classList.toggle("is-error", kind === "error");
  element.classList.toggle("is-ok", kind === "ok");
}

function requireLabContext() {
  if (!authorized.checked) {
    throw new Error("请先在上方主表单勾选授权确认。");
  }
  let target = targetInput.value.trim();
  if (!target && state.currentJob && state.currentJob.target_url) {
    target = state.currentJob.target_url;
  }
  if (!target) {
    throw new Error("请先填写上方的目标 URL。");
  }
  return {
    target_url: target,
    cookie: $("#cookie").value,
    headers: $("#headers").value,
  };
}

function makeLabPre(text) {
  const pre = document.createElement("pre");
  pre.className = "lab-pre";
  pre.textContent = text || "";
  return pre;
}

function makeLabCard(title) {
  const card = document.createElement("div");
  card.className = "lab-card";
  const heading = document.createElement("div");
  heading.className = "lab-card-title";
  heading.textContent = title;
  card.append(heading);
  return card;
}

function fillTargetFromRequest(suggested) {
  targetInput.value = suggested.url || "";
  $("#post-data").value = suggested.method === "POST" ? suggested.body || "" : "";
  probeMethod.value = suggested.method === "POST" ? "POST" : "GET";
  probeUrl.value = suggested.url || "";
  probeBody.value = suggested.method === "POST" ? suggested.body || "" : "";
  probeUrlDirty = false;
  setLabStatus(reconStatus, "已填入主表单和单请求实验台，请检查后点击发送或开始探测。", "ok");
  targetInput.focus();
  targetInput.scrollIntoView({ behavior: "smooth", block: "center" });
}

function makeUseButton(label, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "ghost-button";
  button.textContent = label;
  button.addEventListener("click", onClick);
  return button;
}

function renderRecon(data) {
  reconResult.replaceChildren();
  reconResult.hidden = false;

  const summary = document.createElement("div");
  summary.className = "lab-summary";
  summary.textContent = `HTTP ${data.status || "-"} · ${data.title || "无标题"} · ${data.url || ""}`;
  reconResult.append(summary);

  const forms = Array.isArray(data.forms) ? data.forms : [];
  if (forms.length) {
    const heading = document.createElement("div");
    heading.className = "lab-subheading";
    heading.textContent = `表单 · ${forms.length}`;
    reconResult.append(heading);
    forms.forEach((formInfo, index) => {
      const card = makeLabCard(`#${index + 1} ${formInfo.method || "GET"} → ${formInfo.action || ""}`);
      const fields = Array.isArray(formInfo.fields) ? formInfo.fields : [];
      if (fields.length) {
        const list = document.createElement("div");
        list.className = "lab-fields";
        fields.forEach((field) => {
          const row = document.createElement("div");
          row.className = "lab-field-row";
          const name = document.createElement("code");
          name.textContent = field.name;
          const meta = document.createElement("span");
          const value = field.value ? ` = ${field.value}` : "";
          meta.textContent = `${field.type || "text"}${value}`;
          row.append(name, meta);
          list.append(row);
        });
        card.append(list);
      } else {
        const empty = document.createElement("div");
        empty.className = "hint";
        empty.textContent = "此表单没有可提交字段。";
        card.append(empty);
      }
      if (formInfo.suggested && formInfo.suggested.url) {
        const actions = document.createElement("div");
        actions.className = "lab-card-actions";
        actions.append(
          makeUseButton("填入主表单", () => fillTargetFromRequest(formInfo.suggested)),
        );
        card.append(actions);
      }
      reconResult.append(card);
    });
  } else {
    const none = document.createElement("div");
    none.className = "hint";
    none.textContent = "未发现 HTML 表单。";
    reconResult.append(none);
  }

  const links = (Array.isArray(data.links) ? data.links : [])
    .filter((link) => Array.isArray(link.params) && link.params.length > 0);
  if (links.length) {
    const heading = document.createElement("div");
    heading.className = "lab-subheading";
    heading.textContent = `带参数的链接 · ${links.length}`;
    reconResult.append(heading);
    const seen = new Set();
    for (const link of links) {
      if (seen.has(link.url)) {
        continue;
      }
      seen.add(link.url);
      const card = makeLabCard(link.url);
      const params = document.createElement("div");
      params.className = "lab-field-row";
      params.textContent = `参数：${link.params.join(", ")}`;
      card.append(params);
      const actions = document.createElement("div");
      actions.className = "lab-card-actions";
      actions.append(
        makeUseButton("填入主表单", () =>
          fillTargetFromRequest({ method: "GET", url: link.url, body: "" }),
        ),
      );
      card.append(actions);
      reconResult.append(card);
    }
  }

  const comments = Array.isArray(data.comments) ? data.comments : [];
  if (comments.length) {
    const heading = document.createElement("div");
    heading.className = "lab-subheading";
    heading.textContent = `HTML 注释 · ${comments.length}`;
    reconResult.append(heading);
    reconResult.append(makeLabPre(comments.map((item, index) => `#${index + 1} ${item}`).join("\n")));
  }
}

async function runRecon() {
  let context;
  try {
    context = requireLabContext();
  } catch (error) {
    setLabStatus(reconStatus, error.message, "error");
    return;
  }
  reconBtn.disabled = true;
  reconResult.hidden = true;
  setLabStatus(reconStatus, "正在抓取并解析页面…");
  try {
    const data = await api("/api/recon", {
      method: "POST",
      body: JSON.stringify({ ...context, authorized: true }),
    });
    renderRecon(data);
    setLabStatus(
      reconStatus,
      `侦察完成：HTTP ${data.status || "-"}，表单 ${Array.isArray(data.forms) ? data.forms.length : 0} 个，`
        + `带参数链接 ${(data.links || []).filter((link) => link.params?.length).length} 个，`
        + `注释 ${Array.isArray(data.comments) ? data.comments.length : 0} 条。`,
      "ok",
    );
  } catch (error) {
    setLabStatus(reconStatus, `侦察失败：${error.message}`, "error");
  } finally {
    reconBtn.disabled = false;
  }
}

function renderProbeResponse(data) {
  probeResult.replaceChildren();
  probeResult.hidden = false;

  const summary = document.createElement("div");
  summary.className = "lab-summary";
  summary.textContent = data.status
    ? `HTTP ${data.status} · ${data.elapsed_ms} ms · ${data.body_bytes} bytes`
    : `请求失败：${data.error || "未知错误"}`;
  probeResult.append(summary);

  const flags = Array.isArray(data.flags) ? data.flags : [];
  if (flags.length) {
    const flagBox = document.createElement("div");
    flagBox.className = "lab-flags";
    flags.forEach((flag) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "flag-chip";
      button.textContent = flag;
      button.title = "点击复制 flag";
      button.addEventListener("click", () => copyFlag(button, flag));
      flagBox.append(button);
    });
    probeResult.append(flagBox);
  }

  const meta = document.createElement("div");
  meta.className = "lab-kv";
  const addMeta = (label, value) => {
    const item = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = `${label}: `;
    item.append(strong, document.createTextNode(value));
    meta.append(item);
  };
  addMeta("耗时", `${data.elapsed_ms} ms`);
  addMeta("最终 URL", data.final_url || data.url || "");
  if (data.status) {
    addMeta("状态", String(data.status));
  }
  probeResult.append(meta);

  const headers = Array.isArray(data.headers) ? data.headers : [];
  if (headers.length) {
    const heading = document.createElement("div");
    heading.className = "lab-subheading";
    heading.textContent = "响应头";
    probeResult.append(heading);
    probeResult.append(
      makeLabPre(headers.map(([name, value]) => `${name}: ${value}`).join("\n")),
    );
  }

  const cookies = Array.isArray(data.cookies) ? data.cookies : [];
  if (cookies.length) {
    const heading = document.createElement("div");
    heading.className = "lab-subheading";
    heading.textContent = "Cookies";
    probeResult.append(heading);
    probeResult.append(
      makeLabPre(cookies.map((item) => `${item.name}=${item.value}`).join("; ")),
    );
  }

  const bodyHeading = document.createElement("div");
  bodyHeading.className = "lab-subheading";
  bodyHeading.textContent = "响应 Body";
  probeResult.append(bodyHeading);
  probeResult.append(makeLabPre(data.body_preview || data.body || ""));
  if (data.body_truncated) {
    const note = document.createElement("div");
    note.className = "hint";
    note.textContent = "响应体超过 200000 字符，只显示前 200000 字符。";
    probeResult.append(note);
  }
}

async function sendProbe() {
  if (!authorized.checked) {
    setLabStatus(probeStatus, "请先在上方主表单勾选授权确认。", "error");
    return;
  }
  let url = probeUrl.value.trim();
  if (!url && state.currentJob && state.currentJob.target_url) {
    url = state.currentJob.target_url;
    probeUrl.value = url;
  }
  if (!url) {
    setLabStatus(probeStatus, "请填写单请求 URL。", "error");
    probeUrl.focus();
    return;
  }
  probeSendBtn.disabled = true;
  probeResult.hidden = true;
  setLabStatus(probeStatus, "正在发送请求…");
  try {
    const method = probeMethod.value === "POST" ? "POST" : "GET";
    const data = await api("/api/request", {
      method: "POST",
      body: JSON.stringify({
        method,
        url,
        body: method === "POST" ? probeBody.value : "",
        cookie: $("#cookie").value,
        headers: $("#headers").value,
        extra_headers: probeExtraHeaders.value,
        follow_redirects: probeFollow.checked,
        flag_regex: $("#flag-regex").value,
        authorized: true,
      }),
    });
    renderProbeResponse(data);
    const flagCount = Array.isArray(data.flags) ? data.flags.length : 0;
    setLabStatus(
      probeStatus,
      data.status
        ? `HTTP ${data.status} · ${data.elapsed_ms} ms${flagCount ? ` · 匹配 ${flagCount} 个 flag` : ""}`
        : `请求失败：${data.error || "未知错误"}`,
      data.status && data.status < 400 ? "ok" : "error",
    );
  } catch (error) {
    setLabStatus(probeStatus, `发送失败：${error.message}`, "error");
  } finally {
    probeSendBtn.disabled = false;
  }
}

async function init() {
  form.addEventListener("submit", submitJob);
  form.querySelectorAll('input[name="mode"]').forEach((radio) => {
    radio.addEventListener("change", updateModeUi);
  });
  $("#refresh-history").addEventListener("click", refreshHistory);
  cancelButton.addEventListener("click", cancelJob);
  copyLogsButton.addEventListener("click", copyLogs);
  reconBtn.addEventListener("click", runRecon);
  probeSendBtn.addEventListener("click", sendProbe);
  probeUrl.addEventListener("input", () => {
    probeUrlDirty = true;
  });
  targetInput.addEventListener("input", () => {
    if (!probeUrlDirty) {
      probeUrl.value = targetInput.value;
    }
  });
  probeUrl.value = targetInput.value;

  await loadHealth();
  updateModeUi();
  const jobs = await refreshHistory();
  const latest = jobs[0];
  if (latest) {
    await openJob(latest.id);
  }
  window.setInterval(updateTimer, 500);
}

init();
