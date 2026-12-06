import { formatNumber, initLocalization, enumLabel, plural, translate } from "./js/i18n.js";
import {
  ApiError,
  ArchiveChallenge,
  EndEventEvent,
  GoLiveEvent,
  PublishChallenge,
  changeAccountPassword,
  confirmPasswordReset,
  createAnnouncement,
  createBuiltinAuthUser,
  createChallenge,
  createChallengeFile,
  createChallengeHint,
  createChallengeSecret,
  createClient,
  createEvent,
  createEventRegistration,
  createSolve,
  createTeam,
  createTeamInvite,
  createTeamMember,
  deleteAnnouncement,
  deleteBuiltinAuthUser,
  deleteChallenge,
  deleteChallengeFile,
  deleteEventRegistration,
  deleteSolve,
  deleteTeam,
  deleteTeamMember,
  getAccountRecord,
  getChallenge,
  getEvent,
  getStarterPack,
  listAnnouncement,
  listBuiltinAuthUsers,
  listChallenge,
  listChallengeFileByChallenges,
  listChallengeSecret,
  listEvent,
  listEventRegistration,
  listSolve,
  listTeam,
  listTeamInvite,
  listTeamMember,
  loginUser,
  logoutUser,
  registerUser,
  requestPasswordReset,
  resendAccountVerificationEmail,
  resendBuiltinAuthUserVerification,
  updateBuiltinAuthUser,
  updateChallenge,
  updateChallengeSecret,
  updateEvent,
  updateTeamInvite,
  uploadChallengeFileUpload,
  verifyEmailAddress,
} from "./gen/client/index.js";
import {
  initChartTooltips,
  renderAntiCheatCadenceChart,
  renderChallengeSolveRateChart,
  renderDomainPerformanceChart,
  renderLiveNetworkGraph,
  renderScoreProgressionChart,
  renderSolveVelocityChart,
  renderSquadMetricsChart,
} from "./charts.js";
import {
  MAX_CHALLENGE_FILE_BYTES,
  UserFacingError,
  apiErrorMessage,
  computeSha256Hex,
  downloadTextFile,
  escapeHtml,
  exportCtftimeJson,
  exportIntegrityJson,
  exportScoreboardCsv,
  fileKindBadge,
  formatBytes,
  formatDate,
  formatEventCountdown,
  isImageFile,
  isPreviewableTextFile,
  randomInviteCode,
  renderInlineCode,
  renderRichPrompt,
  slugify,
} from "./js/utils.js";
import {
  closeModal,
  confirmAction,
  copyText,
  isModalOpen,
  openModal,
  renderSkeletonCards,
  showToast,
  withButtonBusy,
} from "./js/ui.js";
import { parseHashRoute, syncHashRoute } from "./js/router.js";
import { computeIntegrityReport as runIntegrityReport } from "./js/integrity.js";
import {
  EventImportPending,
  commitEventImport,
  exportEventBundle,
  parseEventBundle,
  prepareEventImport,
} from "./js/event-transfer.js";

localStorage.removeItem("flagforge_access_token");
function readCsrfCookie() {
  const prefix = "__Host-flagforge_csrf=";
  return document.cookie.split(/;\s*/).find((part) => part.startsWith(prefix))?.slice(prefix.length) || "";
}
const STORAGE_TEAM_KEY = "flagforge_active_team_id";
const STORAGE_HANDLE_KEY = "flagforge_player_handle";
const STORAGE_NAV_COLLAPSED_KEY = "flagforge_sidebar_collapsed";
const STORAGE_LIVE_SYNC_KEY = "flagforge_live_sync";
const STORAGE_GPU_PAUSED_KEY = "flagforge_gpu_paused";
const mobileNavLayout = window.matchMedia("(max-width: 960px)");

const VIEW_LABELS = {
  events: translate("OVERVIEW"),
  challenges: translate("CHALLENGES"),
  scoreboard: translate("ANALYSIS"),
  teams: translate("NETWORK"),
  account: translate("ACCOUNT"),
  organizer: translate("LAB STUDIO"),
};

const CATEGORIES = ["web", "crypto", "pwn", "rev", "forensics", "osint", "misc"];
const DIFFICULTIES = ["easy", "medium", "hard", "insane"];
const EVENT_STATUSES = ["draft", "upcoming", "live", "ended"];

let bgEngine = null;
let gpuBackendLabel = translate("GPU // INIT");
let liveSyncTimer = null;
let countdownTimer = null;
let activeChallengeModalId = null;

const state = {
  view: "events",
  orgTab: "analytics",
  liveSync: localStorage.getItem(STORAGE_LIVE_SYNC_KEY) !== "0",
  gpuPaused: localStorage.getItem(STORAGE_GPU_PAUSED_KEY) === "1",
  initialized: false,
  account: null,
  events: [],
  selectedEventId: null,
  selectedEventDetail: null,
  publishedCount: 0,
  memberCount: 0,
  challenges: [],
  teams: [],
  teamMembers: [],
  teamInvites: [],
  registrations: [],
  solves: [],
  announcements: [],
  secrets: [],
  adminUsers: [],
  activeTeamId: Number(localStorage.getItem(STORAGE_TEAM_KEY) || 0) || null,
  playerHandle: localStorage.getItem(STORAGE_HANDLE_KEY) || "",
  filters: {
    category: "all",
    difficulty: "all",
    sort: "points_asc",
    search: "",
    hideSolved: false,
    scoreboardEventId: "all",
    adminEventId: "all",
    userSearch: "",
    userRole: "all",
    userVerified: "all",
    squadSearch: "",
  },
};

const client = createClient({
  serverUrl: "/api",
  credentials: "same-origin",
  getCsrfToken: readCsrfCookie,
});

function isAdmin() {
  return Boolean(state.account?.roles?.includes("admin"));
}

function currentUserId() {
  return state.account?.id ?? null;
}

function defaultHandle() {
  if (state.playerHandle) return state.playerHandle;
  if (state.account?.email) return state.account.email.split("@")[0].slice(0, 32);
  return "operator";
}

async function uploadAndAttachChallengeFiles(challengeId, files, description = null) {
  let uploadedCount = 0;
  for (const file of files) {
    if (file.size > MAX_CHALLENGE_FILE_BYTES) {
      throw new UserFacingError(translate("\"{name}\" exceeds 25 MiB upload limit ({size}).", { name: file.name, size: formatBytes(file.size) }));
    }
    const sha256 = await computeSha256Hex(file);
    const form = new FormData();
    form.append("file", file, file.name);
    const uploaded = await uploadChallengeFileUpload(client, { body: form });
    const downloadUrl = uploaded.public_url || `/challenge-files/${uploaded.object_key}`;
    await createChallengeFile(client, {
      body: {
        challenge_id: challengeId,
        file_name: uploaded.file_name || file.name,
        download_url: downloadUrl,
        object_key: uploaded.object_key || null,
        content_type: uploaded.content_type || file.type || "application/octet-stream",
        size_bytes: Number(uploaded.size_bytes ?? file.size ?? 0),
        sha256: sha256 || null,
        description: description || null,
      },
    });
    uploadedCount += 1;
  }
  return uploadedCount;
}

function getMyTeams() {
  const uid = currentUserId();
  if (!uid) return [];
  const memberTeamIds = new Set(
    state.teamMembers.filter((m) => m.user_id === uid).map((m) => m.team_id)
  );
  return state.teams.filter((t) => memberTeamIds.has(t.id) || t.captain_user_id === uid);
}

function getActiveTeam() {
  const myTeams = getMyTeams();
  if (!myTeams.length) return null;
  const exact = myTeams.find((t) => t.id === state.activeTeamId);
  if (exact) return exact;
  state.activeTeamId = myTeams[0].id;
  localStorage.setItem(STORAGE_TEAM_KEY, String(state.activeTeamId));
  return myTeams[0];
}

function isTeamRegisteredForEvent(teamId, eventId) {
  return state.registrations.some((r) => r.team_id === teamId && r.event_id === eventId);
}

function isChallengeSolvedByActiveTeam(challengeId) {
  const activeTeam = getActiveTeam();
  if (activeTeam) {
    return state.solves.some(
      (s) => s.challenge_id === challengeId && s.team_id === activeTeam.id
    );
  }
  const ch = state.challenges.find((c) => c.id === challengeId);
  return Boolean(ch?.viewer_solved);
}

function pickBestDefaultEventId(events) {
  if (!events.length) return null;
  const ranked = [...events].sort((a, b) => {
    const aLive = a.status === "live" ? 1 : 0;
    const bLive = b.status === "live" ? 1 : 0;
    if (bLive !== aLive) return bLive - aLive;
    const aCh = Number(a.published_challenges ?? 0);
    const bCh = Number(b.published_challenges ?? 0);
    if (bCh !== aCh) return bCh - aCh;
    return (b.id ?? 0) - (a.id ?? 0);
  });
  return ranked[0]?.id ?? null;
}

/* ─────────────────────────────── Data Loading ─────────────────────────────── */

const viewCollections = {
  challenges: () => listChallenge(client, { query: { limit: 200, sort: "points", order: "asc" } }),
  teamMembers: () => listTeamMember(client, { query: { limit: 200, sort: "id", order: "asc" } }),
  registrations: () => listEventRegistration(client, { query: { limit: 200, sort: "id", order: "desc" } }),
  teamInvites: () => listTeamInvite(client, { query: { limit: 100 } }),
  announcements: () => listAnnouncement(client, { query: { limit: 100, sort: "id", order: "desc" } }),
  secrets: () => listChallengeSecret(client, { query: { limit: 200 } }),
  adminUsers: () => listBuiltinAuthUsers(client, { query: { limit: 200 } }),
};

let dataRequests = new Map();
let overviewReady = Promise.resolve();
let renderVersion = 0;
let refreshChrome = true;
let dataSession = readCsrfCookie();

function clearPreviousSession(force = false) {
  const session = readCsrfCookie();
  if (!force && dataSession === session) return;
  dataSession = session;
  state.account = null;
  state.events = [];
  state.teams = [];
  state.solves = [];
  for (const key of Object.keys(viewCollections)) state[key] = [];
  state.selectedEventDetail = null;
  closeModal();
  for (const panel of document.querySelectorAll(".view-panel")) panel.replaceChildren();
}

function fetchOnce(key, load) {
  const requests = dataRequests;
  if (!requests.has(key)) {
    requests.set(key, load().catch((error) => {
      requests.delete(key);
      throw error;
    }));
  }
  return requests.get(key);
}

async function loadSelectedEventDetail() {
  const id = state.selectedEventId;
  const requests = dataRequests;
  if (!id) {
    state.selectedEventDetail = null;
    return;
  }
  const detail = await fetchOnce(`event:${id}`, async () => {
    const event = await getEvent(client, { path: { id }, query: { context: "detail" } })
      .catch(() => state.events.find((row) => row.id === id));
    if (requests !== dataRequests || !event || Array.isArray(event.announcements)) return event;
    const page = await listAnnouncement(client, { query: { filter_event_id: id, limit: 100, sort: "id", order: "desc" } });
    return { ...event, announcements: page.items };
  });
  if (requests === dataRequests && id === state.selectedEventId) {
    state.selectedEventDetail = detail;
  }
}

async function hydrateAccount(requests) {
  if (!readCsrfCookie()) {
    state.account = null;
    return;
  }
  try {
    const account = await getAccountRecord(client);
    if (requests === dataRequests) state.account = account;
  } catch (error) {
    if (requests !== dataRequests) return;
    if (error.status !== 401) throw error;
    clearPreviousSession(true);
  }
}

async function aggregateCount(page, field, fetchCount) {
  const rows = page.items;
  if (rows.length === page.total && rows.every((row) => row[field] != null)) {
    return rows.reduce((sum, row) => sum + Number(row[field]), 0);
  }
  // A partial page of events or teams cannot supply a global count.
  return (await fetchCount()).total;
}

async function loadOverview(requests) {
  await hydrateAccount(requests);
  if (requests !== dataRequests) return;
  const [events, teams, solves] = await Promise.all([
    listEvent(client, { query: { limit: 100, sort: "id", order: "desc" } }),
    listTeam(client, { query: { limit: 200, sort: "total_solves", order: "desc" } }),
    listSolve(client, { query: { limit: 200, sort: "id", order: "asc" } }),
  ]);
  if (requests !== dataRequests) return;
  const [publishedCount, memberCount] = await Promise.all([
    aggregateCount(events, "published_challenges", () => listChallenge(client, { query: { filter_status: "published", limit: 1 } })),
    aggregateCount(teams, "member_count", () => listTeamMember(client, { query: { limit: 1 } })),
  ]);
  if (requests !== dataRequests) return;
  state.events = events.items;
  state.teams = teams.items;
  state.solves = solves.items;
  state.publishedCount = publishedCount;
  state.memberCount = memberCount;

  if (!state.selectedEventId || !state.events.some((e) => e.id === state.selectedEventId)) {
    state.selectedEventId = pickBestDefaultEventId(state.events);
  }

  state.initialized = true;
  bgEngine?.setActivity(Math.min(1, state.solves.length / Math.max(1, publishedCount)));
}

async function loadCollection(key) {
  const requests = dataRequests;
  try {
    const page = await fetchOnce(key, viewCollections[key]);
    if (requests === dataRequests) state[key] = page.items;
  } catch (error) {
    if (requests !== dataRequests) return;
    if (!["teamInvites", "secrets", "adminUsers"].includes(key)) throw error;
    state[key] = [];
    showToast(apiErrorMessage(error), "error");
  }
}

const viewLists = {
  events: [],
  challenges: ["challenges"],
  scoreboard: ["challenges", "registrations"],
  teams: ["teamMembers", "registrations"],
  account: ["challenges"],
  organizer: [],
};

const organizerTabLists = {
  analytics: ["challenges", "registrations", "secrets"],
  integrity: ["challenges", "teamMembers", "registrations", "adminUsers"],
  users: ["teamMembers", "adminUsers"],
  squads: ["teamMembers", "registrations", "teamInvites", "adminUsers"],
  overview: ["registrations"],
  "create-event": [],
  "create-challenge": ["challenges"],
  challenges: ["challenges", "secrets"],
  comms: ["announcements", "challenges"],
};

let challengeDetailCache = new Map();
let lastSyncFingerprint = "";
let backgroundStarter = null;

function getChallengeDetailCached(challengeId) {
  const id = Number(challengeId);
  if (!challengeDetailCache.has(id)) {
    const req = getChallenge(client, {
      path: { id },
      query: { context: "detail" },
    }).catch((error) => {
      challengeDetailCache.delete(id);
      throw error;
    });
    challengeDetailCache.set(id, req);
  }
  return challengeDetailCache.get(id);
}

function prefetchChallengeDetail(challengeId) {
  if (!challengeId || challengeDetailCache.has(Number(challengeId))) return;
  const run = () => {
    getChallengeDetailCached(challengeId).catch(() => {});
  };
  if (typeof window.requestIdleCallback === "function") {
    window.requestIdleCallback(run, { timeout: 600 });
  } else {
    setTimeout(run, 120);
  }
}

function computeStateFingerprint() {
  const sumIds = (arr, extra) => {
    if (!arr || !arr.length) return "0";
    const first = arr[0];
    const last = arr[arr.length - 1];
    return `${arr.length}:${first?.id ?? ""}:${last?.id ?? ""}:${extra ? extra(arr) : ""}`;
  };
  return [
    state.account?.id ?? "",
    state.account?.email_verified ? 1 : 0,
    state.publishedCount,
    state.memberCount,
    sumIds(state.events, (a) => a.map((e) => `${e.status}:${e.published_challenges}:${e.registered_teams}`).join(",")),
    sumIds(state.teams, (a) => a.map((t) => `${t.total_solves}:${t.member_count}`).join(",")),
    sumIds(state.solves, (a) => a.reduce((s, x) => s + Number(x.awarded_points || 0), 0)),
    sumIds(state.challenges, (a) => a.map((c) => `${c.status}:${c.points}:${c.solve_count}:${c.file_count ?? 0}`).join(",")),
    sumIds(state.registrations),
    sumIds(state.teamMembers),
    sumIds(state.announcements),
    sumIds(state.secrets),
    sumIds(state.adminUsers, (a) => a.map((u) => `${u.role}:${u.email_verified ? 1 : 0}`).join(",")),
    state.selectedEventDetail?.id ?? "",
    state.selectedEventDetail?.announcements?.length ?? 0,
  ].join("|");
}

function loadViewData(view) {
  const keys = new Set(
    view === "organizer"
      ? organizerTabLists[state.orgTab] || organizerTabLists.analytics
      : viewLists[view] || []
  );
  if (state.account) {
    keys.add("teamMembers"); // The signed-in navigation includes the active team.
    if (view === "events" || view === "challenges") keys.add("registrations");
    if (view === "teams") keys.add("teamInvites");
  }
  const pending = Array.from(keys, loadCollection);
  if (view === "events") pending.push(loadSelectedEventDetail());
  return Promise.all(pending);
}

async function renderLoadedView() {
  const version = ++renderVersion;
  const view = state.view;
  const panel = document.getElementById(`view-${view}`);
  if (!panel.hasChildNodes()) panel.innerHTML = renderSkeletonCards(3);
  try {
    await overviewReady;
    if (version !== renderVersion) return;
    if ((view === "organizer" && !isAdmin()) || (view === "account" && !state.account)) {
      panel.replaceChildren();
      return setView("events");
    }
    await loadViewData(view);
    if (version !== renderVersion) return;
    lastSyncFingerprint = computeStateFingerprint();
    if (refreshChrome) {
      renderChrome();
      refreshChrome = false;
    }
    renderCurrentView();
  } catch (error) {
    if (version !== renderVersion) return;
    panel.innerHTML = `<div class="empty-state" role="status"><p>${escapeHtml(apiErrorMessage(error, translate("Could not load view")))}</p>
      <button class="btn btn-sm" type="button">${translate("Retry")}</button></div>`;
    panel.querySelector("button").addEventListener("click", refreshAllData);
  }
}

function refreshAllData() {
  dataRequests = new Map();
  challengeDetailCache = new Map();
  refreshChrome = true;
  clearPreviousSession();
  overviewReady = loadOverview(dataRequests);
  return renderLoadedView();
}

async function pollLiveSync() {
  clearPreviousSession();
  const prevFingerprint = lastSyncFingerprint || computeStateFingerprint();
  const requests = new Map();
  dataRequests = requests;
  challengeDetailCache = new Map();
  overviewReady = loadOverview(requests);
  await overviewReady;
  if (requests !== dataRequests) return;
  await loadViewData(state.view);
  if (requests !== dataRequests) return;
  const nextFingerprint = computeStateFingerprint();
  if (nextFingerprint === prevFingerprint) return;
  lastSyncFingerprint = nextFingerprint;
  renderChrome();
  renderCurrentView();
}

function syncCurrentHash({ replace = false } = {}) {
  const eventId =
    state.view === "challenges"
      ? state.selectedEventId
      : state.view === "scoreboard"
        ? state.filters.scoreboardEventId
        : null;
  syncHashRoute(
    {
      view: state.view,
      orgTab: state.view === "organizer" ? state.orgTab : null,
      eventId,
      targetId: state.view === "challenges" ? activeChallengeModalId : null,
    },
    { replace }
  );
}

async function applyHashRoute(route) {
  if (!route) return;
  const hash = window.location.hash;
  if (route.eventId && route.eventId !== "all" && state.events.some((e) => e.id === route.eventId)) {
    state.selectedEventId = route.eventId;
  }
  if (route.view === "scoreboard" && route.eventId) {
    state.filters.scoreboardEventId = String(route.eventId);
  }
  if (route.view === "organizer" && route.orgTab) {
    state.orgTab = route.orgTab;
  }
  if (activeChallengeModalId && (route.view !== "challenges" || route.targetId !== activeChallengeModalId)) {
    closeModal();
  }
  await setView(route.view, { skipHash: true });
  if (window.location.hash === hash && state.view === "challenges"
    && route.targetId && state.challenges.some((c) => c.id === route.targetId)) {
    openChallengeModal(route.targetId);
  }
}

function applyLiveSyncUi() {
  const btn = document.getElementById("btn-live-sync");
  const dot = document.getElementById("live-sync-dot");
  if (btn) {
    btn.textContent = state.liveSync ? translate("LIVE SYNC: ON") : translate("LIVE SYNC: OFF");
    btn.classList.toggle("is-off", !state.liveSync);
  }
  dot?.classList.toggle("is-paused", !state.liveSync);
}

function applyGpuToggleUi() {
  const btn = document.getElementById("btn-gpu-toggle");
  const badge = document.getElementById("gpu-backend-badge");
  if (btn) btn.classList.toggle("is-off", state.gpuPaused);
  if (badge) badge.textContent = state.gpuPaused ? translate("GPU FX // PAUSED") : gpuBackendLabel;
}

function startBackgroundTimers() {
  if (countdownTimer) clearInterval(countdownTimer);
  countdownTimer = setInterval(() => {
    if (document.hidden) return;
    const pills = document.querySelectorAll("[data-countdown-event]");
    if (!pills.length) return;
    const now = Date.now();
    const evById = new Map(state.events.map((e) => [e.id, e]));
    pills.forEach((el) => {
      const ev = evById.get(Number(el.dataset.countdownEvent));
      if (!ev) return;
      const nextText = formatEventCountdown(ev, now);
      if (el.textContent !== nextText) el.textContent = nextText;
    });
  }, 1000);

  if (liveSyncTimer) clearInterval(liveSyncTimer);
  liveSyncTimer = setInterval(() => {
    if (!state.liveSync || document.hidden || isModalOpen()) return;
    const tag = document.activeElement?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    pollLiveSync().catch(() => {});
  }, 15_000);
}

function isSidebarCollapsed() {
  return document.getElementById("app")?.classList.contains("is-sidebar-collapsed") ?? false;
}

function syncCollapsedNavTooltips() {
  const collapsed = isSidebarCollapsed();
  document.querySelectorAll(".side-link").forEach((link) => {
    const label = link.querySelector(".side-label")?.textContent?.trim() || "";
    const count = link.querySelector(".side-count")?.textContent?.trim() || "";
    const full = count ? `${label} · ${count}` : label;
    if (collapsed) {
      link.setAttribute("data-chart-tip", full);
      link.setAttribute("title", full);
    } else {
      link.removeAttribute("data-chart-tip");
      link.removeAttribute("title");
    }
  });
}

function applySidebarCollapsed(collapsed) {
  const appEl = document.getElementById("app");
  const btn = document.getElementById("btn-sidebar-collapse");
  if (!appEl) return;
  appEl.classList.toggle("is-sidebar-collapsed", Boolean(collapsed));
  localStorage.setItem(STORAGE_NAV_COLLAPSED_KEY, collapsed ? "1" : "0");
  if (btn) {
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    btn.setAttribute("aria-label", collapsed ? translate("Expand navigation menu") : translate("Collapse navigation menu"));
  }
  syncCollapsedNavTooltips();
}

function setMobileNavOpen(show) {
  const appEl = document.getElementById("app");
  const sidebar = document.getElementById("sidebar");
  const menuBtn = document.getElementById("btn-mobile-menu");
  if (!appEl) return;
  const mobile = mobileNavLayout.matches;
  const open = mobile && show;
  const wasOpen = appEl.classList.contains("is-mobile-nav-open");
  if (mobile && wasOpen && !open && sidebar?.contains(document.activeElement)) {
    menuBtn?.focus({ preventScroll: true });
  }
  appEl.classList.toggle("is-mobile-nav-open", open);
  if (sidebar) sidebar.inert = mobile && !open;
  menuBtn?.setAttribute("aria-expanded", open ? "true" : "false");
  if (open && !wasOpen) document.getElementById("btn-mobile-close")?.focus({ preventScroll: true });
}

function setView(viewName, { skipHash = false } = {}) {
  if (viewName === "organizer" && !isAdmin()) viewName = "events";
  if (viewName === "account" && !state.account) {
    setMobileNavOpen(false);
    openAuthModal("login");
    return;
  }
  const viewChanged = state.view !== viewName;
  state.view = viewName;
  if (viewName !== "challenges") activeChallengeModalId = null;
  if (!skipHash) syncCurrentHash();
  setMobileNavOpen(false);
  bgEngine?.setScene(viewName);
  const mobileLabel = document.getElementById("mobile-active-view");
  if (mobileLabel) mobileLabel.textContent = `// ${VIEW_LABELS[viewName] || translate("OVERVIEW")}`;
  document.querySelectorAll(".side-link").forEach((tab) => {
    const active = tab.dataset.view === viewName;
    tab.classList.toggle("is-active", active);
    if (active) {
      tab.setAttribute("aria-current", "page");
    } else {
      tab.removeAttribute("aria-current");
    }
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("is-hidden", panel.id !== `view-${viewName}`);
  });
  if (viewChanged && !skipHash) window.scrollTo(0, 0);
  return renderLoadedView();
}

function renderChrome() {
  const admin = isAdmin();
  const signedIn = Boolean(state.account);

  document.getElementById("nav-account")?.classList.toggle("is-hidden", !signedIn);
  document.getElementById("nav-organizer")?.classList.toggle("is-hidden", !admin);
  document.getElementById("sidebar-admin-links")?.classList.toggle("is-hidden", !admin);
  document.getElementById("hud-footer-admin-links")?.classList.toggle("is-hidden", !admin);

  const publishedCount = state.publishedCount;
  document.getElementById("nav-count-events").textContent = state.events.length
    ? String(state.events.length).padStart(2, "0")
    : "";
  document.getElementById("nav-count-challenges").textContent = publishedCount
    ? String(publishedCount).padStart(2, "0")
    : "";
  document.getElementById("nav-count-teams").textContent = state.teams.length
    ? String(state.teams.length).padStart(2, "0")
    : "";
  syncCollapsedNavTooltips();

  const activeTeamWrap = document.getElementById("active-team-wrap");
  const activeTeamSelect = document.getElementById("active-team-select");
  const myTeams = getMyTeams();
  const activeTeam = state.account && myTeams.length > 0 ? getActiveTeam() : null;
  if (activeTeam) {
    activeTeamWrap.classList.remove("is-hidden");
    activeTeamSelect.innerHTML = myTeams
      .map(
        (t) =>
          `<option value="${t.id}" ${t.id === activeTeam.id ? "selected" : ""}>[${escapeHtml(
            t.tag
          )}] ${escapeHtml(t.name)}</option>`
      )
      .join("");
  } else {
    activeTeamWrap.classList.add("is-hidden");
    activeTeamSelect.innerHTML = "";
  }

  const authEl = document.getElementById("auth-controls");
  if (state.account) {
    authEl.innerHTML = `
      <div class="operator-badge" id="btn-open-account-card" role="button" tabindex="0" title="${escapeHtml(
        translate("{email} — Manage account", { email: state.account.email })
      )}">
        <span class="operator-compact-icon" aria-hidden="true">
          <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6">
            <circle cx="10" cy="6.5" r="3.2" />
            <path d="M3.5 17c.8-3.4 3.3-5 6.5-5s5.7 1.6 6.5 5" />
          </svg>
        </span>
        <div class="micro-label">${admin ? translate("ADMIN OPERATOR") : translate("PLAYER SESSION")}</div>
        <div class="operator-email" title="${escapeHtml(state.account.email)}">${escapeHtml(
      state.account.email
    )}</div>
        <div class="operator-sub">${translate("{value} · ACCOUNT →", { value: state.account.email_verified ? translate("✓ VERIFIED") : translate("! UNVERIFIED") })}</div>
      </div>
      <button class="btn btn-sm" id="btn-logout" title="${escapeHtml(translate("Sign Out"))}">
        <span class="btn-full-label">${translate("Sign Out")}</span>
        <span class="btn-short-label">${translate("OUT")}</span>
      </button>
    `;
    const badge = document.getElementById("btn-open-account-card");
    badge.addEventListener("click", () => setView("account"));
    badge.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") setView("account");
    });
    document.getElementById("btn-logout").addEventListener("click", handleLogout);
  } else {
    authEl.innerHTML = `
      <button class="btn btn-sm btn-primary" id="btn-open-register" title="${escapeHtml(translate("Register Operator"))}">
        <span class="btn-full-label">${translate("Register Operator")}</span>
        <span class="btn-short-label">${translate("REG")}</span>
      </button>
      <button class="btn btn-sm" id="btn-open-login" title="${escapeHtml(translate("Sign In"))}">
        <span class="btn-full-label">${translate("Sign In")}</span>
        <span class="btn-short-label">${translate("IN")}</span>
      </button>
    `;
    document
      .getElementById("btn-open-login")
      .addEventListener("click", () => {
        setMobileNavOpen(false);
        openAuthModal("login");
      });
    document
      .getElementById("btn-open-register")
      .addEventListener("click", () => {
        setMobileNavOpen(false);
        openAuthModal("register");
      });
  }

  const mobileQuick = document.getElementById("mobile-quick-action");
  if (mobileQuick) {
    if (state.account) {
      mobileQuick.innerHTML = `
        <button type="button" class="btn btn-sm" id="btn-mobile-account">
          ${activeTeam ? `[${escapeHtml(activeTeam.tag)}]` : admin ? translate("ADMIN") : translate("ACCOUNT")}
        </button>
      `;
      mobileQuick.querySelector("#btn-mobile-account")?.addEventListener("click", () => setView("account"));
    } else {
      mobileQuick.innerHTML = `
        <button type="button" class="btn btn-sm btn-primary" id="btn-mobile-signin" aria-label="${escapeHtml(translate("Sign In"))}">${translate("Sign in")}</button>
      `;
      mobileQuick.querySelector("#btn-mobile-signin")?.addEventListener("click", () => openAuthModal("login"));
    }
  }
}

function renderCurrentView() {
  switch (state.view) {
    case "events":
      renderEventsView();
      break;
    case "challenges":
      renderChallengesView();
      break;
    case "scoreboard":
      renderScoreboardView();
      break;
    case "teams":
      renderTeamsView();
      break;
    case "account":
      renderAccountView();
      break;
    case "organizer":
      renderOrganizerView();
      break;
  }
}

/* ─────────────────────────────── Auth Modal ─────────────────────────────── */

function openAuthModal(mode = "login") {
  if (mode === "reset") {
    openModal(
      translate("CREDENTIALS // PASSWORD RECOVERY"),
      `
        <form id="reset-request-form" class="form-grid">
          <div class="micro-label">${translate("STEP 01 // REQUEST RECOVERY TOKEN")}</div>
          <div class="field-group">
            <label for="reset-email">${translate("Operator Email")}</label>
            <input id="reset-email" type="email" required placeholder="${escapeHtml(translate("operator@flagforge.local"))}" autocomplete="email" />
          </div>
          <button type="submit" class="btn btn-sm btn-primary">${translate("Send Reset Token")}</button>
        </form>
        <hr class="divider" />
        <form id="reset-confirm-form" class="form-grid">
          <div class="micro-label">${translate("STEP 02 // APPLY RECOVERY TOKEN")}</div>
          <div class="field-group">
            <label for="reset-token">${translate("Reset Token")}</label>
            <input id="reset-token" type="text" required class="mono" placeholder="${escapeHtml(translate("Paste recovery token"))}" />
          </div>
          <div class="field-group">
            <label for="reset-new-pw">${translate("New Password (min 8 chars)")}</label>
            <input id="reset-new-pw" type="password" required minlength="8" autocomplete="new-password" />
          </div>
          <div class="card-actions">
            <button type="submit" class="btn btn-primary">${translate("Update Password")}</button>
            <button type="button" class="btn" id="btn-back-login">${translate("Back to Sign In")}</button>
          </div>
        </form>
      `,
      (body) => {
        body.querySelector("#btn-back-login").addEventListener("click", () => openAuthModal("login"));
        body.querySelector("#reset-request-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            await requestPasswordReset(client, {
              body: { email: body.querySelector("#reset-email").value.trim() },
            });
            showToast(translate("If the account exists, a password reset token has been dispatched."), "success");
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Could not request password reset")), "error");
          }
        });
        body.querySelector("#reset-confirm-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            await confirmPasswordReset(client, {
              body: {
                token: body.querySelector("#reset-token").value.trim(),
                new_password: body.querySelector("#reset-new-pw").value,
              },
            });
            showToast(translate("Password updated. Authenticate with your new credentials."), "success");
            openAuthModal("login");
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Password reset failed")), "error");
          }
        });
      }
    );
    return;
  }

  const isRegister = mode === "register";
  openModal(
    isRegister ? translate("REGISTER // NEW OPERATOR") : translate("AUTHENTICATE // OPERATOR SIGN IN"),
    `
      <form id="auth-form" class="form-grid">
        <div class="field-group">
          <label for="auth-email">${translate("Email")}</label>
          <input id="auth-email" type="email" required placeholder="${escapeHtml(translate("operator@flagforge.local"))}" autocomplete="email" />
        </div>
        <div class="field-group">
          <label for="auth-password">${translate("Password")}</label>
          <input id="auth-password" type="password" required minlength="8" placeholder="${escapeHtml(translate("Minimum 8 characters"))}" autocomplete="${
            isRegister ? "new-password" : "current-password"
          }" />
        </div>
        ${
          isRegister
            ? `<div class="field-group">
                <label for="auth-handle">${translate("Callsign / Handle")}</label>
                <input id="auth-handle" type="text" minlength="2" maxlength="48" placeholder="${escapeHtml(translate("e.g. cyber_fox"))}" value="${escapeHtml(
                  state.playerHandle
                )}" />
              </div>`
            : ""
        }
        <div class="card-actions">
          <button type="submit" class="btn btn-primary">${
            isRegister ? translate("Register &amp; Authenticate") : translate("Authenticate")
          }</button>
          <button type="button" class="btn" id="btn-switch-auth">
            ${isRegister ? translate("Have credentials? Sign In") : translate("New operator? Register")}
          </button>
          ${!isRegister ? `<button type="button" class="btn btn-sm" id="btn-forgot-pw">${translate("Reset Password")}</button>` : ""}
        </div>
      </form>
    `,
    (body) => {
      body.querySelector("#btn-switch-auth").addEventListener("click", () => {
        openAuthModal(isRegister ? "login" : "register");
      });
      body.querySelector("#btn-forgot-pw")?.addEventListener("click", () => openAuthModal("reset"));
      body.querySelector("#auth-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const email = body.querySelector("#auth-email").value.trim();
        const password = body.querySelector("#auth-password").value;
        const handleInput = body.querySelector("#auth-handle");
        try {
          if (isRegister) {
            await registerUser(client, { body: { email, password } });
            if (handleInput && handleInput.value.trim()) {
              state.playerHandle = handleInput.value.trim();
              localStorage.setItem(STORAGE_HANDLE_KEY, state.playerHandle);
            }
          }
          await loginUser(client, { body: { email, password } });
          closeModal();
          showToast(isRegister ? translate("Operator registered & authenticated.") : translate("Session authenticated."), "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Authentication failed")), "error");
        }
      });
    }
  );
}

async function handleLogout() {
  try {
    await logoutUser(client);
  } catch (error) {
    if (error.status !== 401) {
      showToast(apiErrorMessage(error, translate("Could not end the session")), "error");
      return;
    }
  }
  clearPreviousSession(true);
  state.activeTeamId = null;
  state.adminUsers = [];
  localStorage.removeItem(STORAGE_TEAM_KEY);
  showToast(translate("Session terminated."), "info");
  await refreshAllData();
}

/* ─────────────────────────────── Overview / Events View ────────────────────────────── */

function renderEventsView() {
  const container = document.getElementById("view-events");
  const activeTeam = getActiveTeam();
  const liveCount = state.events.filter((e) => e.status === "live").length;
  const publishedChallenges = state.publishedCount;

  const selectedEvent = state.selectedEventDetail?.id === state.selectedEventId
    ? state.selectedEventDetail
    : state.events.find((e) => e.id === state.selectedEventId);
  const eventAnnouncements = selectedEvent?.announcements ?? [];

  container.innerHTML = `
    <section class="hud-panel overview-hero">
      <div>
        <div class="eyebrow">${translate("SYSTEM OVERVIEW")}</div>
        <h1 class="display-title">FLAGFORGE</h1>
        <p class="display-sub">${translate("ADVANCED CYBER CTF OPERATIONS")}</p>

        <div class="kpi-strip">
          <div class="kpi-item">
            <span class="kpi-label">${translate("EVENTS")}</span>
            <span class="kpi-value">${state.events.length}</span>
            <span class="kpi-delta">${translate("▲ {liveCount} LIVE", { liveCount: liveCount })}</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">${translate("CHALLENGES")}</span>
            <span class="kpi-value">${publishedChallenges}</span>
            <span class="kpi-delta">${translate("▲ PUBLISHED")}</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">${translate("TEAMS")}</span>
            <span class="kpi-value">${state.teams.length}</span>
            <span class="kpi-delta">${translate("{memberCount} OPERATORS", { memberCount: state.memberCount })}</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">${translate("SOLVES")}</span>
            <span class="kpi-value">${state.solves.length}</span>
            <span class="kpi-delta">${translate("SQL-VERIFIED")}</span>
          </div>
        </div>

        <div class="card-actions">
          ${
            !state.account
              ? `<button class="btn btn-primary" id="hero-register">${translate("Register Operator")}</button>
                 <button class="btn" id="hero-login">${translate("Sign In")}</button>`
              : !activeTeam
                ? `<button class="btn btn-primary" id="hero-create-team">${translate("Form / Join Squad")}</button>`
                : `<button class="btn btn-primary" id="hero-open-challenges">${translate("Enter Challenge Matrix →")}</button>`
          }
          ${
            isAdmin()
              ? `<button class="btn" id="hero-open-studio">${translate("Open Lab Studio")}</button>
                 <a class="btn" href="/docs" target="_blank" rel="noreferrer">${translate("API Docs")}</a>`
              : state.account
                ? `<button class="btn" id="hero-open-account">${translate("Operator Account")}</button>`
                : ""
          }
        </div>
      </div>

      <div class="hud-viewport-window" aria-hidden="true">
        <span class="hud-coord-tag">${translate("ORBITAL TELEMETRY")}</span>
        <span class="hud-coord-tag">${translate("{liveCount} LIVE OP{pluralSuffix} · {publishedChallenges} TARGETS · {value} CAPTURES", { liveCount: liveCount, pluralSuffix: liveCount === 1 ? "" : "S", publishedChallenges: publishedChallenges, value: state.solves.length })}</span>
      </div>
    </section>

    ${
      state.solves.length > 0
        ? `<section class="viz-panel hud-panel" style="margin-bottom: 1.5rem;">
            <div class="section-header" style="margin-bottom:0.55rem;">
              <h2>${translate("LIVE CAPTURE VELOCITY // VERIFIED TELEMETRY")}</h2>
              <button class="btn btn-sm" id="btn-hero-open-analysis">${translate("Full Analysis →")}</button>
            </div>
            ${renderSolveVelocityChart({ solves: state.solves })}
          </section>`
        : ""
    }

    <div class="section-header">
      <h2>${translate("ACTIVE OPERATIONS // EVENTS")}</h2>
      <button class="btn btn-sm" id="btn-refresh-events">${translate("Sync Telemetry")}</button>
    </div>

    ${
      state.events.length === 0
        ? `<div class="empty-state">
            <p class="mono">${translate("NO OPERATIONS DEPLOYED")}</p>
            <p class="small">${translate("Authenticate as an admin operator and launch Lab Studio to seed or author events.")}</p>
          </div>`
        : `<div class="grid-cards">
            ${state.events
              .map((ev) => {
                const registered = activeTeam ? isTeamRegisteredForEvent(activeTeam.id, ev.id) : false;
                const canRegister = ev.status === "live" || ev.status === "upcoming";
                const isSelected = ev.id === state.selectedEventId;
                return `
                  <article class="card is-clickable ${isSelected ? "is-selected" : ""}" data-select-event="${ev.id}">
                    <div class="card-top">
                      <div>
                        <h3 class="card-title">${escapeHtml(ev.title)}</h3>
                        <div class="card-meta" style="margin-top:0.3rem;">
                          <span class="badge badge-${escapeHtml(ev.status)}">${escapeHtml(enumLabel("status", ev.status))}</span>
                          <span>${escapeHtml(ev.slug)}</span>
                        </div>
                      </div>
                      <span class="points-tag">${translate("{value} CH", { value: ev.published_challenges ?? 0 })}</span>
                    </div>
                    <p class="text-secondary small" style="margin:0;">${escapeHtml(ev.summary)}</p>
                    <div class="card-meta">
                      <span class="countdown-pill" data-countdown-event="${ev.id}">${escapeHtml(
                  formatEventCountdown(ev)
                )}</span>
                      <span>${escapeHtml(ev.starts_at)} &rarr; ${escapeHtml(ev.ends_at)}</span>
                    </div>
                    <div class="card-meta">
                      <span>${translate("{value} TEAMS", { value: ev.registered_teams ?? 0 })}</span>
                      <span>&middot;</span>
                      <span>${translate("{value} SOLVES", { value: ev.total_solves ?? 0 })}</span>
                      <span>&middot;</span>
                      <span>${translate("CAP {maxteamsize}", { maxteamsize: ev.max_team_size })}</span>
                    </div>
                    <div class="card-actions">
                      <button class="btn btn-sm btn-primary" data-enter-event="${ev.id}">
                        ${translate("Enter Arena →")}
                      </button>
                      <button class="btn btn-sm" data-scoreboard-event="${ev.id}">
                        ${translate("Analysis")}
                      </button>
                      ${
                        activeTeam && canRegister && !registered
                          ? `<button class="btn btn-sm btn-success" data-register-event="${ev.id}">
                              ${translate("Register [{tag}]", { tag: escapeHtml(activeTeam.tag) })}
                            </button>`
                          : registered
                            ? `<span class="badge badge-solved">${translate("REGISTERED")}</span>`
                            : ""
                      }
                    </div>
                  </article>
                `;
              })
              .join("")}
          </div>`
    }

    ${
      selectedEvent
        ? `
      <hr class="divider" style="margin: 1.75rem 0 1.2rem;" />
      <div class="section-header">
        <h2>${translate("MISSION BRIEFING // {title}", { title: escapeHtml(selectedEvent.title) })}</h2>
        <span class="badge badge-${escapeHtml(selectedEvent.status)}">${escapeHtml(enumLabel("status", selectedEvent.status))}</span>
      </div>
      <div class="grid-2">
        <div class="hud-panel">
          <div class="micro-label">${translate("DIRECTIVES & RULES")}</div>
          <div class="prompt-box" style="margin-top:0.5rem;">${renderRichPrompt(selectedEvent.description)}</div>
        </div>
        <div class="hud-panel">
          <div class="micro-label">${translate("LIVE TRANSMISSIONS ({value})", { value: eventAnnouncements.length })}</div>
          ${
            eventAnnouncements.length === 0
              ? `<p class="text-muted small" style="margin-top:0.6rem;">${translate("No transmissions logged for this operation.")}</p>`
              : `<div class="announcement-list" style="margin-top:0.6rem;">
                  ${[...eventAnnouncements]
                    .sort((a, b) => Number(b.pinned) - Number(a.pinned) || (b.id ?? 0) - (a.id ?? 0))
                    .map(
                      (ann) => `
                        <div class="announcement-item ${ann.pinned ? "is-pinned" : ""}">
                          <div class="card-top">
                            <strong>${escapeHtml(ann.title)}</strong>
                            ${ann.pinned ? `<span class="badge badge-upcoming">${translate("PINNED")}</span>` : ""}
                          </div>
                          <p class="small text-secondary" style="margin:0.35rem 0 0; white-space: pre-wrap;">${renderInlineCode(
                            ann.body
                          )}</p>
                        </div>
                      `
                    )
                    .join("")}
                </div>`
          }
        </div>
      </div>
    `
        : ""
    }
  `;

  container.querySelector("#hero-register")?.addEventListener("click", () => openAuthModal("register"));
  container.querySelector("#hero-login")?.addEventListener("click", () => openAuthModal("login"));
  container.querySelector("#hero-create-team")?.addEventListener("click", () => setView("teams"));
  container.querySelector("#hero-open-challenges")?.addEventListener("click", () => setView("challenges"));
  container.querySelector("#hero-open-studio")?.addEventListener("click", () => setView("organizer"));
  container.querySelector("#hero-open-account")?.addEventListener("click", () => setView("account"));
  container.querySelector("#btn-hero-open-analysis")?.addEventListener("click", () => setView("scoreboard"));
  container.querySelector("#btn-refresh-events")?.addEventListener("click", () => {
    bgEngine?.pulse(0.65);
    refreshAllData();
  });

  container.querySelectorAll("[data-select-event]").forEach((card) => {
    card.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      state.selectedEventId = Number(card.dataset.selectEvent);
      setView("events");
    });
  });

  container.querySelectorAll("[data-enter-event]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      state.selectedEventId = Number(btn.dataset.enterEvent);
      setView("challenges");
    });
  });

  container.querySelectorAll("[data-scoreboard-event]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      state.filters.scoreboardEventId = String(btn.dataset.scoreboardEvent);
      setView("scoreboard");
    });
  });

  container.querySelectorAll("[data-register-event]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      await registerActiveTeamForEvent(Number(btn.dataset.registerEvent));
    });
  });
}

async function registerActiveTeamForEvent(eventId) {
  const activeTeam = getActiveTeam();
  if (!activeTeam) {
    showToast(translate("Form or join a squad before registering for an operation."), "error");
    setView("teams");
    return;
  }
  try {
    await createEventRegistration(client, {
      body: {
        event_id: eventId,
        team_id: activeTeam.id,
        registered_by_user_id: currentUserId(),
      },
    });
    showToast(translate("Squad [{tag}] registered for operation.", { tag: activeTeam.tag }), "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, translate("Could not register squad")), "error");
  }
}

/* ───────────────────────────── Challenges View ──────────────────────────── */

function renderChallengesView() {
  const container = document.getElementById("view-challenges");
  const activeEvent = state.events.find((e) => e.id === state.selectedEventId) || null;
  const activeTeam = getActiveTeam();
  const isRegistered =
    activeTeam && activeEvent ? isTeamRegisteredForEvent(activeTeam.id, activeEvent.id) : false;

  const eventChallenges = state.challenges.filter((ch) => {
    if (activeEvent && ch.event_id !== activeEvent.id) return false;
    if (!isAdmin() && ch.status !== "published") return false;
    return true;
  });

  const teamSolvedIds = activeTeam
    ? new Set(state.solves.filter((solve) => solve.team_id === activeTeam.id).map((solve) => solve.challenge_id))
    : null;
  const isSolved = (challenge) => teamSolvedIds ? teamSolvedIds.has(challenge.id) : challenge.viewer_solved;
  const solvedChallenges = eventChallenges.filter(isSolved);
  const solvedCount = solvedChallenges.length;
  const totalPoints = eventChallenges.reduce((sum, c) => sum + Number(c.points || 0), 0);
  const earnedPoints = solvedChallenges.reduce((sum, c) => sum + Number(c.points || 0), 0);
  const pct = eventChallenges.length ? Math.round((solvedCount / eventChallenges.length) * 100) : 0;

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">${translate("CHALLENGE MATRIX {value}", { value: activeEvent ? `// ${escapeHtml(activeEvent.title)}` : "" })}</h1>
        <div class="view-subtitle" style="display:flex; align-items:center; gap:0.65rem; flex-wrap:wrap;">
          <span>${translate("ISOLATED · SERVER-VERIFIED · ZERO FLAG LEAKAGE")}</span>
          ${
            activeEvent
              ? `<span class="countdown-pill" data-countdown-event="${activeEvent.id}">${escapeHtml(
                  formatEventCountdown(activeEvent)
                )}</span>`
              : ""
          }
        </div>
      </div>
      <div class="card-actions" style="margin:0; padding:0;">
        ${
          activeEvent && activeTeam && !isRegistered && ["upcoming", "live"].includes(activeEvent.status)
            ? `<button class="btn btn-success btn-sm" id="btn-reg-arena">${translate("Register [{value}]", { value: escapeHtml(
                activeTeam.tag
              ) })}</button>`
            : ""
        }
        <button class="btn btn-sm" id="btn-refresh-challenges">${translate("Refresh")}</button>
      </div>
    </div>

    ${
      activeEvent && eventChallenges.length > 0
        ? `<div class="arena-progress-bar">
            <div>
              <div class="micro-label">${
                activeTeam ? translate("SQUAD [{tag}] COMPLETION", { tag: escapeHtml(activeTeam.tag) }) : translate("ARENA COMPLETION")
              }</div>
              <div class="mono" style="font-size:1.15rem; color:var(--amber-bright);">
                ${translate("{solvedCount} / {value} CAPTURED · {earnedPoints} / {totalPoints} PTS", { solvedCount: solvedCount, value: eventChallenges.length, earnedPoints: earnedPoints, totalPoints: totalPoints })}
              </div>
              <div class="small text-muted" style="margin-top:0.2rem;">
                ${translate("Click any target card below to inspect mission payload, hints, and submit a flag.")}
              </div>
            </div>
            <div style="min-width:200px; flex:0.65;">
              <div style="display:flex; justify-content:space-between; margin-bottom:0.3rem;" class="mono small">
                <span class="text-muted">${translate("PROGRESS")}</span>
                <span style="color:var(--amber-bright);">${formatNumber(pct / 100, { style: "percent" })}</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width:${pct}%"></div>
              </div>
            </div>
          </div>`
        : ""
    }

    <div class="pill-strip" aria-label="${escapeHtml(translate("Filter by category"))}">
      <button class="filter-pill ${state.filters.category === "all" ? "is-active" : ""}" data-cat-pill="all">
        ${translate("ALL ({value})", { value: state.account ? `${solvedCount}/${eventChallenges.length}` : eventChallenges.length })}
      </button>
      ${CATEGORIES.map((cat) => {
        const catItems = eventChallenges.filter((c) => c.category === cat);
        const catSolved = catItems.filter((c) => isChallengeSolvedByActiveTeam(c.id)).length;
        const badgeText = state.account && catItems.length > 0
          ? `${formatNumber(catSolved)}/${formatNumber(catItems.length)}`
          : formatNumber(catItems.length);
        return `<button class="filter-pill ${
          state.filters.category === cat ? "is-active" : ""
        }" data-cat-pill="${cat}">${escapeHtml(enumLabel("category", cat))} (${badgeText})</button>`;
      }).join("")}
    </div>

    <div class="filters-bar">
      <select id="filter-event" aria-label="${escapeHtml(translate("Filter by event"))}">
        ${state.events
          .map(
            (ev) =>
              `<option value="${ev.id}" ${ev.id === state.selectedEventId ? "selected" : ""}>${translate("{value} ({status} · {value3} ch)", { value: escapeHtml(
                ev.title
              ), status: escapeHtml(enumLabel("status", ev.status)), value3: ev.published_challenges ?? 0 })}</option>`
          )
          .join("")}
      </select>
      <select id="filter-difficulty" aria-label="${escapeHtml(translate("Filter by difficulty"))}">
        <option value="all">${translate("ALL DIFFICULTIES")}</option>
        ${DIFFICULTIES.map(
          (diff) =>
            `<option value="${diff}" ${state.filters.difficulty === diff ? "selected" : ""}>${escapeHtml(enumLabel("difficulty", diff))}</option>`
        ).join("")}
      </select>
      <select id="filter-sort" aria-label="${escapeHtml(translate("Sort challenges"))}">
        <option value="points_asc" ${state.filters.sort === "points_asc" ? "selected" : ""}>${translate("POINTS &uarr;")}</option>
        <option value="points_desc" ${state.filters.sort === "points_desc" ? "selected" : ""}>${translate("POINTS &darr;")}</option>
        <option value="unsolved_first" ${state.filters.sort === "unsolved_first" ? "selected" : ""}>${translate("UNSOLVED FIRST")}</option>
        <option value="solves_desc" ${state.filters.sort === "solves_desc" ? "selected" : ""}>${translate("MOST SOLVED")}</option>
      </select>
      <input
        id="filter-search"
        type="search"
        placeholder="${escapeHtml(translate("SEARCH TARGETS (PRESS / )..."))}"
        value="${escapeHtml(state.filters.search)}"
        style="min-width: 210px; flex: 1;"
      />
      <label class="checkbox-pill">
        <input id="filter-hide-solved" type="checkbox" ${state.filters.hideSolved ? "checked" : ""} />
        ${translate("HIDE SOLVED")}
      </label>
    </div>

    <div class="empty-state is-hidden" id="challenge-empty">
      <p class="mono">${translate("NO TARGETS MATCH CURRENT FILTER PARAMETERS")}</p>
      <p class="small">${translate("Switch operations or clear active filters.")}</p>
    </div>
    <div class="grid-cards" id="challenge-results">
            ${eventChallenges
              .map((ch) => {
                const solved = isSolved(ch);
                const fileCount = Number(ch.file_count ?? 0) + (ch.attachment_url && !ch.file_count ? 1 : 0);
                const snippet = ch.prompt.replace(/\s+/g, " ").trim();
                const preview = snippet.length > 136 ? `${snippet.slice(0, 136)}...` : snippet;
                return `
                  <article class="card challenge-card is-clickable ${solved ? "is-solved" : ""}" data-open-challenge="${ch.id}">
                    <div class="card-top">
                      <div>
                        <h3 class="card-title">${escapeHtml(ch.title)}</h3>
                        <div class="card-meta" style="margin-top:0.35rem;">
                          <span class="badge badge-category">${escapeHtml(enumLabel("category", ch.category))}</span>
                          <span class="badge badge-${escapeHtml(ch.difficulty)}">${escapeHtml(
                  enumLabel("difficulty", ch.difficulty)
                )}</span>
                          ${
                            fileCount > 0
                              ? `<span class="badge badge-file">${translate("{fileCount} FILE{pluralSuffix}", { fileCount: fileCount, pluralSuffix: fileCount === 1 ? "" : "S" })}</span>`
                              : ""
                          }
                          ${
                            ch.status !== "published"
                              ? `<span class="badge badge-${escapeHtml(ch.status)}">${escapeHtml(
                                  enumLabel("status", ch.status)
                                )}</span>`
                              : ""
                          }
                          ${solved ? `<span class="badge badge-solved">${translate("CAPTURED")}</span>` : ""}
                        </div>
                      </div>
                      <div class="points-tag">${translate("{points} PTS", { points: ch.points })}</div>
                    </div>
                    <p class="text-secondary small" style="margin:0;">
                      ${renderInlineCode(preview)}
                    </p>
                    <div class="card-footer-row">
                      <span>${translate("OP: {authorhandle} · {value} SOLVE{pluralSuffix}", { authorhandle: escapeHtml(ch.author_handle), value: ch.solve_count ?? 0, pluralSuffix: ch.solve_count === 1 ? "" : "S" })}</span>
                      <span class="card-cta">${solved ? translate("INSPECT &rarr;") : translate("ENGAGE &rarr;")}</span>
                    </div>
                  </article>
                `;
              })
              .join("")}
    </div>
  `;

  const results = container.querySelector("#challenge-results");
  const empty = container.querySelector("#challenge-empty");
  const cards = eventChallenges.map((challenge, index) => ({
    challenge,
    element: results.children[index],
    searchText: `${challenge.title} ${challenge.category} ${challenge.prompt} ${challenge.author_handle}`.toLowerCase(),
  }));
  function filterCards() {
    const { category, difficulty, search, hideSolved, sort } = state.filters;
    const query = search.toLowerCase();
    const sorted = [...cards].sort((a, b) => {
      switch (sort) {
        case "points_desc":
          return Number(b.challenge.points || 0) - Number(a.challenge.points || 0);
        case "unsolved_first": {
          const sa = isSolved(a.challenge) ? 1 : 0;
          const sb = isSolved(b.challenge) ? 1 : 0;
          if (sa !== sb) return sa - sb;
          return Number(a.challenge.points || 0) - Number(b.challenge.points || 0);
        }
        case "solves_desc":
          return Number(b.challenge.solve_count || 0) - Number(a.challenge.solve_count || 0);
        default:
          return Number(a.challenge.points || 0) - Number(b.challenge.points || 0);
      }
    });
    const visibleIds = [];
    const frag = document.createDocumentFragment();
    for (const { challenge, element, searchText } of sorted) {
      const matches = (category === "all" || challenge.category === category)
        && (difficulty === "all" || challenge.difficulty === difficulty)
        && (!hideSolved || !isSolved(challenge))
        && searchText.includes(query);
      element.classList.toggle("is-hidden", !matches);
      if (matches) visibleIds.push(challenge.id);
      frag.appendChild(element);
    }
    results.appendChild(frag);
    state.lastVisibleChallengeIds = visibleIds;
    results.classList.toggle("is-hidden", visibleIds.length === 0);
    empty.classList.toggle("is-hidden", visibleIds.length > 0);
  }
  filterCards();

  container.querySelector("#btn-refresh-challenges")?.addEventListener("click", () => refreshAllData());
  container.querySelector("#btn-reg-arena")?.addEventListener("click", async () => {
    if (activeEvent) await registerActiveTeamForEvent(activeEvent.id);
  });

  const pills = container.querySelectorAll("[data-cat-pill]");
  pills.forEach((pill) => {
    pill.addEventListener("click", () => {
      state.filters.category = pill.dataset.catPill;
      pills.forEach((button) => button.classList.toggle("is-active", button === pill));
      filterCards();
    });
  });

  container.querySelector("#filter-event")?.addEventListener("change", (e) => {
    state.selectedEventId = Number(e.target.value);
    syncCurrentHash({ replace: true });
    renderChallengesView();
  });
  container.querySelector("#filter-difficulty")?.addEventListener("change", (e) => {
    state.filters.difficulty = e.target.value;
    filterCards();
  });
  container.querySelector("#filter-sort")?.addEventListener("change", (e) => {
    state.filters.sort = e.target.value;
    filterCards();
  });
  container.querySelector("#filter-search")?.addEventListener("input", (e) => {
    state.filters.search = e.target.value;
    filterCards();
  });
  container.querySelector("#filter-hide-solved")?.addEventListener("change", (e) => {
    state.filters.hideSolved = e.target.checked;
    filterCards();
  });

  results.addEventListener("click", (event) => {
    const card = event.target.closest("[data-open-challenge]");
    if (card) openChallengeModal(Number(card.dataset.openChallenge));
  });
}

async function openChallengeModal(challengeId) {
  const hash = window.location.hash;
  let detail;
  try {
    detail = await getChallengeDetailCached(challengeId);
  } catch (error) {
    showToast(apiErrorMessage(error, translate("Could not load challenge")), "error");
    return;
  }
  if (window.location.hash !== hash) return;

  const eventObj = state.events.find((e) => e.id === detail.event_id);
  const activeTeam = getActiveTeam();
  const registered = activeTeam ? isTeamRegisteredForEvent(activeTeam.id, detail.event_id) : false;
  const solved = isChallengeSolvedByActiveTeam(detail.id);
  const challengeSolves = state.solves.filter((s) => s.challenge_id === detail.id);
  const hints = detail.hints || [];
  const files = detail.files || [];
  const hasLegacyAttachment =
    Boolean(detail.attachment_url) && !files.some((f) => f.download_url === detail.attachment_url);
  const totalFiles = files.length + (hasLegacyAttachment ? 1 : 0);
  const isEventLive = eventObj?.status === "live";

  const canSubmit =
    Boolean(state.account) &&
    Boolean(activeTeam) &&
    registered &&
    !solved &&
    isEventLive &&
    detail.status === "published";

  const navIds =
    state.lastVisibleChallengeIds?.includes(detail.id)
      ? state.lastVisibleChallengeIds
      : state.challenges
          .filter((c) => c.event_id === detail.event_id && (isAdmin() || c.status === "published"))
          .map((c) => c.id);
  const navIdx = navIds.indexOf(detail.id);
  const prevId = navIdx > 0 ? navIds[navIdx - 1] : null;
  const nextId = navIdx >= 0 && navIdx < navIds.length - 1 ? navIds[navIdx + 1] : null;
  if (nextId) prefetchChallengeDetail(nextId);

  activeChallengeModalId = detail.id;
  if (state.view === "challenges") syncCurrentHash({ replace: true });

  openModal(
    translate("TARGET // {title} ({points} PTS)", { title: detail.title, points: detail.points }),
    `
      ${
        navIds.length > 1
          ? `<div class="modal-nav-bar">
              <button type="button" class="btn btn-sm" id="btn-modal-prev-ch" ${prevId ? "" : "disabled"}>${translate("← Prev Target")}</button>
              <span class="mono small text-muted">${translate("TARGET {value} / {value2} · ←/→ KEYS", { value: navIdx + 1, value2: navIds.length })}</span>
              <button type="button" class="btn btn-sm" id="btn-modal-next-ch" ${nextId ? "" : "disabled"}>${translate("Next Target →")}</button>
            </div>`
          : ""
      }

      ${
        solved
          ? `<div class="capture-banner">${translate("✓ TARGET CAPTURED{value} · +{points} PTS VERIFIED", { value: activeTeam ? translate(" BY SQUAD [{tag}]", { tag: escapeHtml(activeTeam.tag) }) : "", points: detail.points })}</div>`
          : ""
      }

      <div class="card-meta">
        <span class="badge badge-category">${escapeHtml(enumLabel("category", detail.category))}</span>
        <span class="badge badge-${escapeHtml(detail.difficulty)}">${escapeHtml(
      enumLabel("difficulty", detail.difficulty)
    )}</span>
        <span class="badge badge-${escapeHtml(detail.status)}">${escapeHtml(enumLabel("status", detail.status))}</span>
        ${solved ? `<span class="badge badge-solved">${translate("CAPTURED")}</span>` : ""}
        <span>${translate("AUTHOR: {authorhandle}", { authorhandle: escapeHtml(detail.author_handle) })}</span>
        <span>&middot;</span>
        <span>${translate("{value} SOLVES", { value: detail.solve_count ?? 0 })}</span>
      </div>

      <div class="prompt-box">${renderRichPrompt(detail.prompt)}</div>

      ${
        detail.connection_info
          ? `<div class="code-box">
              <span>&gt; ${escapeHtml(detail.connection_info)}</span>
              <button class="btn btn-sm" id="btn-copy-conn" type="button">${translate("Copy")}</button>
            </div>`
          : ""
      }

      ${
        totalFiles > 0 || isAdmin()
          ? `<div class="form-grid">
              <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
                <div class="micro-label" style="margin:0;">${translate("MISSION ARTIFACTS & FILES ({totalFiles})", { totalFiles: totalFiles })}</div>
                ${
                  isAdmin()
                    ? `<button class="btn btn-sm" id="btn-modal-manage-files" type="button">${translate("Manage Files")}</button>`
                    : ""
                }
              </div>
              ${
                totalFiles === 0
                  ? `<div class="small text-muted mono">${translate("No files attached to this target yet.")}</div>`
                  : `<div class="file-list">
                      ${files
                        .map((f) => {
                          const kind = fileKindBadge(f.file_name, f.content_type);
                          const canTextPreview = isPreviewableTextFile(
                            f.file_name,
                            f.content_type,
                            f.size_bytes
                          );
                          const canImgPreview = isImageFile(f.file_name, f.content_type);
                          return `
                            <div class="file-item" data-file-card="${f.id}">
                              <div class="file-item-top">
                                <div class="file-item-title">
                                  <span class="badge badge-file">${escapeHtml(kind)}</span>
                                  <span class="file-name">${escapeHtml(f.file_name)}</span>
                                  <span class="mono small text-muted">${escapeHtml(formatBytes(f.size_bytes))}</span>
                                </div>
                                <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                                  ${
                                    canTextPreview
                                      ? `<button type="button" class="btn btn-sm" data-preview-text="${escapeHtml(
                                          f.download_url
                                        )}" data-preview-target="file-preview-${f.id}">${translate("Preview")}</button>`
                                      : ""
                                  }
                                  ${
                                    canImgPreview
                                      ? `<button type="button" class="btn btn-sm" data-preview-img="${escapeHtml(
                                          f.download_url
                                        )}" data-preview-target="file-preview-${f.id}">${translate("View Image")}</button>`
                                      : ""
                                  }
                                  ${
                                    f.sha256
                                      ? `<button type="button" class="btn btn-sm" data-copy-hash="${escapeHtml(
                                          f.sha256
                                        )}">SHA-256</button>`
                                      : ""
                                  }
                                  <a class="btn btn-sm btn-primary" href="${escapeHtml(
                                    f.download_url
                                  )}" download="${escapeHtml(f.file_name)}" target="_blank" rel="noreferrer">${translate("Download &darr;")}</a>
                                </div>
                              </div>
                              ${
                                f.description
                                  ? `<div class="small text-secondary">${escapeHtml(f.description)}</div>`
                                  : ""
                              }
                              ${
                                f.sha256
                                  ? `<div class="file-hash">${translate("sha256: {sha256}", { sha256: escapeHtml(f.sha256) })}</div>`
                                  : ""
                              }
                              <div id="file-preview-${f.id}" class="is-hidden"></div>
                            </div>
                          `;
                        })
                        .join("")}
                      ${
                        hasLegacyAttachment
                          ? `<div class="file-item">
                              <div class="file-item-top">
                                <div class="file-item-title">
                                  <span class="badge badge-file">${translate("LINK")}</span>
                                  <span class="file-name">${escapeHtml(detail.attachment_url)}</span>
                                </div>
                                <a class="btn btn-sm btn-primary" href="${escapeHtml(
                                  detail.attachment_url
                                )}" target="_blank" rel="noreferrer">${translate("Open →")}</a>
                              </div>
                            </div>`
                          : ""
                      }
                    </div>`
              }
            </div>`
          : ""
      }

      ${
        hints.length > 0
          ? `<div class="form-grid">
              <div class="micro-label">${translate("INTEL HINTS ({value})", { value: hints.length })}</div>
              ${hints
                .map(
                  (h, idx) => `
                    <details class="hint-box">
                      <summary>${translate("HINT 0{value} // {title}", { value: idx + 1, title: escapeHtml(h.title) })}</summary>
                      <p class="small text-secondary" style="margin:0.5rem 0 0; white-space: pre-wrap;">${renderInlineCode(
                        h.body
                      )}</p>
                    </details>
                  `
                )
                .join("")}
            </div>`
          : ""
      }

      <hr class="divider" />

      <div class="checklist-strip">
        <span class="check-pill ${state.account ? "is-ok" : "is-missing"}">
          ${translate("{value} OPERATOR", { value: state.account ? "&#10003;" : "!" })}
        </span>
        <span class="check-pill ${activeTeam ? "is-ok" : "is-missing"}">
          ${translate("{value} SQUAD {value2}", { value: activeTeam ? "&#10003;" : "!", value2: activeTeam ? `[${escapeHtml(activeTeam.tag)}]` : "" })}
        </span>
        <span class="check-pill ${registered ? "is-ok" : "is-missing"}">
          ${translate("{value} REGISTERED", { value: registered ? "&#10003;" : "!" })}
        </span>
        <span class="check-pill ${isEventLive ? "is-ok" : "is-missing"}">
          ${translate("{value} OP {value2}", { value: isEventLive ? "&#10003;" : "!", value2: escapeHtml(eventObj ? enumLabel("status", eventObj.status) : translate("Unknown")) })}
        </span>
      </div>

      ${
        canSubmit
          ? `<form id="flag-submit-form" class="form-grid">
              <div class="form-row-2">
                <div class="field-group">
                  <label for="flag-input">${translate("> Flag Payload")}</label>
                  <input id="flag-input" type="text" required placeholder="FLAG{...}" class="mono" autocomplete="off" />
                </div>
                <div class="field-group">
                  <label for="solver-handle-input">${translate("Operator Callsign")}</label>
                  <input id="solver-handle-input" type="text" required minlength="2" maxlength="48" value="${escapeHtml(
                    defaultHandle()
                  )}" />
                </div>
              </div>
              <div class="card-actions">
                <button type="submit" class="btn btn-primary">${translate("Verify & Submit Flag [{value}]", { value: escapeHtml(
                  activeTeam.tag
                ) })}</button>
              </div>
            </form>`
          : `<div class="console-box">
              <div>
                ${
                  solved
                    ? `<span class="console-line-ok">${translate("[+] target already captured by squad [{value}]", { value: escapeHtml(
                        activeTeam?.tag || ""
                      ) })}</span>`
                    : !state.account
                      ? `<span class="console-line-amber">${translate("[!] authentication required to submit flags")}</span>`
                      : !activeTeam
                        ? `<span class="console-line-amber">${translate("[!] join or create a squad in NETWORK tab first")}</span>`
                        : !registered
                          ? `<span class="console-line-amber">${translate("[!] squad [{value}] is not registered for \"{value2}\"", { value: escapeHtml(
                              activeTeam.tag
                            ), value2: escapeHtml(eventObj?.title || "event") })}</span>`
                          : `<span class="console-line-amber">${translate("[!] submissions locked unless event is LIVE and challenge is PUBLISHED")}</span>`
                }
              </div>
              <div class="card-actions" style="margin-top:0.65rem;">
                ${
                  !state.account
                    ? `<button class="btn btn-sm btn-primary" id="btn-modal-auth" type="button">${translate("Authenticate / Register")}</button>`
                    : ""
                }
                ${
                  state.account && !activeTeam
                    ? `<button class="btn btn-sm btn-primary" id="btn-modal-teams" type="button">${translate("Open Network / Teams")}</button>`
                    : ""
                }
                ${
                  activeTeam && !registered && eventObj && ["upcoming", "live"].includes(eventObj.status)
                    ? `<button class="btn btn-sm btn-success" id="btn-modal-register-event" type="button">
                        ${translate("Register [{tag}] Now", { tag: escapeHtml(activeTeam.tag) })}
                      </button>`
                    : ""
                }
              </div>
            </div>`
      }

      ${
        challengeSolves.length > 0
          ? `<div>
              <div class="micro-label">${translate("VERIFIED CAPTURES ({value})", { value: challengeSolves.length })}</div>
              <div class="card-meta" style="margin-top:0.4rem;">
                ${challengeSolves
                  .slice(0, 14)
                  .map((s, idx) => {
                    const team = state.teams.find((t) => t.id === s.team_id);
                    const label = team ? `[${team.tag}] ${team.name}` : translate("Team #{id}", { id: String(s.team_id) });
                    return `<span class="badge ${idx === 0 ? "badge-danger" : "badge-muted"}">
                      ${idx === 0 ? translate("FIRST BLOOD ") : ""}${escapeHtml(label)} (${escapeHtml(
                      s.solver_handle
                    )})
                    </span>`;
                  })
                  .join("")}
              </div>
            </div>`
          : ""
      }
    `,
    (body) => {
      body.querySelector("#btn-modal-prev-ch")?.addEventListener("click", () => {
        if (prevId) openChallengeModal(prevId);
      });
      body.querySelector("#btn-modal-next-ch")?.addEventListener("click", () => {
        if (nextId) openChallengeModal(nextId);
      });
      body.querySelector("#btn-copy-conn")?.addEventListener("click", () => {
        copyText(detail.connection_info, translate("Command copied to clipboard."));
      });
      body.querySelector("#btn-modal-manage-files")?.addEventListener("click", () => {
        openManageFilesModal(detail.id);
      });
      body.querySelectorAll("[data-copy-hash]").forEach((btn) => {
        btn.addEventListener("click", () => copyText(btn.dataset.copyHash, translate("SHA-256 copied.")));
      });
      body.querySelectorAll("[data-preview-text]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const target = body.querySelector(`#${btn.dataset.previewTarget}`);
          if (!target) return;
          if (!target.classList.contains("is-hidden")) {
            target.classList.add("is-hidden");
            btn.textContent = translate("Preview");
            return;
          }
          try {
            const res = await fetch(btn.dataset.previewText);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const text = await res.text();
            target.innerHTML = `<pre class="file-preview-box">${escapeHtml(text.slice(0, 32_768))}</pre>`;
            target.classList.remove("is-hidden");
            btn.textContent = translate("Hide");
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Could not preview file")), "error");
          }
        });
      });
      body.querySelectorAll("[data-preview-img]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = body.querySelector(`#${btn.dataset.previewTarget}`);
          if (!target) return;
          if (!target.classList.contains("is-hidden")) {
            target.classList.add("is-hidden");
            btn.textContent = translate("View Image");
            return;
          }
          target.innerHTML = `<img class="file-preview-img" src="${escapeHtml(
            btn.dataset.previewImg
          )}" alt="${escapeHtml(translate("Challenge artifact preview"))}" />`;
          target.classList.remove("is-hidden");
          btn.textContent = translate("Hide");
        });
      });
      body.querySelector("#btn-modal-auth")?.addEventListener("click", () => openAuthModal("register"));
      body.querySelector("#btn-modal-teams")?.addEventListener("click", () => {
        closeModal();
        setView("teams");
      });
      body.querySelector("#btn-modal-register-event")?.addEventListener("click", async () => {
        await registerActiveTeamForEvent(detail.event_id);
        await openChallengeModal(detail.id);
      });
      body.querySelector("#flag-submit-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const submitBtn = e.target.querySelector('button[type="submit"]');
        const submittedFlag = body.querySelector("#flag-input").value.trim();
        const solverHandle = body.querySelector("#solver-handle-input").value.trim();
        state.playerHandle = solverHandle;
        localStorage.setItem(STORAGE_HANDLE_KEY, solverHandle);
        await withButtonBusy(submitBtn, translate("Verifying…"), async () => {
          try {
            await createSolve(client, {
              body: {
                event_id: detail.event_id,
                challenge_id: detail.id,
                team_id: activeTeam.id,
                user_id: currentUserId(),
                solver_handle: solverHandle,
                awarded_points: detail.points,
                submitted_flag: submittedFlag,
              },
            });
            bgEngine?.pulse(1.0);
            showToast(translate("[+] Flag accepted! +{points} PTS awarded to [{tag}]", { points: detail.points, tag: activeTeam.tag }), "success");
            await refreshAllData();
            await openChallengeModal(detail.id);
          } catch (error) {
            if (error instanceof ApiError && error.status === 403) {
              showToast(translate("[!] Flag rejected by server policy verification."), "error");
            } else if (
              error instanceof ApiError &&
              (error.status === 409 ||
                String(error.message || "").toLowerCase().includes("unique constraint"))
            ) {
              showToast(translate("Squad has already captured this target."), "info");
            } else {
              showToast(apiErrorMessage(error, translate("Flag submission failed")), "error");
            }
          }
        });
      });
    },
    {
      onClose: () => {
        activeChallengeModalId = null;
        if (state.view === "challenges" && parseHashRoute()?.targetId === detail.id) {
          syncCurrentHash({ replace: true });
        }
      },
    }
  );
}

/* ───────────────────────────── Analysis / Scoreboard View ──────────────────────────── */

function renderScoreboardView() {
  const container = document.getElementById("view-scoreboard");
  const filterEventId =
    state.filters.scoreboardEventId === "all" ? null : Number(state.filters.scoreboardEventId);

  const filteredSolves = filterEventId
    ? state.solves.filter((s) => s.event_id === filterEventId)
    : state.solves;

  const scopeChallenges = state.challenges.filter(
    (c) => c.status === "published" && (!filterEventId || c.event_id === filterEventId)
  );
  const maxScopePoints = scopeChallenges.reduce((sum, c) => sum + Number(c.points || 0), 0);

  const firstBloodByChallenge = new Map();
  for (const s of state.solves) {
    if (!firstBloodByChallenge.has(s.challenge_id)) {
      firstBloodByChallenge.set(s.challenge_id, s.id);
    }
  }

  const registeredTeamIds = filterEventId
    ? new Set(state.registrations.filter((r) => r.event_id === filterEventId).map((r) => r.team_id))
    : null;

  const standingsMap = new Map();
  for (const team of state.teams) {
    if (registeredTeamIds && !registeredTeamIds.has(team.id)) continue;
    standingsMap.set(team.id, {
      team,
      points: 0,
      solves: 0,
      firstBloods: 0,
      lastSolveAt: null,
    });
  }

  for (const solve of filteredSolves) {
    let row = standingsMap.get(solve.team_id);
    if (!row) {
      const team = state.teams.find((t) => t.id === solve.team_id) || {
        id: solve.team_id,
        name: translate("Team #{id}", { id: String(solve.team_id) }),
        tag: translate("TEAM"),
        affiliation: "",
        member_count: 0,
      };
      row = { team, points: 0, solves: 0, firstBloods: 0, lastSolveAt: null };
      standingsMap.set(solve.team_id, row);
    }
    row.points += Number(solve.awarded_points || 0);
    row.solves += 1;
    if (firstBloodByChallenge.get(solve.challenge_id) === solve.id) {
      row.firstBloods += 1;
    }
    if (!row.lastSolveAt || String(solve.created_at) > String(row.lastSolveAt)) {
      row.lastSolveAt = solve.created_at;
    }
  }

  const standings = Array.from(standingsMap.values()).sort((a, b) => {
    if (b.points !== a.points) return b.points - a.points;
    if (b.solves !== a.solves) return b.solves - a.solves;
    if (a.lastSolveAt && b.lastSolveAt && a.lastSolveAt !== b.lastSolveAt) {
      return String(a.lastSolveAt).localeCompare(String(b.lastSolveAt));
    }
    return a.team.name.localeCompare(b.team.name);
  });

  const top3 = standings.slice(0, 3);
  const topScore = standings[0]?.points ?? 0;
  const completionRatio = maxScopePoints ? Math.min(1, topScore / maxScopePoints) : 0;
  const recentSolves = [...filteredSolves].reverse().slice(0, 20);

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">${translate("SCOREBOARD ANALYSIS")}</h1>
        <div class="view-subtitle">${translate("RANKINGS · POINT DISTRIBUTION · FIRST BLOOD STREAM")}</div>
      </div>
      <div class="filters-bar" style="margin:0;">
        <select id="scoreboard-event-select" aria-label="${escapeHtml(translate("Scoreboard event filter"))}">
          <option value="all" ${filterEventId === null ? "selected" : ""}>${translate("ALL OPERATIONS (GLOBAL)")}</option>
          ${state.events
            .map(
              (ev) =>
                `<option value="${ev.id}" ${filterEventId === ev.id ? "selected" : ""}>${escapeHtml(
                  ev.title
                )}</option>`
            )
            .join("")}
        </select>
        <button class="btn btn-sm" id="btn-export-ctftime" ${standings.length === 0 ? "disabled" : ""}>CTFtime JSON</button>
        <button class="btn btn-sm" id="btn-export-csv" ${standings.length === 0 ? "disabled" : ""}>${translate("Export CSV")}</button>
        <button class="btn btn-sm" id="btn-refresh-scoreboard">${translate("Refresh")}</button>
      </div>
    </div>

    <div class="split-with-rail">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.5rem;">${translate("SQUAD SCORE PROGRESSION OVER TIME (TOP 5)")}</div>
        ${renderScoreProgressionChart({
          solves: filteredSolves,
          teams: state.teams,
          maxPoints: maxScopePoints,
        })}
      </div>

      <aside class="rail-panel">
        <div class="rail-metric">
          <div class="micro-label">${translate("LEADER COMPLETION RATIO")}</div>
          <div class="rail-metric-val">${formatNumber(completionRatio, { style: "percent", maximumFractionDigits: 1 })}</div>
          <div class="progress-track" style="margin-top:0.45rem;">
            <div class="progress-fill" style="width:${Math.min(100, Math.round(completionRatio * 100))}%"></div>
          </div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("ARENA POINT POOL")}</div>
          <div class="rail-metric-val">${translate("{maxScopePoints} PTS", { maxScopePoints: maxScopePoints })}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("VERIFIED CAPTURES")}</div>
          <div class="rail-metric-val">${filteredSolves.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("RANKED SQUADS")}</div>
          <div class="rail-metric-val">${standings.length}</div>
        </div>
      </aside>
    </div>

    <div class="grid-2" style="margin-bottom:1.5rem;">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">${translate("DOMAIN POINT POOL VS. CAPTURED POINTS")}</div>
        ${renderDomainPerformanceChart({
          challenges: scopeChallenges,
          solves: filteredSolves,
          categories: CATEGORIES,
        })}
      </div>

      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">${translate("TARGET SOLVE DISTRIBUTION ({value} PUBLISHED)", { value: scopeChallenges.length })}</div>
        ${renderChallengeSolveRateChart({
          challenges: scopeChallenges,
          solves: filteredSolves,
          teams: state.teams,
          registeredCount: registeredTeamIds ? registeredTeamIds.size : state.teams.length,
        })}
      </div>
    </div>

    ${
      top3.length > 0
        ? `<div class="podium-grid">
            ${top3
              .map((entry, idx) => {
                const rank = idx + 1;
                const pct = maxScopePoints ? Math.min(100, Math.round((entry.points / maxScopePoints) * 100)) : 0;
                return `
                  <div class="podium-card rank-${rank}">
                    <div class="card-top">
                      <span class="badge ${rank === 1 ? "badge-upcoming" : "badge-muted"}">${translate("RANK #0{rank}", { rank: rank })}</span>
                      <span class="points-tag">${translate("{points} PTS", { points: entry.points })}</span>
                    </div>
                    <h3 class="card-title">[${escapeHtml(entry.team.tag)}] ${escapeHtml(entry.team.name)}</h3>
                    <div class="small text-muted">${escapeHtml(entry.team.affiliation || translate("Independent"))}</div>
                    <div class="card-meta">
                      <span>${translate("{solves} SOLVES", { solves: entry.solves })}</span>
                      <span>&middot;</span>
                      <span>${translate("{firstBloods} FIRST BLOODS", { firstBloods: entry.firstBloods })}</span>
                    </div>
                    <div class="progress-track" style="margin-top:0.35rem;">
                      <div class="progress-fill" style="width:${pct}%"></div>
                    </div>
                  </div>
                `;
              })
              .join("")}
          </div>`
        : ""
    }

    <div class="section-header">
      <h2>${translate("SQUAD LEADERBOARD")}</h2>
    </div>
    ${
      standings.length === 0
        ? `<div class="empty-state" style="margin-bottom:1.5rem;">
            <p class="mono">${translate("NO SQUADS RANKED FOR THIS SCOPE")}</p>
            <p class="small">${translate("Create a squad in the NETWORK tab and register for an operation.")}</p>
          </div>`
        : `<div class="table-wrap" style="margin-bottom: 1.75rem;">
            <table>
              <thead>
                <tr>
                  <th>${translate("Rank")}</th>
                  <th>${translate("Squad")}</th>
                  <th>${translate("Affiliation")}</th>
                  <th>${translate("Members")}</th>
                  <th>${translate("Solves")}</th>
                  <th>${translate("First Bloods")}</th>
                  <th>${translate("Points")}</th>
                  <th>${translate("Last Capture")}</th>
                </tr>
              </thead>
              <tbody>
                ${standings
                  .map((entry, idx) => {
                    const rank = idx + 1;
                    const rankStr = String(rank).padStart(2, "0");
                    return `
                      <tr class="is-clickable" data-open-dossier="${entry.team.id}" title="${escapeHtml(translate("Click to inspect squad dossier"))}">
                        <td class="rank-cell"><span class="badge ${
                          rank <= 3 ? "badge-upcoming" : "badge-muted"
                        }">#${rankStr}</span></td>
                        <td><strong>[${escapeHtml(entry.team.tag)}] ${escapeHtml(entry.team.name)}</strong></td>
                        <td class="text-muted">${escapeHtml(entry.team.affiliation || "—")}</td>
                        <td class="mono">${entry.team.member_count ?? 0}</td>
                        <td class="mono">${entry.solves}</td>
                        <td class="mono">${entry.firstBloods}</td>
                        <td class="points-tag">${formatNumber(entry.points)}</td>
                        <td class="mono small text-muted">${formatDate(entry.lastSolveAt)}</td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
    }

    <div class="section-header">
      <h2>${translate("CAPTURE TELEMETRY STREAM")}</h2>
    </div>
    ${
      recentSolves.length === 0
        ? `<div class="empty-state">${translate("No flag captures logged yet.")}</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${translate("Solve type")}</th>
                  <th>${translate("Target")}</th>
                  <th>${translate("Squad")}</th>
                  <th>${translate("Operator")}</th>
                  <th>${translate("Points")}</th>
                  <th>${translate("Time")}</th>
                </tr>
              </thead>
              <tbody>
                ${recentSolves
                  .map((solve) => {
                    const team = state.teams.find((t) => t.id === solve.team_id);
                    const ch = state.challenges.find((c) => c.id === solve.challenge_id);
                    const isFirstBlood = firstBloodByChallenge.get(solve.challenge_id) === solve.id;
                    return `
                      <tr>
                        <td><span class="badge ${isFirstBlood ? "badge-danger" : "badge-live"}">${
                      isFirstBlood ? translate("FIRST BLOOD") : translate("VERIFIED")
                    }</span></td>
                        <td>${escapeHtml(ch?.title || translate("Challenge #{id}", { id: String(solve.challenge_id) }))}</td>
                        <td><strong>${
                          team ? `[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}` : `#${solve.team_id}`
                        }</strong></td>
                        <td class="mono">${escapeHtml(solve.solver_handle)}</td>
                        <td class="points-tag">+${formatNumber(solve.awarded_points)}</td>
                        <td class="mono small text-muted">${formatDate(solve.created_at)}</td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
    }
  `;

  const scopeLabel =
    filterEventId === null
      ? "global"
      : state.events.find((e) => e.id === filterEventId)?.slug || `event-${filterEventId}`;

  container.querySelector("#scoreboard-event-select")?.addEventListener("change", (e) => {
    state.filters.scoreboardEventId = e.target.value;
    syncCurrentHash({ replace: true });
    renderScoreboardView();
  });
  container.querySelector("#btn-export-ctftime")?.addEventListener("click", () => {
    exportCtftimeJson(standings, scopeLabel);
    showToast(translate("CTFtime standings JSON exported."), "success");
  });
  container.querySelector("#btn-export-csv")?.addEventListener("click", () => {
    exportScoreboardCsv(standings, scopeLabel);
    showToast(translate("Scoreboard CSV exported."), "success");
  });
  container.querySelector("#btn-refresh-scoreboard")?.addEventListener("click", () => refreshAllData());
  container.querySelectorAll("[data-open-dossier]").forEach((row) => {
    row.addEventListener("click", () => openSquadDossierModal(Number(row.dataset.openDossier)));
  });
  container.querySelectorAll("[data-drill-challenge]").forEach((row) => {
    row.addEventListener("click", () => openChallengeModal(Number(row.dataset.drillChallenge)));
  });
}

/* ─────────────────────────────── Network / Teams View ─────────────────────────────── */

function renderTeamsView() {
  const container = document.getElementById("view-teams");
  const myTeams = getMyTeams();
  const uid = currentUserId();

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">${translate("SQUAD NETWORK TOPOLOGY")}</h1>
        <div class="view-subtitle">${translate("REAL-TIME ROSTER · PRIVATE INVITE CHANNELS · EVENT LINKS")}</div>
      </div>
      <button class="btn btn-sm" id="btn-refresh-teams">${translate("Refresh")}</button>
    </div>

    <div class="split-with-rail">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">${translate("LIVE OPERATION-TO-SQUAD REGISTRATION TOPOLOGY")}</div>
        ${renderLiveNetworkGraph({
          teams: state.teams,
          events: state.events,
          registrations: state.registrations,
          solves: state.solves,
        })}
      </div>

      <aside class="rail-panel">
        <div class="rail-metric">
          <div class="micro-label">${translate("ACTIVE SQUADS")}</div>
          <div class="rail-metric-val">${state.teams.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("ROSTER OPERATORS")}</div>
          <div class="rail-metric-val">${state.teamMembers.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("EVENT LINKS")}</div>
          <div class="rail-metric-val">${state.registrations.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">${translate("TOTAL CAPTURES")}</div>
          <div class="rail-metric-val">${state.solves.length}</div>
        </div>
      </aside>
    </div>

    ${
      state.teams.length > 0
        ? `<div class="viz-panel hud-panel" style="margin-bottom:1.5rem;">
            <div class="micro-label" style="margin-bottom:0.65rem;">${translate("SQUAD PERFORMANCE & ROSTER TELEMETRY")}</div>
            ${renderSquadMetricsChart({
              teams: state.teams,
              solves: state.solves,
              registrations: state.registrations,
            })}
          </div>`
        : ""
    }

    ${
      !state.account
        ? `<div class="empty-state" style="margin-bottom:1.5rem;">
            <p class="mono">${translate("OPERATOR AUTHENTICATION REQUIRED TO DEPLOY OR JOIN A SQUAD")}</p>
            <button class="btn btn-primary" id="teams-open-register">${translate("Register / Sign In")}</button>
          </div>`
        : `<div class="grid-2" style="margin-bottom: 1.5rem;">
            <div class="hud-panel">
              <div class="micro-label" style="margin-bottom:0.65rem;">${translate("DEPLOY NEW SQUAD")}</div>
              <form id="create-team-form" class="form-grid">
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-name">${translate("Squad Name")}</label>
                    <input id="team-name" required minlength="2" maxlength="64" placeholder="${escapeHtml(translate("Null Pointer Wizards"))}" />
                  </div>
                  <div class="field-group">
                    <label for="team-tag">${translate("Tag (2–12 chars)")}</label>
                    <input id="team-tag" required minlength="2" maxlength="12" placeholder="${escapeHtml(translate("0xNPW"))}" />
                  </div>
                </div>
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-handle">${translate("Captain Callsign")}</label>
                    <input id="team-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                  <div class="field-group">
                    <label for="team-affiliation">${translate("Affiliation")}</label>
                    <input id="team-affiliation" maxlength="120" placeholder="${escapeHtml(translate("University / Lab"))}" />
                  </div>
                </div>
                <div class="field-group">
                  <label for="team-bio">${translate("Bio")}</label>
                  <input id="team-bio" maxlength="500" placeholder="${escapeHtml(translate("Pwn, crypto, and midnight telemetry"))}" />
                </div>
                <button type="submit" class="btn btn-primary">${translate("Deploy Squad & Issue Invite Key")}</button>
              </form>
            </div>

            <div class="hud-panel">
              <div class="micro-label" style="margin-bottom:0.4rem;">${translate("JOIN VIA PRIVATE INVITE KEY")}</div>
              <p class="small text-muted" style="margin:0 0 0.75rem;">
                ${translate("A private invitation code is required.")}
              </p>
              <form id="join-team-form" class="form-grid">
                <div class="field-group">
                  <label for="join-team-id">${translate("Target Squad")}</label>
                  <select id="join-team-id" required>
                    <option value="">${translate("Select squad...")}</option>
                    ${state.teams
                      .map(
                        (t) =>
                          `<option value="${t.id}">[${escapeHtml(t.tag)}] ${escapeHtml(t.name)} (#${t.id})</option>`
                      )
                      .join("")}
                  </select>
                </div>
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="join-code">${translate("Private Invite Key")}</label>
                    <input id="join-code" required minlength="6" maxlength="64" class="mono" placeholder="FF-XXXX-XXXX-XXXX" />
                  </div>
                  <div class="field-group">
                    <label for="join-handle">${translate("Operator Callsign")}</label>
                    <input id="join-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                </div>
                <button type="submit" class="btn btn-success">${translate("Verify & Join Squad")}</button>
              </form>
            </div>
          </div>`
    }

    ${
      myTeams.length > 0
        ? `
      <div class="section-header">
        <h2>${translate("ASSIGNED SQUADS ({value})", { value: myTeams.length })}</h2>
      </div>
      <div class="grid-cards" style="margin-bottom: 1.5rem;">
        ${myTeams
          .map((team) => {
            const members = state.teamMembers.filter((m) => m.team_id === team.id);
            const invite = state.teamInvites.find((i) => i.team_id === team.id);
            const isCaptain = team.captain_user_id === uid;
            const myMembership = members.find((m) => m.user_id === uid);
            const teamRegs = state.registrations.filter((r) => r.team_id === team.id);
            return `
              <article class="card ${team.id === state.activeTeamId ? "is-selected" : ""}">
                <div class="card-top">
                  <div>
                    <h3 class="card-title">[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}</h3>
                    <div class="card-meta" style="margin-top:0.25rem;">
                      ${isCaptain ? `<span class="badge badge-captain">${translate("CAPTAIN")}</span>` : `<span class="badge badge-info">${translate("MEMBER")}</span>`}
                      <span>${translate("{value} OPS", { value: team.member_count ?? members.length })}</span>
                      <span>&middot;</span>
                      <span>${translate("{value} SOLVES", { value: team.total_solves ?? 0 })}</span>
                    </div>
                  </div>
                  ${
                    team.id === state.activeTeamId
                      ? `<span class="badge badge-solved">${translate("ACTIVE")}</span>`
                      : `<button class="btn btn-sm" data-set-active-team="${team.id}">${translate("Activate")}</button>`
                  }
                </div>

                ${
                  invite
                    ? `<div class="code-box">
                        <span>${translate("KEY:")} <strong>${escapeHtml(invite.code)}</strong></span>
                        <div style="display:flex; gap:0.35rem;">
                          <button class="btn btn-sm" data-copy-invite="${escapeHtml(invite.code)}">${translate("Copy")}</button>
                          ${
                            isCaptain
                              ? `<button class="btn btn-sm" data-rotate-invite="${invite.id}" data-team-id="${team.id}">${translate("Rotate")}</button>`
                              : ""
                          }
                        </div>
                      </div>`
                    : isCaptain
                      ? `<button class="btn btn-sm" data-create-invite="${team.id}">${translate("Issue Invite Key")}</button>`
                      : ""
                }

                <div>
                  <div class="micro-label">${translate("ROSTER")}</div>
                  <div class="card-meta">
                    ${members
                      .map(
                        (m) => `
                          <span class="badge ${m.role === "captain" ? "badge-captain" : "badge-muted"}">
                            ${escapeHtml(m.handle)} (${escapeHtml(enumLabel("role", m.role))})
                          </span>
                        `
                      )
                      .join("")}
                  </div>
                </div>

                <div>
                  <div class="micro-label">${translate("LINKED OPERATIONS")}</div>
                  <div class="card-meta">
                    ${
                      teamRegs.length === 0
                        ? `<span class="small text-muted">${translate("No operations registered")}</span>`
                        : teamRegs
                            .map((r) => {
                              const ev = state.events.find((e) => e.id === r.event_id);
                              return `<span class="badge badge-info">${escapeHtml(
                                ev?.title || translate("Event #{id}", { id: String(r.event_id) })
                              )}</span>`;
                            })
                            .join("")
                    }
                  </div>
                </div>

                <div class="card-actions">
                  ${
                    myMembership && !isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-leave-member="${myMembership.id}">${translate("Leave")}</button>`
                      : ""
                  }
                  ${
                    isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-delete-team="${team.id}">${translate("Disband")}</button>`
                      : ""
                  }
                </div>
              </article>
            `;
          })
          .join("")}
      </div>
    `
        : ""
    }

    <div class="section-header">
      <h2>${translate("ALL TEAMS ({count})", { count: state.teams.length })}</h2>
    </div>
    ${
      state.teams.length === 0
        ? `<div class="empty-state">${translate("No squads deployed yet.")}</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${translate("Squad")}</th>
                  <th>${translate("Affiliation")}</th>
                  <th>${translate("Operators")}</th>
                  <th>${translate("Captures")}</th>
                  <th>${translate("Brief")}</th>
                </tr>
              </thead>
              <tbody>
                ${state.teams
                  .map(
                    (t) => `
                      <tr>
                        <td><strong>[${escapeHtml(t.tag)}] ${escapeHtml(t.name)}</strong></td>
                        <td class="text-muted">${escapeHtml(t.affiliation || "—")}</td>
                        <td class="mono">${t.member_count ?? 0}</td>
                        <td class="mono">${t.total_solves ?? 0}</td>
                        <td class="small text-muted">${escapeHtml(t.bio || "—")}</td>
                      </tr>
                    `
                  )
                  .join("")}
              </tbody>
            </table>
          </div>`
    }
  `;

  container.querySelector("#btn-refresh-teams")?.addEventListener("click", () => refreshAllData());
  container
    .querySelector("#teams-open-register")
    ?.addEventListener("click", () => openAuthModal("register"));

  container.querySelector("#create-team-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = container.querySelector("#team-name").value.trim();
    const tag = container.querySelector("#team-tag").value.trim().toUpperCase();
    const handle = container.querySelector("#team-handle").value.trim();
    const affiliation = container.querySelector("#team-affiliation").value.trim() || null;
    const bio = container.querySelector("#team-bio").value.trim() || null;

    state.playerHandle = handle;
    localStorage.setItem(STORAGE_HANDLE_KEY, handle);

    try {
      await createTeam(client, {
        body: {
          name,
          tag,
          affiliation,
          bio,
          captain_user_id: currentUserId(),
          member_count: 0,
          total_solves: 0,
        },
      });
      const lookup = await listTeam(client, { query: { filter_name: name, limit: 1 } });
      const created = lookup.items?.[0];
      if (created?.id) {
        const inviteCode = randomInviteCode();
        await createTeamInvite(client, {
          body: { team_id: created.id, captain_user_id: currentUserId(), code: inviteCode },
        });
        await createTeamMember(client, {
          body: {
            team_id: created.id,
            user_id: currentUserId(),
            handle,
            role: "captain",
            join_code: inviteCode,
          },
        });
        state.activeTeamId = created.id;
        localStorage.setItem(STORAGE_TEAM_KEY, String(created.id));
        showToast(translate("Squad [{tag}] deployed! Invite key: {inviteCode}", { tag: tag, inviteCode: inviteCode }), "success");
      }
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not create squad")), "error");
    }
  });

  container.querySelector("#join-team-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const teamId = Number(container.querySelector("#join-team-id").value);
    const joinCode = container.querySelector("#join-code").value.trim();
    const handle = container.querySelector("#join-handle").value.trim();

    state.playerHandle = handle;
    localStorage.setItem(STORAGE_HANDLE_KEY, handle);

    try {
      await createTeamMember(client, {
        body: {
          team_id: teamId,
          user_id: currentUserId(),
          handle,
          role: "member",
          join_code: joinCode,
        },
      });
      state.activeTeamId = teamId;
      localStorage.setItem(STORAGE_TEAM_KEY, String(teamId));
      showToast(translate("Squad invite verified. Roster updated."), "success");
      await refreshAllData();
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        showToast(translate("[!] Invalid invite key."), "error");
      } else {
        showToast(apiErrorMessage(error, translate("Could not join squad")), "error");
      }
    }
  });

  container.querySelectorAll("[data-set-active-team]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTeamId = Number(btn.dataset.setActiveTeam);
      localStorage.setItem(STORAGE_TEAM_KEY, String(state.activeTeamId));
      renderChrome();
      renderTeamsView();
      showToast(translate("Active squad switched."), "info");
    });
  });

  container.querySelectorAll("[data-copy-invite]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copyInvite, translate("Invite key copied.")));
  });

  container.querySelectorAll("[data-rotate-invite]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const inviteId = Number(btn.dataset.rotateInvite);
      const teamId = Number(btn.dataset.teamId);
      const nextCode = randomInviteCode();
      try {
        await updateTeamInvite(client, {
          path: { id: inviteId },
          body: { team_id: teamId, captain_user_id: currentUserId(), code: nextCode },
        });
        showToast(translate("Invite key rotated: {nextCode}", { nextCode: nextCode }), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not rotate invite key")), "error");
      }
    });
  });

  container.querySelectorAll("[data-create-invite]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const teamId = Number(btn.dataset.createInvite);
      const nextCode = randomInviteCode();
      try {
        await createTeamInvite(client, {
          body: { team_id: teamId, captain_user_id: currentUserId(), code: nextCode },
        });
        showToast(translate("Invite key issued: {nextCode}", { nextCode: nextCode }), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not issue invite key")), "error");
      }
    });
  });

  container.querySelectorAll("[data-leave-member]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await deleteTeamMember(client, { path: { id: Number(btn.dataset.leaveMember) } });
        showToast(translate("Left squad."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not leave squad")), "error");
      }
    });
  });

  container.querySelectorAll("[data-delete-team]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const teamId = Number(btn.dataset.deleteTeam);
      const ok = await confirmAction({
        title: translate("DISBAND SQUAD"),
        message: translate("Disband this squad and permanently remove its event registrations and solves?"),
        confirmLabel: translate("Disband Squad"),
      });
      if (!ok) return;
      try {
        await deleteTeam(client, { path: { id: teamId } });
        if (state.activeTeamId === teamId) {
          state.activeTeamId = null;
          localStorage.removeItem(STORAGE_TEAM_KEY);
        }
        showToast(translate("Squad disbanded."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not disband squad")), "error");
      }
    });
  });
}

/* ─────────────────────────────── Operator Account View ─────────────────────────────── */

function renderAccountView() {
  const container = document.getElementById("view-account");
  if (!state.account) {
    container.innerHTML = `
      <div class="empty-state">
        <p class="mono">${translate("OPERATOR AUTHENTICATION REQUIRED")}</p>
        <button class="btn btn-primary" id="account-open-login">${translate("Sign In / Register")}</button>
      </div>
    `;
    container.querySelector("#account-open-login")?.addEventListener("click", () => openAuthModal("login"));
    return;
  }

  const acc = state.account;
  const uid = currentUserId();
  const myTeams = getMyTeams();
  const activeTeam = getActiveTeam();
  const mySolves = state.solves.filter((s) => s.user_id === uid);
  const myPoints = mySolves.reduce((sum, s) => sum + Number(s.awarded_points || 0), 0);

  const firstBloodByCh = new Map();
  for (const s of state.solves) {
    if (!firstBloodByCh.has(s.challenge_id)) firstBloodByCh.set(s.challenge_id, s.id);
  }
  const myFirstBloods = mySolves.filter((s) => firstBloodByCh.get(s.challenge_id) === s.id).length;

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">${translate("OPERATOR ACCOUNT // SECURITY & PROFILE")}</h1>
        <div class="view-subtitle">${translate("IDENTITY · CREDENTIAL ROTATION · PERSONAL CAPTURE LEDGER")}</div>
      </div>
      <div class="card-actions" style="margin:0; padding:0;">
        <button class="btn btn-sm" id="btn-account-refresh">${translate("Sync Profile")}</button>
        <button class="btn btn-sm btn-danger" id="btn-account-signout">${translate("Sign Out")}</button>
      </div>
    </div>

    <div class="kpi-grid-4">
      <div class="kpi-card">
        <span class="kpi-label">${translate("OPERATOR ID / ROLE")}</span>
        <span class="kpi-value">#${acc.id}</span>
        <span class="kpi-delta">${escapeHtml(enumLabel("role", acc.role || "user"))}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${translate("VERIFICATION STATUS")}</span>
        <span class="kpi-value">${acc.email_verified ? translate("VERIFIED") : translate("PENDING")}</span>
        <span class="kpi-delta">${acc.email_verified ? translate("EMAIL CONFIRMED") : translate("ACTION RECOMMENDED")}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${translate("ASSIGNED SQUADS")}</span>
        <span class="kpi-value">${myTeams.length}</span>
        <span class="kpi-delta">${activeTeam ? translate("ACTIVE [{tag}]", { tag: escapeHtml(activeTeam.tag) }) : translate("NO SQUAD ACTIVE")}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${translate("PERSONAL CAPTURES")}</span>
        <span class="kpi-value">${mySolves.length}</span>
        <span class="kpi-delta">${translate("{myPoints} PTS · {myFirstBloods} FIRST BLOOD{pluralSuffix}", { myPoints: myPoints, myFirstBloods: myFirstBloods, pluralSuffix: myFirstBloods === 1 ? "" : "S" })}</span>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom:1.5rem;">
      <div class="hud-panel">
        <div class="micro-label" style="margin-bottom:0.75rem;">${translate("OPERATOR IDENTITY & CALLSIGN")}</div>
        <div class="console-box" style="margin-bottom:1rem;">
          <div>&gt; whoami --verbose</div>
          <div>${translate("email:")} <span class="console-line-amber">${escapeHtml(acc.email)}</span></div>
          <div>${translate("roles:")} <span class="console-line-ok">${escapeHtml((acc.roles || [acc.role || "user"]).map((role) => enumLabel("role", role)).join(", "))}</span></div>
          <div>${translate("created: {value}", { value: escapeHtml(formatDate(acc.created_at)) })}</div>
          <div>${translate("verified: {value}", { value: acc.email_verified
              ? `<span class="console-line-ok">${translate("YES ({value})", { value: escapeHtml(formatDate(acc.email_verified_at)) })}</span>`
              : `<span class="console-line-amber">${translate("NO")}</span>` })}</div>
        </div>

        <form id="account-handle-form" class="form-grid" style="margin-bottom:1rem;">
          <div class="field-group">
            <label for="acc-callsign">${translate("Default Operator Callsign (used on flag captures)")}</label>
            <input id="acc-callsign" required minlength="2" maxlength="48" value="${escapeHtml(defaultHandle())}" />
          </div>
          <div class="card-actions">
            <button type="submit" class="btn btn-sm btn-primary">${translate("Save Callsign")}</button>
            <button type="button" class="btn btn-sm" id="btn-account-teams">${translate("Manage Squads →")}</button>
          </div>
        </form>

        ${
          !acc.email_verified
            ? `<hr class="divider" style="margin:0.85rem 0;" />
               <div class="micro-label" style="margin-bottom:0.5rem;">${translate("EMAIL VERIFICATION")}</div>
               <div class="card-actions" style="margin-bottom:0.75rem;">
                 <button type="button" class="btn btn-sm" id="btn-resend-verify">${translate("Resend Verification Email")}</button>
               </div>
               <form id="account-verify-token-form" class="form-grid">
                 <div class="field-group">
                   <label for="acc-verify-token">${translate("Verification Token")}</label>
                   <input id="acc-verify-token" required class="mono" placeholder="${escapeHtml(translate("Paste email verification token"))}" />
                 </div>
                 <button type="submit" class="btn btn-sm btn-success">${translate("Verify Email Address")}</button>
               </form>`
            : ""
        }
      </div>

      <div class="hud-panel">
        <div class="micro-label" style="margin-bottom:0.75rem;">${translate("ROTATE CREDENTIALS // CHANGE PASSWORD")}</div>
        <p class="small text-muted" style="margin:0 0 0.85rem;">
          ${translate("Edit the password for your account.")}
        </p>
        <form id="account-password-form" class="form-grid">
          <div class="field-group">
            <label for="pw-current">${translate("Current Password")}</label>
            <input id="pw-current" type="password" required autocomplete="current-password" />
          </div>
          <div class="field-group">
            <label for="pw-new">${translate("New Password (minimum 8 characters)")}</label>
            <input id="pw-new" type="password" required minlength="8" autocomplete="new-password" />
          </div>
          <div class="field-group">
            <label for="pw-confirm">${translate("Confirm New Password")}</label>
            <input id="pw-confirm" type="password" required minlength="8" autocomplete="new-password" />
          </div>
          <div class="card-actions">
            <button type="submit" class="btn btn-primary">${translate("Update Password")}</button>
          </div>
        </form>
      </div>
    </div>

    <div class="section-header">
      <h2>${translate("PERSONAL CAPTURE LEDGER ({value})", { value: mySolves.length })}</h2>
      <button class="btn btn-sm" id="btn-account-challenges">${translate("Enter Challenge Matrix →")}</button>
    </div>
    ${
      mySolves.length === 0
        ? `<div class="empty-state">${translate("No flags submitted under your operator ID yet.")}</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${translate("Status")}</th>
                  <th>${translate("Target")}</th>
                  <th>${translate("Squad")}</th>
                  <th>${translate("Callsign")}</th>
                  <th>${translate("Points")}</th>
                  <th>${translate("Timestamp")}</th>
                </tr>
              </thead>
              <tbody>
                ${[...mySolves]
                  .reverse()
                  .map((s) => {
                    const ch = state.challenges.find((c) => c.id === s.challenge_id);
                    const team = state.teams.find((t) => t.id === s.team_id);
                    const isFb = firstBloodByCh.get(s.challenge_id) === s.id;
                    return `
                      <tr>
                        <td><span class="badge ${isFb ? "badge-danger" : "badge-live"}">${
                      isFb ? translate("FIRST BLOOD") : translate("VERIFIED")
                    }</span></td>
                        <td><strong>${escapeHtml(ch?.title || translate("Target #{id}", { id: String(s.challenge_id) }))}</strong></td>
                        <td>${team ? `[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}` : `#${s.team_id}`}</td>
                        <td class="mono">${escapeHtml(s.solver_handle)}</td>
                        <td class="points-tag">+${formatNumber(s.awarded_points)}</td>
                        <td class="mono small text-muted">${formatDate(s.created_at)}</td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
    }
  `;

  container.querySelector("#btn-account-refresh")?.addEventListener("click", () => refreshAllData());
  container.querySelector("#btn-account-signout")?.addEventListener("click", handleLogout);
  container.querySelector("#btn-account-teams")?.addEventListener("click", () => setView("teams"));
  container.querySelector("#btn-account-challenges")?.addEventListener("click", () => setView("challenges"));

  container.querySelector("#account-handle-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const nextHandle = container.querySelector("#acc-callsign").value.trim();
    if (nextHandle.length < 2) return;
    state.playerHandle = nextHandle;
    localStorage.setItem(STORAGE_HANDLE_KEY, nextHandle);
    showToast(translate("Operator callsign updated to \"{nextHandle}\".", { nextHandle: nextHandle }), "success");
  });

  container.querySelector("#btn-resend-verify")?.addEventListener("click", async () => {
    try {
      await resendAccountVerificationEmail(client);
      showToast(translate("Verification email dispatched (check server mail delivery/logs)."), "success");
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not resend verification email")), "error");
    }
  });

  container.querySelector("#account-verify-token-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await verifyEmailAddress(client, {
        body: { token: container.querySelector("#acc-verify-token").value.trim() },
      });
      showToast(translate("Email address verified!"), "success");
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Verification token rejected")), "error");
    }
  });

  container.querySelector("#account-password-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const current_password = container.querySelector("#pw-current").value;
    const new_password = container.querySelector("#pw-new").value;
    const confirmPw = container.querySelector("#pw-confirm").value;
    if (new_password !== confirmPw) {
      showToast(translate("New password and confirmation do not match."), "error");
      return;
    }
    try {
      await changeAccountPassword(client, {
        body: { current_password, new_password },
      });
      showToast(translate("Credentials rotated successfully."), "success");
      container.querySelector("#account-password-form").reset();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not update password")), "error");
    }
  });
}

/* ──────────────────────── Anti-Cheat & Integrity Engine ─────────────────────── */

let integrityMemo = null;

function computeIntegrityReport(scopedSolves, scopedRegs) {
  if (
    integrityMemo &&
    integrityMemo.solves === scopedSolves &&
    integrityMemo.regs === scopedRegs &&
    integrityMemo.adminUsers === state.adminUsers &&
    integrityMemo.teams === state.teams &&
    integrityMemo.teamMembers === state.teamMembers &&
    integrityMemo.challenges === state.challenges
  ) {
    return integrityMemo.report;
  }
  const report = runIntegrityReport({
    scopedSolves,
    scopedRegs,
    adminUsers: state.adminUsers,
    teams: state.teams,
    teamMembers: state.teamMembers,
    challenges: state.challenges,
  });
  integrityMemo = {
    solves: scopedSolves,
    regs: scopedRegs,
    adminUsers: state.adminUsers,
    teams: state.teams,
    teamMembers: state.teamMembers,
    challenges: state.challenges,
    report,
  };
  return report;
}

/* ──────────────────────────── Lab Studio / Organizer View ──────────────────────────── */

function renderOrganizerView() {
  const container = document.getElementById("view-organizer");
  if (!isAdmin()) {
    container.innerHTML = `<div class="empty-state">${translate("LAB STUDIO requires an authenticated admin operator.")}</div>`;
    return;
  }

  const previousTabs = container.querySelector(".subtabs");
  const tabsScrollLeft = previousTabs?.scrollLeft ?? 0;
  const focusedTab = previousTabs?.contains(document.activeElement)
    ? document.activeElement.dataset.orgTab
    : null;
  const animateTab = previousTabs && container.dataset.renderedTab !== state.orgTab;
  container.dataset.renderedTab = state.orgTab;

  const adminEventId =
    state.filters.adminEventId === "all" ? null : Number(state.filters.adminEventId);
  const scopedSolvesGlobal = adminEventId
    ? state.solves.filter((s) => s.event_id === adminEventId)
    : state.solves;
  const scopedRegsGlobal = adminEventId
    ? state.registrations.filter((r) => r.event_id === adminEventId)
    : state.registrations;
  const integrity = computeIntegrityReport(scopedSolvesGlobal, scopedRegsGlobal);

  const tabs = [
    { id: "analytics", label: translate("TELEMETRY & ANALYTICS") },
    {
      id: "integrity",
      label: integrity.alerts.length
        ? translate("FAIR PLAY ({count})", { count: integrity.alerts.length })
        : translate("FAIR PLAY"),
    },
    { id: "users", label: state.adminUsers.length ? translate("USERS ({count})", { count: state.adminUsers.length }) : translate("USERS") },
    { id: "squads", label: translate("TEAMS ({count})", { count: state.teams.length }) },
    { id: "overview", label: translate("OPERATIONS ({value})", { value: state.events.length }) },
    { id: "create-event", label: translate("+ NEW EVENT") },
    { id: "create-challenge", label: translate("+ NEW TARGET") },
    { id: "challenges", label: translate("CHALLENGES ({count})", { count: state.challenges.length || state.publishedCount }) },
    { id: "comms", label: translate("COMMS & AUDIT") },
  ];

  let bodyHtml = "";
  if (state.orgTab === "integrity") {
    bodyHtml = `
      <div class="filters-bar" style="justify-content:space-between; margin-bottom:1.1rem;">
        <div style="display:flex; gap:0.65rem; align-items:center; flex-wrap:wrap;">
          <span class="micro-label" style="margin:0;">${translate("DETECTION SCOPE")}</span>
          <select id="admin-analytics-event" aria-label="${escapeHtml(translate("Anti-cheat event scope"))}">
            <option value="all" ${adminEventId === null ? "selected" : ""}>${translate("ALL OPERATIONS (GLOBAL)")}</option>
            ${state.events
              .map(
                (ev) =>
                  `<option value="${ev.id}" ${adminEventId === ev.id ? "selected" : ""}>${escapeHtml(
                    ev.title
                  )} (${escapeHtml(enumLabel("status", ev.status))})</option>`
              )
              .join("")}
          </select>
        </div>
        <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
          <button class="btn btn-sm" id="btn-export-integrity">${translate("Export Audit JSON")}</button>
          <button class="btn btn-sm" id="btn-admin-refresh-analytics">${translate("Re-Scan Telemetry")}</button>
        </div>
      </div>

      <div class="kpi-grid-4">
        <div class="kpi-card">
          <span class="kpi-label">${translate("INTEGRITY INDEX")}</span>
          <span class="kpi-value" style="color:${
            integrity.integrityScore >= 85
              ? "var(--success)"
              : integrity.integrityScore >= 60
                ? "var(--amber-bright)"
                : "var(--danger)"
          };">${integrity.integrityScore}%</span>
          <span class="kpi-delta">${integrity.alerts.length === 0 ? translate("ALL SIGNALS NOMINAL") : translate("{value} SIGNAL(S) FLAGGED", { value: integrity.alerts.length })}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("CRITICAL ALERTS")}</span>
          <span class="kpi-value" style="color:${integrity.criticalCount > 0 ? "var(--danger)" : "var(--text)"};">${integrity.criticalCount}</span>
          <span class="kpi-delta">${translate("COLLUSION / BURST &le;25s")}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("HIGH SEVERITY")}</span>
          <span class="kpi-value" style="color:${integrity.highCount > 0 ? "#fb923c" : "var(--text)"};">${integrity.highCount}</span>
          <span class="kpi-delta">${translate("CORRELATED / UNVERIFIED")}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("MEDIUM ANOMALIES")}</span>
          <span class="kpi-value">${integrity.mediumCount}</span>
          <span class="kpi-delta">${translate("CALLSIGN DRIFT / INSTANT SOLVE")}</span>
        </div>
      </div>

      <div class="viz-panel hud-panel" style="margin-bottom:1.35rem;">
        <div class="micro-label" style="margin-bottom:0.55rem;">${translate("INTER-SOLVE CADENCE & BURST ANOMALY MONITOR (SECONDS BETWEEN CONSECUTIVE SQUAD CAPTURES)")}</div>
        ${renderAntiCheatCadenceChart({
          solves: scopedSolvesGlobal,
          teams: state.teams,
          challenges: state.challenges,
        })}
      </div>

      <div class="section-header">
        <h2>${translate("THREAT INTELLIGENCE // INTEGRITY ALERT FEED ({value})", { value: integrity.alerts.length })}</h2>
      </div>
      ${
        integrity.alerts.length === 0
          ? `<div class="hud-panel" style="text-align:center; padding:1.75rem;">
               <span class="badge badge-clean" style="margin-bottom:0.65rem;">${translate("INTEGRITY VERIFIED // ZERO ANOMALIES")}</span>
               <p class="small text-secondary" style="margin:0.45rem 0 0;">
                 ${translate("Automated heuristics checked {value} capture(s), {value2} squad(s), and {value3} operator(s) for rapid-fire bursts, cross-squad flag sharing, multi-squad collusion, callsign drift, and unverified high-value captures.", { value: scopedSolvesGlobal.length, value2: state.teams.length, value3: state.adminUsers.length })}
               </p>
             </div>`
          : `<div class="table-wrap">
               <table>
                 <thead>
                   <tr>
                     <th>${translate("Severity")}</th>
                     <th>${translate("Signal")}</th>
                     <th>${translate("Subject")}</th>
                     <th>${translate("Telemetry Evidence")}</th>
                     <th>${translate("Time")}</th>
                     <th>${translate("Enforcement")}</th>
                   </tr>
                 </thead>
                 <tbody>
                   ${integrity.alerts
                     .map(
                       (a) => `
                         <tr>
                           <td><span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(
                         enumLabel("severity", a.severity)
                       )}</span></td>
                           <td class="mono small"><strong>${escapeHtml(a.signal)}</strong></td>
                           <td>${escapeHtml(a.subject)}</td>
                           <td class="small text-secondary">${escapeHtml(a.evidence)}</td>
                           <td class="mono small text-muted">${formatDate(a.time)}</td>
                           <td>
                             <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                               ${
                                 a.solveId
                                   ? `<button class="btn btn-sm btn-danger" data-revoke-solve="${a.solveId}">${translate("Revoke Solve")}</button>`
                                   : ""
                               }
                               ${
                                 a.userId
                                   ? `<button class="btn btn-sm" data-jump-user="${a.userId}">${translate("Inspect User")}</button>`
                                   : ""
                               }
                               ${
                                 a.teamId
                                   ? `<button class="btn btn-sm" data-open-dossier="${a.teamId}">${translate("Dossier")}</button>
                                      <button class="btn btn-sm btn-danger" data-admin-disband-team="${a.teamId}">${translate("Disband Squad")}</button>`
                                   : ""
                               }
                             </div>
                           </td>
                         </tr>
                       `
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }
    `;
  } else if (state.orgTab === "users") {
    const teamById = new Map(state.teams.map((t) => [t.id, t]));
    const membershipsByUser = new Map();
    for (const m of state.teamMembers) {
      let arr = membershipsByUser.get(m.user_id);
      if (!arr) {
        arr = [];
        membershipsByUser.set(m.user_id, arr);
      }
      arr.push(m);
    }
    const solveStatsByUser = new Map();
    for (const s of state.solves) {
      let st = solveStatsByUser.get(s.user_id);
      if (!st) {
        st = { count: 0, pts: 0 };
        solveStatsByUser.set(s.user_id, st);
      }
      st.count += 1;
      st.pts += Number(s.awarded_points || 0);
    }

    bodyHtml = `
      <div class="hud-panel" style="margin-bottom:1.35rem;">
        <div class="micro-label" style="margin-bottom:0.7rem;">${translate("PROVISION NEW OPERATOR ACCOUNT")}</div>
        <form id="admin-create-user-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="nu-email">${translate("Email")}</label>
              <input id="nu-email" type="email" required placeholder="${escapeHtml(translate("player@flagforge.local"))}" />
            </div>
            <div class="field-group">
              <label for="nu-password">${translate("Initial Password (min 8 chars)")}</label>
              <input id="nu-password" type="password" required minlength="8" placeholder="${escapeHtml(translate("Temporary password"))}" />
            </div>
            <div class="field-group">
              <label for="nu-role">${translate("Role")}</label>
              <select id="nu-role">
                <option value="user" selected>${translate("USER (PLAYER)")}</option>
                <option value="admin">${translate("ADMIN (ORGANIZER)")}</option>
              </select>
            </div>
            <div class="field-group" style="justify-content:flex-end;">
              <label class="checkbox-pill">
                <input id="nu-verified" type="checkbox" checked /> ${translate("PRE-VERIFY EMAIL")}
              </label>
            </div>
          </div>
          <div>
            <button type="submit" class="btn btn-sm btn-primary">${translate("Create Operator")}</button>
          </div>
        </form>
      </div>

      <div class="filters-bar">
        <input id="admin-user-search" type="search" placeholder="${escapeHtml(translate("SEARCH USERS BY EMAIL OR ID..."))}" value="${escapeHtml(
          state.filters.userSearch
        )}" style="min-width:240px; flex:1;" />
        <select id="admin-user-role-filter" aria-label="${escapeHtml(translate("Filter by role"))}">
          <option value="all" ${state.filters.userRole === "all" ? "selected" : ""}>${translate("ALL ROLES")}</option>
          <option value="admin" ${state.filters.userRole === "admin" ? "selected" : ""}>${translate("ADMINS")}</option>
          <option value="user" ${state.filters.userRole === "user" ? "selected" : ""}>${translate("PLAYERS")}</option>
        </select>
        <select id="admin-user-ver-filter" aria-label="${escapeHtml(translate("Filter by verification"))}">
          <option value="all" ${state.filters.userVerified === "all" ? "selected" : ""}>${translate("ALL STATUS")}</option>
          <option value="verified" ${state.filters.userVerified === "verified" ? "selected" : ""}>${translate("VERIFIED")}</option>
          <option value="unverified" ${state.filters.userVerified === "unverified" ? "selected" : ""}>${translate("UNVERIFIED")}</option>
        </select>
        <button class="btn btn-sm" id="btn-admin-refresh-analytics">${translate("Refresh")}</button>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>${translate("Operator Email")}</th>
              <th>${translate("Role")}</th>
              <th>${translate("Verification")}</th>
              <th>${translate("Squads")}</th>
              <th>${translate("Captures")}</th>
              <th>${translate("Controls")}</th>
            </tr>
          </thead>
          <tbody id="admin-users-tbody">
            <tr id="admin-users-empty" class="is-hidden"><td colspan="7" class="text-muted">${translate("No operator accounts match current filters.")}</td></tr>
            ${state.adminUsers
              .map((u) => {
                const role = (u.role || u.roles?.[0] || "user").toLowerCase();
                const isSelf = u.id === currentUserId();
                const memberships = membershipsByUser.get(u.id) || [];
                const userTeams = memberships.map((m) => teamById.get(m.team_id)).filter(Boolean);
                const solveStat = solveStatsByUser.get(u.id) || { count: 0, pts: 0 };
                return `
                  <tr data-user-row data-user-role="${escapeHtml(role)}" data-user-ver="${
                    u.email_verified ? "verified" : "unverified"
                  }" data-user-search="${escapeHtml(`${u.id} ${u.email} ${role}`.toLowerCase())}">
                    <td class="mono">#${u.id}</td>
                    <td>
                      <strong>${escapeHtml(u.email)}</strong>
                      ${isSelf ? ` <span class="badge badge-info">${translate("YOU")}</span>` : ""}
                      <div class="mono small text-muted">${translate("Joined {createdat}", { createdat: formatDate(u.created_at) })}</div>
                    </td>
                    <td><span class="badge ${role === "admin" ? "badge-admin" : "badge-muted"}">${escapeHtml(
                  enumLabel("role", role)
                )}</span></td>
                    <td><span class="badge ${u.email_verified ? "badge-solved" : "badge-upcoming"}">${
                  u.email_verified ? translate("VERIFIED") : translate("UNVERIFIED")
                }</span></td>
                    <td>
                      ${
                        userTeams.length === 0
                          ? '<span class="small text-muted">—</span>'
                          : userTeams
                              .map((t) => `<span class="badge badge-muted">[${escapeHtml(t.tag)}]</span>`)
                              .join(" ")
                      }
                    </td>
                    <td class="mono small">${translate("{count}S ·", { count: solveStat.count })} <strong style="color:var(--amber-bright);">${translate("{pts}p", { pts: solveStat.pts })}</strong></td>
                    <td>
                      <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                        <button class="btn btn-sm" data-admin-toggle-verify="${u.id}" data-next-verified="${
                  u.email_verified ? "0" : "1"
                }">${u.email_verified ? translate("Unverify") : translate("Verify")}</button>
                        ${
                          !u.email_verified
                            ? `<button class="btn btn-sm" data-admin-resend-verify="${u.id}">${translate("Resend")}</button>`
                            : ""
                        }
                        ${
                          !isSelf
                            ? `<button class="btn btn-sm" data-admin-set-role="${u.id}" data-next-role="${
                                role === "admin" ? "user" : "admin"
                              }">${role === "admin" ? translate("Demote") : translate("Make Admin")}</button>
                               <button class="btn btn-sm btn-danger" data-admin-delete-user="${u.id}" data-user-email="${escapeHtml(
                                u.email
                              )}">${translate("Delete")}</button>`
                            : ""
                        }
                      </div>
                    </td>
                  </tr>
                `;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    `;
  } else if (state.orgTab === "squads") {
    const userById = new Map(state.adminUsers.map((u) => [u.id, u]));
    const eventById = new Map(state.events.map((e) => [e.id, e]));
    const inviteByTeam = new Map(state.teamInvites.map((i) => [i.team_id, i]));
    const membersByTeam = new Map();
    for (const m of state.teamMembers) {
      let arr = membersByTeam.get(m.team_id);
      if (!arr) {
        arr = [];
        membersByTeam.set(m.team_id, arr);
      }
      arr.push(m);
    }
    const regsByTeam = new Map();
    for (const r of state.registrations) {
      let arr = regsByTeam.get(r.team_id);
      if (!arr) {
        arr = [];
        regsByTeam.set(r.team_id, arr);
      }
      arr.push(r);
    }
    const solveStatsByTeam = new Map();
    for (const s of state.solves) {
      let st = solveStatsByTeam.get(s.team_id);
      if (!st) {
        st = { count: 0, pts: 0 };
        solveStatsByTeam.set(s.team_id, st);
      }
      st.count += 1;
      st.pts += Number(s.awarded_points || 0);
    }

    bodyHtml = `
      <div class="filters-bar">
        <input id="admin-squad-search" type="search" placeholder="${escapeHtml(translate("SEARCH SQUADS BY NAME, TAG, OR AFFILIATION..."))}" value="${escapeHtml(
          state.filters.squadSearch
        )}" style="min-width:260px; flex:1;" />
        <button class="btn btn-sm" id="btn-admin-refresh-analytics">${translate("Refresh")}</button>
      </div>

      <div id="admin-squads-empty" class="empty-state is-hidden">${translate("No squads match current search.")}</div>
      <div id="admin-squads-grid" class="grid-cards">
        ${state.teams
          .map((team) => {
            const members = membersByTeam.get(team.id) || [];
            const regs = regsByTeam.get(team.id) || [];
            const solveStat = solveStatsByTeam.get(team.id) || { count: 0, pts: 0 };
            const invite = inviteByTeam.get(team.id);
            const captain = userById.get(team.captain_user_id);
            return `
              <article class="card" data-squad-card data-squad-search="${escapeHtml(
                `${team.name} ${team.tag} ${team.affiliation || ""}`.toLowerCase()
              )}">
                <div class="card-top">
                  <div>
                    <h3 class="card-title">[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}</h3>
                    <div class="card-meta" style="margin-top:0.25rem;">
                      <span>${translate("CAPTAIN: {value}", { value: escapeHtml(captain?.email || translate("User #{id}", { id: String(team.captain_user_id) })) })}</span>
                    </div>
                  </div>
                  <span class="points-tag">${translate("{pts} PTS", { pts: solveStat.pts })}</span>
                </div>

                <div class="card-meta">
                  <span>${translate("{value} OPS", { value: members.length })}</span>
                  <span>&middot;</span>
                  <span>${translate("{count} SOLVES", { count: solveStat.count })}</span>
                  <span>&middot;</span>
                  <span>${translate("{value} EVENT LINK{pluralSuffix}", { value: regs.length, pluralSuffix: regs.length === 1 ? "" : "S" })}</span>
                </div>

                ${
                  invite
                    ? `<div class="code-box">
                        <span>${translate("KEY:")} <strong>${escapeHtml(invite.code)}</strong></span>
                        <div style="display:flex; gap:0.35rem;">
                          <button class="btn btn-sm" data-admin-copy-invite="${escapeHtml(invite.code)}">${translate("Copy")}</button>
                          <button class="btn btn-sm" data-admin-rotate-invite="${invite.id}" data-team-id="${team.id}" data-captain-id="${team.captain_user_id}">${translate("Rotate")}</button>
                        </div>
                      </div>`
                    : ""
                }

                <div>
                  <div class="micro-label">${translate("ROSTER (CLICK × TO REMOVE)")}</div>
                  <div style="display:flex; flex-wrap:wrap; gap:0.38rem;">
                    ${
                      members.length === 0
                        ? `<span class="small text-muted">${translate("No members")}</span>`
                        : members
                            .map((m) => {
                              const mu = userById.get(m.user_id);
                              return `
                                <span class="member-chip" title="${escapeHtml(mu?.email || translate("User #{id}", { id: String(m.user_id) }))}">
                                  ${escapeHtml(m.handle)} (${escapeHtml(enumLabel("role", m.role))})
                                  <button type="button" class="chip-remove" data-admin-kick-member="${m.id}" title="${escapeHtml(translate("Remove from squad"))}">&times;</button>
                                </span>
                              `;
                            })
                            .join("")
                    }
                  </div>
                </div>

                <div>
                  <div class="micro-label">${translate("EVENT REGISTRATIONS (CLICK × TO UNREGISTER)")}</div>
                  <div style="display:flex; flex-wrap:wrap; gap:0.38rem;">
                    ${
                      regs.length === 0
                        ? `<span class="small text-muted">${translate("No active registrations")}</span>`
                        : regs
                            .map((r) => {
                              const ev = eventById.get(r.event_id);
                              return `
                                <span class="member-chip">
                                  ${escapeHtml(ev?.title || translate("Event #{id}", { id: String(r.event_id) }))}
                                  <button type="button" class="chip-remove" data-admin-del-reg="${r.id}" title="${escapeHtml(translate("Remove registration"))}">&times;</button>
                                </span>
                              `;
                            })
                            .join("")
                           }
                         </div>
                       </div>

                        <div class="card-actions">
                          <button class="btn btn-sm" data-open-dossier="${team.id}">${translate("Squad Dossier")}</button>
                          <button class="btn btn-sm btn-danger" data-admin-disband-team="${team.id}">${translate("Disband Squad")}</button>
                        </div>
                      </article>
                    `;
                  })
                  .join("")}
      </div>
    `;
  } else if (state.orgTab === "analytics") {
    const scopeTitle = adminEventId
      ? state.events.find((event) => event.id === adminEventId)?.title || translate("Event #{id}", { id: String(adminEventId) })
      : translate("All events");
    const scopedChallenges = adminEventId
      ? state.challenges.filter((c) => c.event_id === adminEventId)
      : state.challenges;
    const publishedScoped = scopedChallenges.filter((c) => c.status === "published");
    const draftScoped = scopedChallenges.filter((c) => c.status !== "published");
    const scopedSolves = scopedSolvesGlobal;
    const scopedRegs = scopedRegsGlobal;
    const scopedTeamIds = adminEventId
      ? new Set(scopedRegs.map((r) => r.team_id))
      : new Set(state.teams.map((t) => t.id));
    const scopedTeams = state.teams.filter((t) => scopedTeamIds.has(t.id));
    const scopedPointPool = publishedScoped.reduce((sum, c) => sum + Number(c.points || 0), 0);
    const awardedPts = scopedSolves.reduce((sum, s) => sum + Number(s.awarded_points || 0), 0);
    const solvedChallengeIds = new Set(scopedSolves.map((s) => s.challenge_id));
    const uncrackedCount = publishedScoped.filter((c) => !solvedChallengeIds.has(c.id)).length;
    const maxPossibleSolves = Math.max(1, publishedScoped.length * Math.max(1, scopedTeams.length));
    const avgSolveRatePct =
      scopedTeams.length > 0 && publishedScoped.length > 0
        ? Math.min(100, Math.round((scopedSolves.length / maxPossibleSolves) * 100))
        : 0;
    const latestSolve = scopedSolves.length ? scopedSolves[scopedSolves.length - 1] : null;
    const secretChallengeIds = new Set(state.secrets.map((s) => s.challenge_id));
    const missingSecrets = scopedChallenges.filter((c) => !secretChallengeIds.has(c.id)).length;

    bodyHtml = `
      <div class="filters-bar" style="justify-content:space-between; margin-bottom:1.1rem;">
        <div style="display:flex; gap:0.65rem; align-items:center; flex-wrap:wrap;">
          <span class="micro-label" style="margin:0;">${translate("TELEMETRY SCOPE")}</span>
          <select id="admin-analytics-event" aria-label="${escapeHtml(translate("Admin analytics event scope"))}">
            <option value="all" ${adminEventId === null ? "selected" : ""}>${translate("ALL OPERATIONS (GLOBAL)")}</option>
            ${state.events
              .map(
                (ev) =>
                  `<option value="${ev.id}" ${adminEventId === ev.id ? "selected" : ""}>${escapeHtml(
                    ev.title
                  )} (${escapeHtml(enumLabel("status", ev.status))})</option>`
              )
              .join("")}
          </select>
        </div>
        <button class="btn btn-sm" id="btn-admin-refresh-analytics">${translate("Sync Live Telemetry")}</button>
      </div>

      <div class="kpi-grid-4">
        <div class="kpi-card">
          <span class="kpi-label">${translate("TARGETS (PUBLISHED / DRAFT)")}</span>
          <span class="kpi-value">${publishedScoped.length} <span class="small text-muted">/ ${draftScoped.length}</span></span>
          <span class="kpi-delta">${translate("{scopedPointPool} PTS POOL", { scopedPointPool: scopedPointPool })}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("VERIFIED CAPTURES")}</span>
          <span class="kpi-value">${scopedSolves.length}</span>
          <span class="kpi-delta">${translate("{awardedPts} PTS AWARDED · {avgSolveRatePct}% RATE", { awardedPts: awardedPts, avgSolveRatePct: avgSolveRatePct })}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("ACTIVE SQUADS / LINKS")}</span>
          <span class="kpi-value">${scopedTeams.length}</span>
          <span class="kpi-delta">${translate("{value} REG · {value2} OPERATORS", { value: scopedRegs.length, value2: state.teamMembers.length })}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${translate("UNCRACKED TARGETS")}</span>
          <span class="kpi-value">${uncrackedCount}</span>
          <span class="kpi-delta">${
            missingSecrets > 0 ? translate("! {missingSecrets} MISSING SECRET", { missingSecrets: missingSecrets }) : translate("{value} FLAGS ISOLATED", { value: state.secrets.length })
          }</span>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:1.25rem;">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">${translate("CAPTURE VELOCITY & CUMULATIVE TELEMETRY")}</div>
          ${renderSolveVelocityChart({ solves: scopedSolves })}
        </div>

        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">${translate("TOP SQUAD SCORE PROGRESSION")}</div>
          ${renderScoreProgressionChart({
            solves: scopedSolves,
            teams: state.teams,
            maxPoints: scopedPointPool,
          })}
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:1.25rem;">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">${translate("TARGET SOLVE RATE & BOTTLENECK MONITOR ({value})", { value: scopedChallenges.length })}</div>
          ${renderChallengeSolveRateChart({
            challenges: scopedChallenges,
            solves: scopedSolves,
            teams: state.teams,
            registeredCount: scopedTeams.length,
          })}
        </div>

        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">${translate("DOMAIN POINT ALLOCATION VS. CAPTURES")}</div>
          ${renderDomainPerformanceChart({
            challenges: publishedScoped,
            solves: scopedSolves,
            categories: CATEGORIES,
          })}
        </div>
      </div>

      <div class="grid-2">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">${translate("SQUAD PERFORMANCE & ROSTER DENSITY")}</div>
          ${renderSquadMetricsChart({
            teams: scopedTeams,
            solves: scopedSolves,
            registrations: scopedRegs,
          })}
        </div>

        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">${translate("LIVE TELEMETRY CONSOLE")}</div>
          <div class="console-box">
            <div>${translate("> telemetry --scope {value}", { value: escapeHtml(scopeTitle) })}</div>
            <div class="console-line-ok">${translate("[+] runtime: flagforge_ctf (sqlx + declarative policies)")}</div>
            <div class="console-line-ok">${translate("[+] secret vault: {value} flags isolated (admin-only)", { value: state.secrets.length })}</div>
            <div class="console-line-amber">${translate("[+] live events: {value} / {value2} · uncracked targets: {uncrackedCount}", { value: state.events.filter((e) => e.status === "live").length, value2: state.events.length, uncrackedCount: uncrackedCount })}</div>
            <div>${translate("[+] latest capture: {value}", { value: latestSolve
                ? translate("#{id} by {solverhandle} (+{awardedpoints} PTS @ {value})", { id: latestSolve.id, solverhandle: escapeHtml(latestSolve.solver_handle), awardedpoints: latestSolve.awarded_points, value: formatDate(
                    latestSolve.created_at
                  ) })
                : translate("awaiting first verified flag submission") })}</div>
          </div>
          <div class="card-actions" style="margin-top:0.85rem;">
            <button class="btn btn-sm btn-primary" id="btn-seed-demo">${translate("Create Practice Event (6 Challenges)")}</button>
            <button class="btn btn-sm" id="btn-view-secrets">${translate("Inspect Secret Vault ({value})", { value: state.secrets.length })}</button>
          </div>
        </div>
      </div>
    `;
  } else if (state.orgTab === "overview") {
    bodyHtml = `
      <div class="grid-2">
        <div class="hud-panel">
          <div class="card-top" style="margin-bottom:0.75rem;">
            <div class="micro-label" style="margin:0;">${translate("DEPLOYED OPERATIONS")}</div>
            <button type="button" class="btn btn-sm" id="btn-import-event">${translate("Import JSON")}</button>
          </div>
          ${
            state.events.length === 0
              ? `<p class="text-muted small">${translate("No events yet. Use the console to seed the 6-target starter operation.")}</p>`
              : `<div class="form-grid">
                  ${state.events
                    .map(
                      (ev) => `
                        <div class="announcement-item">
                          <div class="card-top">
                            <div>
                              <strong>${escapeHtml(ev.title)}</strong>
                              <div class="card-meta" style="margin-top:0.25rem;">
                                <span class="badge badge-${escapeHtml(ev.status)}">${escapeHtml(enumLabel("status", ev.status))}</span>
                                <span>${translate("{value} CH", { value: ev.published_challenges ?? 0 })}</span>
                                <span>&middot;</span>
                                <span>${translate("{value} SOLVES", { value: ev.total_solves ?? 0 })}</span>
                              </div>
                            </div>
                            <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                              <button class="btn btn-sm" data-ev-edit="${ev.id}">${translate("Edit")}</button>
                              <button type="button" class="btn btn-sm" data-ev-export="${ev.id}"
                                title="${escapeHtml(translate("Download the event, challenge flags, and files"))}">${translate("Export JSON")}</button>
                              ${
                                ev.status !== "live"
                                  ? `<button class="btn btn-sm btn-success" data-ev-live="${ev.id}">${translate("Go Live")}</button>`
                                  : ""
                              }
                              ${
                                ev.status !== "ended"
                                  ? `<button class="btn btn-sm btn-danger" data-ev-end="${ev.id}">${translate("End")}</button>`
                                  : ""
                              }
                            </div>
                          </div>
                        </div>
                      `
                    )
                    .join("")}
                </div>`
          }
        </div>

        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">${translate("LAB CONSOLE")}</div>
          <div class="console-box">
            <div>${translate("> status --engine flagforge_ctf")}</div>
            <div class="console-line-ok">${translate("[+] sqlx runtime: READY")}</div>
            <div class="console-line-ok">${translate("[+] challenge_secret isolation: ENFORCED (ADMIN-ONLY)")}</div>
            <div class="console-line-amber">${translate("[+] tracked secrets: {value} · active events: {value2}", { value: state.secrets.length, value2: state.events.filter((e) => e.status === "live").length })}</div>
            <div>&gt; _</div>
          </div>
          <div class="card-actions" style="margin-top:0.9rem;">
            <button class="btn btn-primary" id="btn-seed-demo">${translate("Create Practice Event (6 Challenges)")}</button>
            <button class="btn" id="btn-view-secrets">${translate("Inspect Secret Flags ({value})", { value: state.secrets.length })}</button>
          </div>
        </div>
      </div>
    `;
  } else if (state.orgTab === "create-event") {
    bodyHtml = `
      <div class="hud-panel" style="max-width:740px;">
        <div class="micro-label" style="margin-bottom:0.75rem;">${translate("AUTHOR NEW CTF EVENT")}</div>
        <form id="org-event-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-title">${translate("Event Title")}</label>
              <input id="ev-title" required minlength="3" maxlength="140" placeholder="${escapeHtml(translate("Winter Cyber Cup 2026"))}" />
            </div>
            <div class="field-group">
              <label for="ev-slug">${translate("Slug")}</label>
              <input id="ev-slug" required minlength="2" maxlength="80" class="mono" placeholder="winter-cyber-cup-2026" />
            </div>
          </div>
          <div class="field-group">
            <label for="ev-summary">${translate("Summary")}</label>
            <input id="ev-summary" required minlength="3" maxlength="280" placeholder="${escapeHtml(translate("48-hour Jeopardy CTF for security squads."))}" />
          </div>
          <div class="field-group">
            <label for="ev-desc">${translate("Directives / Rules")}</label>
            <textarea id="ev-desc" required minlength="3" placeholder="${escapeHtml(translate("Flag format: FLAG{...}."))}"></textarea>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-starts">${translate("Starts At")}</label>
              <input id="ev-starts" required value="2026-12-01 12:00 UTC" />
            </div>
            <div class="field-group">
              <label for="ev-ends">${translate("Ends At")}</label>
              <input id="ev-ends" required value="2026-12-31 23:59 UTC" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-status">${translate("Status")}</label>
              <select id="ev-status">
                ${EVENT_STATUSES.map(
                  (st) => `<option value="${st}" ${st === "live" ? "selected" : ""}>${escapeHtml(enumLabel("status", st))}</option>`
                ).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ev-max-team">${translate("Max Squad Size")}</label>
              <input id="ev-max-team" type="number" min="1" max="32" value="4" required />
            </div>
          </div>
          <button type="submit" class="btn btn-primary">${translate("Deploy Event")}</button>
        </form>
      </div>
    `;
  } else if (state.orgTab === "create-challenge") {
    bodyHtml = `
      <div class="hud-panel" style="max-width:780px;">
        <div class="micro-label" style="margin-bottom:0.75rem;">${translate("AUTHOR CUSTOM TARGET + SECRET FLAG")}</div>
        <form id="org-challenge-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-event">${translate("Event")}</label>
              <select id="ch-event" required>
                ${state.events
                  .map(
                    (ev) =>
                      `<option value="${ev.id}" ${ev.id === state.selectedEventId ? "selected" : ""}>${escapeHtml(
                        ev.title
                      )}</option>`
                  )
                  .join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-title">${translate("Target Title")}</label>
              <input id="ch-title" required minlength="2" maxlength="140" placeholder="${escapeHtml(translate("Cookie Jar Overflow"))}" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-category">${translate("Domain")}</label>
              <select id="ch-category">
                ${CATEGORIES.map((c) => `<option value="${c}">${escapeHtml(enumLabel("category", c))}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-difficulty">${translate("Difficulty")}</label>
              <select id="ch-difficulty">
                ${DIFFICULTIES.map((d) => `<option value="${d}">${escapeHtml(enumLabel("difficulty", d))}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-points">${translate("Points")}</label>
              <input id="ch-points" type="number" min="10" max="5000" value="250" required />
            </div>
          </div>
          <div class="field-group">
            <label for="ch-prompt">${translate("Mission Prompt (supports inline \\`code\\`)")}</label>
            <textarea id="ch-prompt" required minlength="5" placeholder="${escapeHtml(translate("Describe the vulnerability, target, and objective..."))}"></textarea>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-conn">${translate("Connection Info (optional)")}</label>
              <input id="ch-conn" class="mono" placeholder="nc challenge.local 31337" />
            </div>
            <div class="field-group">
              <label for="ch-author">${translate("Author Callsign")}</label>
              <input id="ch-author" required value="${escapeHtml(defaultHandle())}" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-flag">${translate("Secret Flag (Admin-Only ChallengeSecret)")}</label>
              <input id="ch-flag" required minlength="4" class="mono" placeholder="FLAG{custom_secret_flag}" />
            </div>
            <div class="field-group">
              <label for="ch-status">${translate("Status")}</label>
              <select id="ch-status">
                <option value="published" selected>${translate("PUBLISHED")}</option>
                <option value="draft">${translate("DRAFT")}</option>
              </select>
            </div>
          </div>
          <div class="field-group">
            <label for="ch-hint">${translate("Optional First Hint")}</label>
            <input id="ch-hint" placeholder="${escapeHtml(translate("Optional intel hint..."))}" />
          </div>
          <div class="field-group">
            <label for="ch-files-input">${translate("Challenge Files / Artifacts (optional, multiple files up to 25 MiB each)")}</label>
            <div id="ch-files-dropzone" class="dropzone" role="button" tabindex="0">
              <div class="mono small" style="color:var(--amber-bright);">${translate("DROP FILES HERE OR CLICK TO BROWSE")}</div>
              <div class="small text-muted" style="margin-top:0.2rem;">
                ${translate("Supports binaries (.elf, .exe, .bin), captures (.pcap, .pcapng), archives (.zip, .tar.gz), source code, images, logs, etc.")}
              </div>
              <input id="ch-files-input" type="file" multiple />
            </div>
            <div id="ch-queued-files" class="queued-files"></div>
          </div>
          <div class="field-group">
            <label for="ch-files-desc">${translate("Optional Artifact Note (applied to uploaded files)")}</label>
            <input id="ch-files-desc" maxlength="240" placeholder="${escapeHtml(translate("e.g. Stripped x86-64 ELF binary & libc bundle"))}" />
          </div>
          <button type="submit" class="btn btn-primary" ${
            state.events.length === 0 ? "disabled" : ""
          }>${translate("Deploy Target")}</button>
        </form>
      </div>
    `;
  } else if (state.orgTab === "challenges") {
    bodyHtml = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>${translate("Target")}</th>
              <th>${translate("Operation")}</th>
              <th>${translate("Domain")}</th>
              <th>${translate("Points")}</th>
              <th>${translate("Files")}</th>
              <th>${translate("Status")}</th>
              <th>${translate("Solves")}</th>
              <th>${translate("Controls")}</th>
            </tr>
          </thead>
          <tbody>
            ${
              state.challenges.length === 0
                ? `<tr><td colspan="8" class="text-muted">${translate("No targets authored yet.")}</td></tr>`
                : state.challenges
                    .map((ch) => {
                      const ev = state.events.find((e) => e.id === ch.event_id);
                      const secret = state.secrets.find((s) => s.challenge_id === ch.id);
                      const fileCount = Number(ch.file_count ?? 0);
                      return `
                        <tr>
                          <td><strong>${escapeHtml(ch.title)}</strong></td>
                          <td class="small text-muted">${escapeHtml(ev?.title || `#${ch.event_id}`)}</td>
                          <td><span class="badge badge-category">${escapeHtml(enumLabel("category", ch.category))}</span></td>
                          <td class="points-tag">${formatNumber(ch.points)}</td>
                          <td class="mono">${
                            fileCount > 0
                              ? `<span class="badge badge-file">${fileCount}</span>`
                              : `<span class="text-muted">0</span>`
                          }</td>
                          <td><span class="badge badge-${escapeHtml(ch.status)}">${escapeHtml(
                        enumLabel("status", ch.status)
                      )}</span></td>
                          <td class="mono">${ch.solve_count ?? 0}</td>
                          <td>
                            <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                              ${
                                ch.status !== "published"
                                  ? `<button class="btn btn-sm btn-success" data-ch-publish="${ch.id}">${translate("Publish")}</button>`
                                  : `<button class="btn btn-sm" data-ch-archive="${ch.id}">${translate("Archive")}</button>`
                              }
                              <button class="btn btn-sm" data-ch-edit="${ch.id}">${translate("Edit")}</button>
                              <button class="btn btn-sm" data-ch-manage-files="${ch.id}">${translate("Files ({fileCount})", { fileCount: fileCount })}</button>
                              <button class="btn btn-sm" data-ch-add-hint="${ch.id}">${translate("+ Hint")}</button>
                              <button class="btn btn-sm" data-ch-edit-flag="${ch.id}" data-secret-id="${
                        secret?.id ?? ""
                      }">${translate("Flag")}</button>
                              <button class="btn btn-sm btn-danger" data-ch-delete="${ch.id}" data-ch-title="${escapeHtml(
                        ch.title
                      )}">${translate("Del")}</button>
                            </div>
                          </td>
                        </tr>
                      `;
                    })
                    .join("")
            }
          </tbody>
        </table>
      </div>
    `;
  } else if (state.orgTab === "comms") {
    bodyHtml = `
      <div class="grid-2" style="margin-bottom:1.5rem;">
        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">${translate("BROADCAST ANNOUNCEMENT")}</div>
          <form id="org-announcement-form" class="form-grid">
            <div class="form-row-2">
              <div class="field-group">
                <label for="ann-event">${translate("Operation")}</label>
                <select id="ann-event" required>
                  ${state.events
                    .map(
                      (ev) =>
                        `<option value="${ev.id}" ${ev.id === state.selectedEventId ? "selected" : ""}>${escapeHtml(
                          ev.title
                        )}</option>`
                    )
                    .join("")}
                </select>
              </div>
              <div class="field-group">
                <label for="ann-title">${translate("Title")}</label>
                <input id="ann-title" required minlength="3" maxlength="140" placeholder="${escapeHtml(translate("Wave 2 unlocked"))}" />
              </div>
            </div>
            <div class="field-group">
              <label for="ann-body">${translate("Transmission")}</label>
              <textarea id="ann-body" required minlength="3"></textarea>
            </div>
            <label class="checkbox-pill">
              <input id="ann-pinned" type="checkbox" checked /> ${translate("PIN TRANSMISSION")}
            </label>
            <button type="submit" class="btn btn-primary" ${
              state.events.length === 0 ? "disabled" : ""
            }>${translate("Broadcast")}</button>
          </form>
        </div>

        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">${translate("ACTIVE TRANSMISSIONS ({value})", { value: state.announcements.length })}</div>
          ${
            state.announcements.length === 0
              ? `<p class="text-muted small">${translate("No transmissions logged.")}</p>`
              : `<div class="announcement-list">
                  ${state.announcements
                    .map((ann) => {
                      const ev = state.events.find((e) => e.id === ann.event_id);
                      return `
                        <div class="announcement-item ${ann.pinned ? "is-pinned" : ""}">
                          <div class="card-top">
                            <div>
                              <strong>${escapeHtml(ann.title)}</strong>
                              <div class="small text-muted">${escapeHtml(ev?.title || `#${ann.event_id}`)}</div>
                            </div>
                            <button class="btn btn-sm btn-danger" data-del-ann="${ann.id}">${translate("Delete")}</button>
                          </div>
                        </div>
                      `;
                    })
                    .join("")}
                </div>`
          }
        </div>
      </div>

      <div class="section-header">
        <h2>${translate("CAPTURE AUDIT LOG ({value})", { value: state.solves.length })}</h2>
      </div>
      ${
        state.solves.length === 0
          ? `<div class="empty-state">${translate("No solves recorded yet.")}</div>`
          : `<div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>${translate("Squad")}</th>
                    <th>${translate("Target")}</th>
                    <th>${translate("Operator")}</th>
                    <th>${translate("Points")}</th>
                    <th>${translate("Control")}</th>
                  </tr>
                </thead>
                <tbody>
                  ${state.solves
                    .map((s) => {
                      const team = state.teams.find((t) => t.id === s.team_id);
                      const ch = state.challenges.find((c) => c.id === s.challenge_id);
                      return `
                        <tr>
                          <td class="mono">#${s.id}</td>
                          <td>${team ? `[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}` : `#${s.team_id}`}</td>
                          <td>${escapeHtml(ch?.title || `#${s.challenge_id}`)}</td>
                          <td class="mono">${escapeHtml(s.solver_handle)}</td>
                          <td class="points-tag">${formatNumber(s.awarded_points)}</td>
                          <td><button class="btn btn-sm btn-danger" data-revoke-solve="${s.id}">${translate("Revoke")}</button></td>
                        </tr>
                      `;
                    })
                    .join("")}
                </tbody>
              </table>
            </div>`
      }
    `;
  }

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">${translate("FLAGFORGE // LAB STUDIO")}</h1>
        <div class="view-subtitle">${translate("ISOLATED · ADMIN-CONTROLLED · CHALLENGE AUTHORING")}</div>
      </div>
      <div class="card-actions" style="margin:0; padding:0;">
        <button class="btn btn-sm btn-primary" id="btn-seed-demo-top">${translate("Create Practice Event")}</button>
        <button class="btn btn-sm" id="btn-view-secrets-top">${translate("Secret Vault ({value})", { value: state.secrets.length })}</button>
      </div>
    </div>

    <div class="subtabs">
      ${tabs
        .map(
          (t) =>
            `<button class="subtab ${state.orgTab === t.id ? "is-active" : ""}" data-org-tab="${
              t.id
            }"${state.orgTab === t.id ? ' aria-current="page"' : ""}>${escapeHtml(t.label)}</button>`
        )
        .join("")}
    </div>

    <div class="organizer-tab-content${animateTab ? " is-entering" : ""}">${bodyHtml}</div>
  `;

  const tabsStrip = container.querySelector(".subtabs");
  tabsStrip.scrollLeft = tabsScrollLeft;
  container.querySelectorAll("[data-org-tab]").forEach((btn) => {
    if (btn.dataset.orgTab === focusedTab) btn.focus({ preventScroll: true });
    btn.addEventListener("click", () => {
      if (state.orgTab === btn.dataset.orgTab) return;
      state.orgTab = btn.dataset.orgTab;
      syncCurrentHash({ replace: true });
      renderLoadedView();
    });
  });

  container.querySelector("#admin-analytics-event")?.addEventListener("change", (e) => {
    state.filters.adminEventId = e.target.value;
    renderOrganizerView();
  });
  container.querySelector("#btn-admin-refresh-analytics")?.addEventListener("click", () => {
    bgEngine?.pulse(0.75);
    refreshAllData();
  });
  container.querySelector("#btn-export-integrity")?.addEventListener("click", () => {
    const scopeName =
      adminEventId === null
        ? "global"
        : state.events.find((e) => e.id === adminEventId)?.slug || `event-${adminEventId}`;
    exportIntegrityJson(integrity, scopeName);
    showToast(translate("Integrity audit report exported."), "success");
  });
  container.querySelectorAll("[data-open-dossier]").forEach((btn) => {
    btn.addEventListener("click", () => openSquadDossierModal(Number(btn.dataset.openDossier)));
  });
  container.querySelectorAll("[data-drill-challenge]").forEach((row) => {
    row.addEventListener("click", () => openEditChallengeModal(Number(row.dataset.drillChallenge)));
  });

  // Anti-cheat quick jump to user
  container.querySelectorAll("[data-jump-user]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filters.userSearch = String(btn.dataset.jumpUser);
      state.orgTab = "users";
      syncCurrentHash({ replace: true });
      renderLoadedView();
    });
  });

  // Admin Users in-place filters (zero innerHTML rebuild on keystroke)
  const adminUserRows = Array.from(container.querySelectorAll("#admin-users-tbody tr[data-user-row]"));
  const adminUsersEmpty = container.querySelector("#admin-users-empty");
  function filterAdminUsers() {
    if (!adminUsersEmpty) return;
    const q = state.filters.userSearch.trim().toLowerCase();
    const roleFilter = state.filters.userRole;
    const verFilter = state.filters.userVerified;
    let visible = 0;
    for (const row of adminUserRows) {
      const matches =
        (roleFilter === "all" || row.dataset.userRole === roleFilter) &&
        (verFilter === "all" || row.dataset.userVer === verFilter) &&
        (!q || (row.dataset.userSearch || "").includes(q));
      row.classList.toggle("is-hidden", !matches);
      if (matches) visible += 1;
    }
    adminUsersEmpty.classList.toggle("is-hidden", visible > 0);
  }
  filterAdminUsers();

  container.querySelector("#admin-user-search")?.addEventListener("input", (e) => {
    state.filters.userSearch = e.target.value;
    filterAdminUsers();
  });
  container.querySelector("#admin-user-role-filter")?.addEventListener("change", (e) => {
    state.filters.userRole = e.target.value;
    filterAdminUsers();
  });
  container.querySelector("#admin-user-ver-filter")?.addEventListener("change", (e) => {
    state.filters.userVerified = e.target.value;
    filterAdminUsers();
  });

  container.querySelector("#admin-create-user-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await createBuiltinAuthUser(client, {
        body: {
          email: container.querySelector("#nu-email").value.trim(),
          password: container.querySelector("#nu-password").value,
          role: container.querySelector("#nu-role").value,
          email_verified: container.querySelector("#nu-verified").checked,
          send_verification_email: false,
        },
      });
      showToast(translate("Operator account provisioned."), "success");
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not create operator")), "error");
    }
  });

  container.querySelectorAll("[data-admin-toggle-verify]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.adminToggleVerify);
      const email_verified = btn.dataset.nextVerified === "1";
      try {
        await updateBuiltinAuthUser(client, { path: { id }, body: { email_verified } });
        showToast(email_verified ? translate("Operator email marked VERIFIED.") : translate("Operator marked UNVERIFIED."), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not update verification status")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-resend-verify]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.adminResendVerify);
      try {
        await resendBuiltinAuthUserVerification(client, { path: { id } });
        showToast(translate("Verification email re-dispatched."), "success");
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not resend verification")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-set-role]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.adminSetRole);
      const role = btn.dataset.nextRole;
      try {
        await updateBuiltinAuthUser(client, { path: { id }, body: { role } });
        showToast(translate("Operator #{id} role updated to {value}.", { id: id, value: enumLabel("role", role) }), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not change role")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-delete-user]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.adminDeleteUser);
      const email = btn.dataset.userEmail || `#${id}`;
      const ok = await confirmAction({
        title: translate("DELETE OPERATOR ACCOUNT"),
        message: translate("Permanently delete operator \"{email}\"? This action cannot be undone.", { email: email }),
        confirmLabel: translate("Delete Operator"),
      });
      if (!ok) return;
      try {
        await deleteBuiltinAuthUser(client, { path: { id } });
        showToast(translate("Operator \"{email}\" deleted.", { email: email }), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not delete operator")), "error");
      }
    });
  });

  // Admin Squads in-place search (zero innerHTML rebuild on keystroke)
  const adminSquadCards = Array.from(container.querySelectorAll("#admin-squads-grid [data-squad-card]"));
  const adminSquadsEmpty = container.querySelector("#admin-squads-empty");
  const adminSquadsGrid = container.querySelector("#admin-squads-grid");
  function filterAdminSquads() {
    if (!adminSquadsGrid || !adminSquadsEmpty) return;
    const q = state.filters.squadSearch.trim().toLowerCase();
    let visible = 0;
    for (const card of adminSquadCards) {
      const matches = !q || (card.dataset.squadSearch || "").includes(q);
      card.classList.toggle("is-hidden", !matches);
      if (matches) visible += 1;
    }
    adminSquadsGrid.classList.toggle("is-hidden", visible === 0);
    adminSquadsEmpty.classList.toggle("is-hidden", visible > 0);
  }
  filterAdminSquads();

  container.querySelector("#admin-squad-search")?.addEventListener("input", (e) => {
    state.filters.squadSearch = e.target.value;
    filterAdminSquads();
  });

  container.querySelectorAll("[data-admin-copy-invite]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.adminCopyInvite, translate("Invite key copied.")));
  });

  container.querySelectorAll("[data-admin-rotate-invite]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.adminRotateInvite);
      const teamId = Number(btn.dataset.teamId);
      const captainId = Number(btn.dataset.captainId);
      const code = randomInviteCode();
      try {
        await updateTeamInvite(client, {
          path: { id },
          body: { team_id: teamId, captain_user_id: captainId, code },
        });
        showToast(translate("Invite key rotated: {code}", { code: code }), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not rotate invite key")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-kick-member]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const memberId = Number(btn.dataset.adminKickMember);
      const ok = await confirmAction({
        title: translate("REMOVE ROSTER OPERATOR"),
        message: translate("Remove this operator from the squad roster?"),
        confirmLabel: translate("Remove Operator"),
      });
      if (!ok) return;
      try {
        await deleteTeamMember(client, { path: { id: memberId } });
        showToast(translate("Operator removed from squad."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not remove member")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-del-reg]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const regId = Number(btn.dataset.adminDelReg);
      const ok = await confirmAction({
        title: translate("REMOVE EVENT REGISTRATION"),
        message: translate("Remove this squad's registration from the operation?"),
        confirmLabel: translate("Remove Registration"),
      });
      if (!ok) return;
      try {
        await deleteEventRegistration(client, { path: { id: regId } });
        showToast(translate("Event registration removed."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not remove registration")), "error");
      }
    });
  });

  container.querySelectorAll("[data-admin-disband-team]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const teamId = Number(btn.dataset.adminDisbandTeam);
      const ok = await confirmAction({
        title: translate("DISBAND SQUAD"),
        message: translate("Disband this squad and permanently remove its registrations and solves?"),
        confirmLabel: translate("Disband Squad"),
      });
      if (!ok) return;
      try {
        await deleteTeam(client, { path: { id: teamId } });
        showToast(translate("Squad disbanded by admin."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not disband squad")), "error");
      }
    });
  });

  container.querySelector("#btn-seed-demo")?.addEventListener("click", seedStarterCtfEvent);
  container.querySelector("#btn-seed-demo-top")?.addEventListener("click", seedStarterCtfEvent);
  container.querySelector("#btn-view-secrets")?.addEventListener("click", openSecretsModal);
  container.querySelector("#btn-view-secrets-top")?.addEventListener("click", openSecretsModal);
  container.querySelector("#btn-import-event")?.addEventListener("click", openImportEventModal);
  container.querySelectorAll("[data-ev-export]").forEach((btn) => {
    btn.addEventListener("click", () => withButtonBusy(btn, translate("Exporting…"), async () => {
      try {
        const bundle = await exportEventBundle(client, Number(btn.dataset.evExport));
        const name = slugify(bundle.event.slug) || "event";
        downloadTextFile(`flagforge-${name}.json`, JSON.stringify(bundle, null, 2));
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not export event")), "error");
      }
    }));
  });

  const evTitleInput = container.querySelector("#ev-title");
  const evSlugInput = container.querySelector("#ev-slug");
  evTitleInput?.addEventListener("input", () => {
    if (!evSlugInput.dataset.touched) evSlugInput.value = slugify(evTitleInput.value);
  });
  evSlugInput?.addEventListener("input", () => {
    evSlugInput.dataset.touched = "1";
  });

  container.querySelector("#org-event-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await createEvent(client, {
        body: {
          title: container.querySelector("#ev-title").value.trim(),
          slug: slugify(container.querySelector("#ev-slug").value),
          summary: container.querySelector("#ev-summary").value.trim(),
          description: container.querySelector("#ev-desc").value.trim(),
          status: container.querySelector("#ev-status").value,
          starts_at: container.querySelector("#ev-starts").value.trim(),
          ends_at: container.querySelector("#ev-ends").value.trim(),
          max_team_size: Number(container.querySelector("#ev-max-team").value),
        },
      });
      showToast(translate("Operation deployed."), "success");
      state.orgTab = "overview";
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not create event")), "error");
    }
  });

  let queuedNewTargetFiles = [];
  const dropzone = container.querySelector("#ch-files-dropzone");
  const fileInput = container.querySelector("#ch-files-input");
  const queuedWrap = container.querySelector("#ch-queued-files");

  const renderQueuedFiles = () => {
    if (!queuedWrap) return;
    queuedWrap.innerHTML = queuedNewTargetFiles
      .map(
        (f, idx) => `
          <span class="member-chip">
            <span class="badge badge-file">${escapeHtml(fileKindBadge(f.name, f.type))}</span>
            ${escapeHtml(f.name)} (${escapeHtml(formatBytes(f.size))})
            <button type="button" class="chip-remove" data-remove-queued="${idx}" title="${escapeHtml(translate("Remove"))}">&times;</button>
          </span>
        `
      )
      .join("");
    queuedWrap.querySelectorAll("[data-remove-queued]").forEach((btn) => {
      btn.addEventListener("click", () => {
        queuedNewTargetFiles.splice(Number(btn.dataset.removeQueued), 1);
        renderQueuedFiles();
      });
    });
  };

  const enqueueFiles = (list) => {
    for (const file of Array.from(list || [])) {
      if (file.size > MAX_CHALLENGE_FILE_BYTES) {
        showToast(translate("\"{name}\" exceeds 25 MiB limit.", { name: file.name }), "error");
        continue;
      }
      queuedNewTargetFiles.push(file);
    }
    renderQueuedFiles();
  };

  dropzone?.addEventListener("click", () => fileInput?.click());
  dropzone?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput?.click();
    }
  });
  dropzone?.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("is-over");
  });
  dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("is-over"));
  dropzone?.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("is-over");
    enqueueFiles(e.dataTransfer?.files);
  });
  fileInput?.addEventListener("change", () => {
    enqueueFiles(fileInput.files);
    fileInput.value = "";
  });

  container.querySelector("#org-challenge-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const eventId = Number(container.querySelector("#ch-event").value);
    const title = container.querySelector("#ch-title").value.trim();
    const slug = `${slugify(title)}-${Math.floor(1000 + Math.random() * 9000)}`;
    const flagValue = container.querySelector("#ch-flag").value.trim();
    const hintText = container.querySelector("#ch-hint").value.trim();
    const fileDesc = container.querySelector("#ch-files-desc")?.value.trim() || null;

    try {
      await createChallenge(client, {
        body: {
          event_id: eventId,
          slug,
          title,
          category: container.querySelector("#ch-category").value,
          difficulty: container.querySelector("#ch-difficulty").value,
          points: Number(container.querySelector("#ch-points").value),
          status: container.querySelector("#ch-status").value,
          prompt: container.querySelector("#ch-prompt").value.trim(),
          connection_info: container.querySelector("#ch-conn").value.trim() || null,
          attachment_url: null,
          author_handle: container.querySelector("#ch-author").value.trim(),
          solve_count: 0,
        },
      });
      const lookup = await listChallenge(client, { query: { filter_slug: slug, limit: 1 } });
      const created = lookup.items?.[0];
      let uploadedCount = 0;
      if (created?.id) {
        await createChallengeSecret(client, {
          body: {
            challenge_id: created.id,
            flag_value: flagValue,
            solution_notes: translate("Authored in Lab Studio"),
          },
        });
        if (hintText) {
          await createChallengeHint(client, {
            body: {
              challenge_id: created.id,
              title: translate("Operator Intel"),
              body: hintText,
              sort_order: 1,
            },
          });
        }
        if (queuedNewTargetFiles.length > 0) {
          uploadedCount = await uploadAndAttachChallengeFiles(
            created.id,
            queuedNewTargetFiles,
            fileDesc
          );
        }
      }
      showToast(
        uploadedCount > 0
          ? translate("Target \"{title}\" deployed with secret flag + {uploadedCount} attached file(s).", { title: title, uploadedCount: uploadedCount })
          : translate("Target \"{title}\" deployed with isolated secret flag.", { title: title }),
        "success"
      );
      state.orgTab = "challenges";
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not create challenge")), "error");
    }
  });

  container.querySelector("#org-announcement-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await createAnnouncement(client, {
        body: {
          event_id: Number(container.querySelector("#ann-event").value),
          title: container.querySelector("#ann-title").value.trim(),
          body: container.querySelector("#ann-body").value.trim(),
          pinned: container.querySelector("#ann-pinned").checked,
        },
      });
      showToast(translate("Transmission broadcasted."), "success");
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, translate("Could not publish announcement")), "error");
    }
  });

  container.querySelectorAll("[data-ev-edit]").forEach((btn) => {
    btn.addEventListener("click", () => openEditEventModal(Number(btn.dataset.evEdit)));
  });

  container.querySelectorAll("[data-ev-live]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await GoLiveEvent(client, { path: { id: Number(btn.dataset.evLive) } });
        showToast(translate("Operation is now LIVE."), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not start operation")), "error");
      }
    });
  });

  container.querySelectorAll("[data-ev-end]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await EndEventEvent(client, { path: { id: Number(btn.dataset.evEnd) } });
        showToast(translate("Operation ended."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not end operation")), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-publish]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await PublishChallenge(client, { path: { id: Number(btn.dataset.chPublish) } });
        showToast(translate("Target published."), "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not publish target")), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-archive]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await ArchiveChallenge(client, { path: { id: Number(btn.dataset.chArchive) } });
        showToast(translate("Target archived."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not archive target")), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-edit]").forEach((btn) => {
    btn.addEventListener("click", () => openEditChallengeModal(Number(btn.dataset.chEdit)));
  });

  container.querySelectorAll("[data-ch-manage-files]").forEach((btn) => {
    btn.addEventListener("click", () => openManageFilesModal(Number(btn.dataset.chManageFiles)));
  });

  container.querySelectorAll("[data-ch-add-hint]").forEach((btn) => {
    btn.addEventListener("click", () => openAddHintModal(Number(btn.dataset.chAddHint)));
  });

  container.querySelectorAll("[data-ch-edit-flag]").forEach((btn) => {
    btn.addEventListener("click", () =>
      openEditFlagModal(Number(btn.dataset.chEditFlag), Number(btn.dataset.secretId) || null)
    );
  });

  container.querySelectorAll("[data-ch-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.chDelete);
      const title = btn.dataset.chTitle || `#${id}`;
      const ok = await confirmAction({
        title: translate("DELETE TARGET"),
        message: translate("Permanently delete target \"{title}\" along with its secrets, hints, files, and solves?", { title: title }),
        confirmLabel: translate("Delete Target"),
      });
      if (!ok) return;
      try {
        await deleteChallenge(client, { path: { id } });
        showToast(translate("Target \"{title}\" deleted.", { title: title }), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not delete target")), "error");
      }
    });
  });

  container.querySelectorAll("[data-del-ann]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await deleteAnnouncement(client, { path: { id: Number(btn.dataset.delAnn) } });
        showToast(translate("Transmission deleted."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not delete transmission")), "error");
      }
    });
  });

  container.querySelectorAll("[data-revoke-solve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const solveId = Number(btn.dataset.revokeSolve);
      const ok = await confirmAction({
        title: translate("REVOKE VERIFIED CAPTURE"),
        message: translate("Revoke this solve? Atomic team and challenge counters will decrement automatically."),
        confirmLabel: translate("Revoke Solve"),
      });
      if (!ok) return;
      try {
        await deleteSolve(client, { path: { id: solveId } });
        showToast(translate("Solve revoked and counters decremented."), "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, translate("Could not revoke solve")), "error");
      }
    });
  });
}

async function openSquadDossierModal(teamId) {
  const team = state.teams.find((t) => t.id === teamId);
  if (!team) {
    showToast(translate("Squad record not found."), "error");
    return;
  }

  const needed = ["teamMembers", "challenges", "registrations"];
  if (isAdmin()) needed.push("adminUsers");
  await Promise.all(needed.map(loadCollection)).catch(() => {});

  const members = state.teamMembers.filter((m) => m.team_id === teamId);
  const regs = state.registrations.filter((r) => r.team_id === teamId);
  const solves = state.solves
    .filter((s) => s.team_id === teamId)
    .sort((a, b) => (b.id ?? 0) - (a.id ?? 0));

  const challengeById = new Map(state.challenges.map((c) => [c.id, c]));
  const eventById = new Map(state.events.map((e) => [e.id, e]));
  const firstBloodChallengeIds = new Set();
  const earliestByChallenge = new Map();
  for (const s of state.solves) {
    const existing = earliestByChallenge.get(s.challenge_id);
    if (!existing || (s.id ?? 0) < (existing.id ?? 0)) {
      earliestByChallenge.set(s.challenge_id, s);
    }
  }
  for (const [chId, firstSolve] of earliestByChallenge.entries()) {
    if (firstSolve.team_id === teamId) firstBloodChallengeIds.add(chId);
  }

  const totalPoints = solves.reduce((sum, s) => sum + Number(s.awarded_points || 0), 0);
  const domainTotals = new Map();
  for (const s of solves) {
    const ch = challengeById.get(s.challenge_id);
    const cat = ch?.category || "misc";
    domainTotals.set(cat, (domainTotals.get(cat) || 0) + Number(s.awarded_points || 0));
  }

  const report = computeIntegrityReport(state.solves, state.registrations);
  const memberUserIds = new Set(members.map((m) => m.user_id));
  const squadAlerts = report.alerts.filter(
    (a) =>
      a.teamId === teamId ||
      (a.userId && memberUserIds.has(a.userId)) ||
      (a.subject && a.subject.includes(`[${team.tag}]`)) ||
      (a.evidence && a.evidence.includes(`[${team.tag}]`))
  );

  const userById = new Map(state.adminUsers.map((u) => [u.id, u]));

  openModal(
    translate("SQUAD DOSSIER // [{tag}] {name}", { tag: team.tag, name: team.name }),
    `
      <div class="card-meta" style="margin-bottom:0.85rem;">
        <span class="badge badge-live">${escapeHtml(team.tag)}</span>
        ${team.country ? `<span class="badge badge-category">${escapeHtml(team.country)}</span>` : ""}
        <span>${translate("CAPTAIN UID #{captainuserid}", { captainuserid: team.captain_user_id })}</span>
        <span>&middot;</span>
        <span>${translate("{value} OPERATOR{pluralSuffix}", { value: members.length, pluralSuffix: members.length === 1 ? "" : "S" })}</span>
      </div>

      ${team.bio ? `<div class="small text-secondary" style="margin-bottom:0.85rem;">${escapeHtml(team.bio)}</div>` : ""}

      <div class="grid-3" style="margin-bottom:1rem;">
        <div class="stat-card">
          <div class="stat-label">${translate("TOTAL SCORE")}</div>
          <div class="stat-value" style="font-size:1.35rem;">${totalPoints}</div>
          <div class="stat-sub">${translate("VERIFIED PTS")}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">${translate("CAPTURES")}</div>
          <div class="stat-value" style="font-size:1.35rem;">${solves.length}</div>
          <div class="stat-sub">${translate("FIRST SOLVES: {count}", { count: firstBloodChallengeIds.size })}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">${translate("OPERATIONS")}</div>
          <div class="stat-value" style="font-size:1.35rem;">${regs.length}</div>
          <div class="stat-sub">${translate("{value} INTEGRITY FLAG{pluralSuffix}", { value: squadAlerts.length, pluralSuffix: squadAlerts.length === 1 ? "" : "S" })}</div>
        </div>
      </div>

      <div class="form-grid" style="margin-bottom:1rem;">
        <div class="micro-label">${translate("ROSTER ({value})", { value: members.length })}</div>
        <div style="display:flex; flex-wrap:wrap; gap:0.4rem;">
          ${
            members.length === 0
              ? `<span class="small text-muted mono">${translate("No roster records.")}</span>`
              : members
                  .map((m) => {
                    const u = userById.get(m.user_id);
                    const emailSuffix = isAdmin() && u?.email ? ` · ${escapeHtml(u.email)}` : "";
                    return `<span class="member-chip">
                      <strong>${escapeHtml(m.handle || translate("Operator #{id}", { id: String(m.user_id) }))}</strong>
                      <span class="text-muted">(${escapeHtml(enumLabel("role", m.role))} · #${m.user_id}${emailSuffix})</span>
                    </span>`;
                  })
                  .join("")
          }
        </div>
      </div>

      ${
        domainTotals.size > 0
          ? `<div class="form-grid" style="margin-bottom:1rem;">
              <div class="micro-label">${translate("DOMAIN BREAKDOWN")}</div>
              <div style="display:flex; flex-wrap:wrap; gap:0.4rem;">
                ${[...domainTotals.entries()]
                  .sort((a, b) => b[1] - a[1])
                  .map(
                    ([cat, pts]) =>
                      `<span class="badge badge-category">${translate("{value}: {pts} PTS", { value: escapeHtml(enumLabel("category", cat)), pts: pts })}</span>`
                  )
                  .join("")}
              </div>
            </div>`
          : ""
      }

      ${
        regs.length > 0
          ? `<div class="form-grid" style="margin-bottom:1rem;">
              <div class="micro-label">${translate("REGISTERED OPERATIONS")}</div>
              <div style="display:flex; flex-wrap:wrap; gap:0.4rem;">
                ${regs
                  .map((r) => {
                    const ev = state.events.find((e) => e.id === r.event_id);
                    return `<span class="badge badge-${escapeHtml(ev?.status || "draft")}">${escapeHtml(
                      ev?.title || translate("Event #{id}", { id: String(r.event_id) })
                    )}</span>`;
                  })
                  .join("")}
              </div>
            </div>`
          : ""
      }

      ${
        squadAlerts.length > 0
          ? `<div class="form-grid" style="margin-bottom:1rem;">
              <div class="micro-label" style="color:var(--danger);">${translate("INTEGRITY SIGNALS ({value})", { value: squadAlerts.length })}</div>
              <div class="file-list">
                ${squadAlerts
                  .map(
                    (a) => `
                      <div class="file-item" style="border-color:rgba(248,113,113,0.35);">
                        <div class="file-item-top">
                          <span class="badge badge-${
                            a.severity === "critical" || a.severity === "high" ? "hard" : "medium"
                          }">${escapeHtml(enumLabel("severity", a.severity))} · ${escapeHtml(a.signal)}</span>
                          <span class="mono small text-muted">${escapeHtml(a.time ? formatDate(a.time) : "")}</span>
                        </div>
                        <div class="small text-secondary">${escapeHtml(a.evidence)}</div>
                      </div>
                    `
                  )
                  .join("")}
              </div>
            </div>`
          : ""
      }

      <div class="form-grid">
        <div class="micro-label">${translate("CAPTURE TIMELINE ({value})", { value: solves.length })}</div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${translate("Target")}</th>
                <th>${translate("Domain")}</th>
                <th>${translate("Operator")}</th>
                <th>${translate("Points")}</th>
                <th>${translate("Captured")}</th>
              </tr>
            </thead>
            <tbody>
              ${
                solves.length === 0
                  ? `<tr><td colspan="5" class="text-muted">${translate("No verified captures yet.")}</td></tr>`
                  : solves
                      .map((s) => {
                        const ch = state.challenges.find((c) => c.id === s.challenge_id);
                        const isFb = firstBloodChallengeIds.has(s.challenge_id);
                        return `
                          <tr class="is-clickable" data-dossier-open-ch="${s.challenge_id}">
                            <td>
                              <strong>${escapeHtml(ch?.title || translate("Target #{id}", { id: String(s.challenge_id) }))}</strong>
                              ${isFb ? ` <span class="badge badge-solved">${translate("1ST BLOOD")}</span>` : ""}
                            </td>
                            <td><span class="badge badge-category">${escapeHtml(enumLabel("category", ch?.category || "misc"))}</span></td>
                            <td class="mono small">${escapeHtml(s.solver_handle || translate("UID #{id}", { id: String(s.user_id) }))}</td>
                            <td class="mono" style="color:var(--amber-bright);">+${Number(s.awarded_points || 0)}</td>
                            <td class="mono small text-muted">${escapeHtml(formatDate(s.created_at))}</td>
                          </tr>
                        `;
                      })
                      .join("")
              }
            </tbody>
          </table>
        </div>
      </div>
    `,
    (body) => {
      body.querySelectorAll("[data-dossier-open-ch]").forEach((row) => {
        row.addEventListener("click", () => {
          const chId = Number(row.dataset.dossierOpenCh);
          if (state.challenges.some((c) => c.id === chId)) {
            openChallengeModal(chId);
          }
        });
      });
    }
  );
}

function openImportEventModal() {
  openModal(
    translate("Import event"),
    `
      <form id="event-import-form" class="form-grid">
        <div class="field-group">
          <label for="event-import-file">${translate("Event JSON file")}</label>
          <input id="event-import-file" type="file" accept=".json,application/json" required />
        </div>
        <p class="small text-muted">${translate("The event and its challenges will be added to a new draft.")}</p>
        <p id="event-import-status" class="small" role="status"></p>
        <div>
          <button type="submit" class="btn btn-primary" disabled>${translate("Import draft")}</button>
        </div>
      </form>
    `,
    (body) => {
      const form = body.querySelector("#event-import-form");
      const input = form.querySelector("#event-import-file");
      const submit = form.querySelector("button[type=submit]");
      const status = form.querySelector("#event-import-status");
      let bundle = null;
      let transfer = null;

      input.addEventListener("change", async () => {
        bundle = null;
        submit.disabled = true;
        status.textContent = "";
        const file = input.files[0];
        if (!file) return;
        try {
          const parsed = parseEventBundle(await file.text());
          if (input.files[0] !== file) return;
          bundle = parsed;
          const attachments = bundle.challenges.reduce((sum, challenge) => sum + challenge.files.length, 0);
          status.textContent = translate("{title} · Challenges: {challenges} · Attachments: {attachments} · Announcements: {announcements}", {
            title: bundle.event.title,
            challenges: bundle.challenges.length,
            attachments,
            announcements: bundle.announcements.length,
          });
          submit.disabled = false;
        } catch (error) {
          if (input.files[0] === file) {
            status.textContent = apiErrorMessage(error, translate("Could not read the event JSON file."));
          }
        }
      });

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (!bundle || submit.disabled) return;
        input.disabled = true;
        await withButtonBusy(submit, translate("Importing…"), async () => {
          try {
            transfer ??= await prepareEventImport(client, bundle, (position, total) => {
              status.textContent = translate("Uploading attachment {position} of {total}…", { position, total });
            });
            status.textContent = translate("Creating draft event…");
            await commitEventImport(client, transfer);
          } catch (error) {
            status.textContent = apiErrorMessage(error, translate("Could not import event"));
            if (!(error instanceof EventImportPending)) {
              transfer = null;
              input.disabled = false;
            }
            return;
          }
          if (form.isConnected) closeModal();
          showToast(translate("Imported {title} as a draft.", { title: bundle.event.title }), "success");
          await refreshAllData();
        });
      });
    }
  );
}

function openEditEventModal(eventId) {
  const ev = state.events.find((e) => e.id === eventId);
  if (!ev) {
    showToast(translate("Operation not found."), "error");
    return;
  }

  openModal(
    translate("EDIT OPERATION // {title}", { title: ev.title }),
    `
      <form id="edit-event-form" class="form-grid">
        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ev-title">${translate("Operation Title")}</label>
            <input id="edit-ev-title" required minlength="3" maxlength="120" value="${escapeHtml(ev.title)}" />
          </div>
          <div class="field-group">
            <label for="edit-ev-slug">${translate("Slug")}</label>
            <input id="edit-ev-slug" required minlength="3" maxlength="80" class="mono" value="${escapeHtml(ev.slug)}" />
          </div>
        </div>
        <div class="field-group">
          <label for="edit-ev-summary">${translate("Summary")}</label>
          <input id="edit-ev-summary" required minlength="3" maxlength="240" value="${escapeHtml(ev.summary)}" />
        </div>
        <div class="field-group">
          <label for="edit-ev-desc">${translate("Mission Briefing (Markdown-lite supported)")}</label>
          <textarea id="edit-ev-desc" required minlength="3" maxlength="4000">${escapeHtml(
            ev.description
          )}</textarea>
        </div>
        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ev-status">${translate("Status")}</label>
            <select id="edit-ev-status">
              ${EVENT_STATUSES.map(
                (st) => `<option value="${st}" ${ev.status === st ? "selected" : ""}>${escapeHtml(enumLabel("status", st))}</option>`
              ).join("")}
            </select>
          </div>
          <div class="field-group">
            <label for="edit-ev-max-team">${translate("Max Squad Size")}</label>
            <input id="edit-ev-max-team" type="number" min="1" max="16" required value="${Number(
              ev.max_team_size ?? 4
            )}" />
          </div>
        </div>
        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ev-starts">${translate("Starts At")}</label>
            <input id="edit-ev-starts" required class="mono" value="${escapeHtml(ev.starts_at)}" />
          </div>
          <div class="field-group">
            <label for="edit-ev-ends">${translate("Ends At")}</label>
            <input id="edit-ev-ends" required class="mono" value="${escapeHtml(ev.ends_at)}" />
          </div>
        </div>
        <div style="display:flex; justify-content:flex-end; gap:0.5rem;">
          <button type="button" class="btn" id="btn-cancel-edit-ev">${translate("Cancel")}</button>
          <button type="submit" class="btn btn-primary" id="btn-save-edit-ev">${translate("Save Changes")}</button>
        </div>
      </form>
    `,
    (body) => {
      body.querySelector("#btn-cancel-edit-ev")?.addEventListener("click", closeModal);
      body.querySelector("#edit-event-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const saveBtn = body.querySelector("#btn-save-edit-ev");
        await withButtonBusy(saveBtn, translate("Saving…"), async () => {
          try {
            await updateEvent(client, {
              path: { id: eventId },
              body: {
                slug: body.querySelector("#edit-ev-slug").value.trim(),
                title: body.querySelector("#edit-ev-title").value.trim(),
                summary: body.querySelector("#edit-ev-summary").value.trim(),
                description: body.querySelector("#edit-ev-desc").value.trim(),
                status: body.querySelector("#edit-ev-status").value,
                starts_at: body.querySelector("#edit-ev-starts").value.trim(),
                ends_at: body.querySelector("#edit-ev-ends").value.trim(),
                max_team_size: Number(body.querySelector("#edit-ev-max-team").value),
              },
            });
            closeModal();
            showToast(translate("Operation updated."), "success");
            await refreshAllData();
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Could not update operation")), "error");
          }
        });
      });
    }
  );
}

function openEditChallengeModal(challengeId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  if (!ch) {
    showToast(translate("Target record not found."), "error");
    return;
  }

  openModal(
    translate("EDIT TARGET // {title}", { title: ch.title }),
    `
      <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.75rem;">
        <span class="mono small text-muted">${translate("ID #{id} · {value} VERIFIED SOLVES", { id: ch.id, value: ch.solve_count ?? 0 })}</span>
        <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
          <button type="button" class="btn btn-sm" id="btn-edit-ch-files">${translate("Manage Files")}</button>
          <button type="button" class="btn btn-sm" id="btn-edit-ch-flag">${translate("Secret Flag")}</button>
          <button type="button" class="btn btn-sm" id="btn-edit-ch-hint">${translate("Add Hint")}</button>
        </div>
      </div>

      <form id="edit-challenge-form" class="form-grid">
        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ch-event">${translate("Operation")}</label>
            <select id="edit-ch-event" required>
              ${state.events
                .map(
                  (ev) =>
                    `<option value="${ev.id}" ${ev.id === ch.event_id ? "selected" : ""}>${escapeHtml(
                      ev.title
                    )}</option>`
                )
                .join("")}
            </select>
          </div>
          <div class="field-group">
            <label for="edit-ch-status">${translate("Status")}</label>
            <select id="edit-ch-status" required>
              ${["draft", "published", "archived"]
                .map(
                  (st) => `<option value="${st}" ${ch.status === st ? "selected" : ""}>${escapeHtml(enumLabel("status", st))}</option>`
                )
                .join("")}
            </select>
          </div>
        </div>

        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ch-title">${translate("Target Title")}</label>
            <input id="edit-ch-title" required minlength="2" maxlength="120" value="${escapeHtml(ch.title)}" />
          </div>
          <div class="field-group">
            <label for="edit-ch-slug">${translate("Slug")}</label>
            <input id="edit-ch-slug" required minlength="2" maxlength="80" class="mono" value="${escapeHtml(
              ch.slug
            )}" />
          </div>
        </div>

        <div class="form-row-3">
          <div class="field-group">
            <label for="edit-ch-cat">${translate("Domain")}</label>
            <select id="edit-ch-cat" required>
              ${CATEGORIES.map(
                (cat) => `<option value="${cat}" ${ch.category === cat ? "selected" : ""}>${escapeHtml(enumLabel("category", cat))}</option>`
              ).join("")}
            </select>
          </div>
          <div class="field-group">
            <label for="edit-ch-diff">${translate("Difficulty")}</label>
            <select id="edit-ch-diff" required>
              ${DIFFICULTIES.map(
                (d) => `<option value="${d}" ${ch.difficulty === d ? "selected" : ""}>${escapeHtml(enumLabel("difficulty", d))}</option>`
              ).join("")}
            </select>
          </div>
          <div class="field-group">
            <label for="edit-ch-pts">${translate("Points")}</label>
            <input id="edit-ch-pts" type="number" min="10" max="5000" step="10" required value="${Number(
              ch.points ?? 100
            )}" />
          </div>
        </div>

        <div class="field-group">
          <label for="edit-ch-prompt">${translate("Mission Prompt (Markdown-lite & fenced code blocks supported)")}</label>
          <textarea id="edit-ch-prompt" required minlength="5" maxlength="8000" rows="6">${escapeHtml(
            ch.prompt
          )}</textarea>
        </div>

        <div class="form-row-2">
          <div class="field-group">
            <label for="edit-ch-conn">${translate("Connection / Command Info (optional)")}</label>
            <input id="edit-ch-conn" maxlength="240" class="mono" value="${escapeHtml(
              ch.connection_info || ""
            )}" placeholder="nc host 31337" />
          </div>
          <div class="field-group">
            <label for="edit-ch-author">${translate("Author Handle")}</label>
            <input id="edit-ch-author" required minlength="2" maxlength="40" value="${escapeHtml(
              ch.author_handle || "ops_lead"
            )}" />
          </div>
        </div>

        <div class="field-group">
          <label for="edit-ch-attach">${translate("Legacy External Attachment URL (optional)")}</label>
          <input id="edit-ch-attach" maxlength="500" value="${escapeHtml(
            ch.attachment_url || ""
          )}" placeholder="https://..." />
        </div>

        <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap;">
          <button type="button" class="btn btn-danger btn-sm" id="btn-delete-edit-ch">${translate("Delete Target")}</button>
          <div style="display:flex; gap:0.5rem;">
            <button type="button" class="btn" id="btn-cancel-edit-ch">${translate("Cancel")}</button>
            <button type="submit" class="btn btn-primary" id="btn-save-edit-ch">${translate("Save Target")}</button>
          </div>
        </div>
      </form>
    `,
    (body) => {
      body.querySelector("#btn-cancel-edit-ch")?.addEventListener("click", closeModal);
      body.querySelector("#btn-edit-ch-files")?.addEventListener("click", () => openManageFilesModal(challengeId));
      body.querySelector("#btn-edit-ch-flag")?.addEventListener("click", () => openEditFlagModal(challengeId, null));
      body.querySelector("#btn-edit-ch-hint")?.addEventListener("click", () => openAddHintModal(challengeId));

      body.querySelector("#btn-delete-edit-ch")?.addEventListener("click", async () => {
        const ok = await confirmAction({
          title: translate("DELETE TARGET"),
          message: translate("Permanently delete target \"{title}\" and its linked hints/secrets/files?", { title: ch.title }),
          confirmLabel: translate("Delete Target"),
        });
        if (!ok) {
          openEditChallengeModal(challengeId);
          return;
        }
        try {
          await deleteChallenge(client, { path: { id: challengeId } });
          showToast(translate("Deleted target \"{title}\".", { title: ch.title }), "info");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Could not delete target")), "error");
        }
      });

      body.querySelector("#edit-challenge-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const saveBtn = body.querySelector("#btn-save-edit-ch");
        await withButtonBusy(saveBtn, translate("Saving…"), async () => {
          try {
            await updateChallenge(client, {
              path: { id: challengeId },
              body: {
                event_id: Number(body.querySelector("#edit-ch-event").value),
                slug: body.querySelector("#edit-ch-slug").value.trim(),
                title: body.querySelector("#edit-ch-title").value.trim(),
                category: body.querySelector("#edit-ch-cat").value,
                difficulty: body.querySelector("#edit-ch-diff").value,
                points: Number(body.querySelector("#edit-ch-pts").value),
                status: body.querySelector("#edit-ch-status").value,
                prompt: body.querySelector("#edit-ch-prompt").value.trim(),
                connection_info: body.querySelector("#edit-ch-conn").value.trim() || null,
                attachment_url: body.querySelector("#edit-ch-attach").value.trim() || null,
                author_handle: body.querySelector("#edit-ch-author").value.trim(),
                solve_count: Number(ch.solve_count ?? 0),
              },
            });
            closeModal();
            showToast(translate("Target updated."), "success");
            await refreshAllData();
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Could not update target")), "error");
          }
        });
      });
    }
  );
}

async function openManageFilesModal(challengeId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  let files = [];
  try {
    const res = await listChallengeFileByChallenges(client, {
      path: { parent_id: challengeId },
      query: { limit: 50, sort: "id", order: "asc" },
    });
    files = res.items || [];
  } catch (error) {
    showToast(apiErrorMessage(error, translate("Could not load challenge files")), "error");
    return;
  }

  openModal(
    translate("ARTIFACT VAULT // {value}", { value: ch?.title || translate("Target #{id}", { id: String(challengeId) }) }),
    `
      <div>
        <div class="micro-label" style="margin-bottom:0.5rem;">${translate("ATTACHED FILES ({value})", { value: files.length })}</div>
        ${
          files.length === 0
            ? `<div class="small text-muted mono">${translate("No files attached yet. Upload files or link an external artifact below.")}</div>`
            : `<div class="file-list">
                ${files
                  .map(
                    (f) => `
                      <div class="file-item">
                        <div class="file-item-top">
                          <div class="file-item-title">
                            <span class="badge badge-file">${escapeHtml(
                              fileKindBadge(f.file_name, f.content_type)
                            )}</span>
                            <span class="file-name">${escapeHtml(f.file_name)}</span>
                            <span class="mono small text-muted">${escapeHtml(formatBytes(f.size_bytes))}</span>
                          </div>
                          <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                            ${
                              f.sha256
                                ? `<button type="button" class="btn btn-sm" data-vault-copy-hash="${escapeHtml(
                                    f.sha256
                                  )}">SHA-256</button>`
                                : ""
                            }
                            <a class="btn btn-sm" href="${escapeHtml(f.download_url)}" download="${escapeHtml(
                      f.file_name
                    )}" target="_blank" rel="noreferrer">${translate("Download")}</a>
                            <button type="button" class="btn btn-sm btn-danger" data-vault-del-file="${f.id}">${translate("Remove")}</button>
                          </div>
                        </div>
                        ${f.description ? `<div class="small text-secondary">${escapeHtml(f.description)}</div>` : ""}
                        ${f.sha256 ? `<div class="file-hash">${translate("sha256: {sha256}", { sha256: escapeHtml(f.sha256) })}</div>` : ""}
                      </div>
                    `
                  )
                  .join("")}
              </div>`
        }
      </div>

      <hr class="divider" />

      <form id="vault-upload-form" class="form-grid">
        <div class="micro-label">${translate("UPLOAD NEW ARTIFACTS (UP TO 25 MiB EACH)")}</div>
        <div id="vault-dropzone" class="dropzone" role="button" tabindex="0">
          <div class="mono small" style="color:var(--amber-bright);">${translate("DROP FILES HERE OR CLICK TO SELECT")}</div>
          <div class="small text-muted" style="margin-top:0.2rem;">
            ${translate("Any file type supported — SHA-256 checksums are computed automatically.")}
          </div>
          <input id="vault-files-input" type="file" multiple />
        </div>
        <div id="vault-queued-files" class="queued-files"></div>
        <div class="field-group">
          <label for="vault-upload-desc">${translate("Optional Description")}</label>
          <input id="vault-upload-desc" maxlength="240" placeholder="${escapeHtml(translate("e.g. Packet capture from compromised gateway"))}" />
        </div>
        <div>
          <button type="submit" class="btn btn-primary" id="btn-vault-upload">${translate("Upload & Attach Selected Files")}</button>
        </div>
      </form>

      <hr class="divider" />

      <form id="vault-external-form" class="form-grid">
        <div class="micro-label">${translate("OR ATTACH EXTERNAL MIRROR URL")}</div>
        <div class="form-row-2">
          <div class="field-group">
            <label for="ext-file-name">${translate("Display Filename")}</label>
            <input id="ext-file-name" required maxlength="180" placeholder="firmware-dump.tar.gz" class="mono" />
          </div>
          <div class="field-group">
            <label for="ext-file-url">${translate("Download URL")}</label>
            <input id="ext-file-url" type="url" required maxlength="500" placeholder="https://mirror.example.org/firmware.tar.gz" />
          </div>
        </div>
        <div class="field-group">
          <label for="ext-file-desc">${translate("Description (optional)")}</label>
          <input id="ext-file-desc" maxlength="240" placeholder="${escapeHtml(translate("External mirror for large VM image"))}" />
        </div>
        <div>
          <button type="submit" class="btn btn-sm">${translate("Attach External Link")}</button>
        </div>
      </form>
    `,
    (body) => {
      let queued = [];
      const dz = body.querySelector("#vault-dropzone");
      const inp = body.querySelector("#vault-files-input");
      const qWrap = body.querySelector("#vault-queued-files");

      const renderQueued = () => {
        qWrap.innerHTML = queued
          .map(
            (f, idx) => `
              <span class="member-chip">
                <span class="badge badge-file">${escapeHtml(fileKindBadge(f.name, f.type))}</span>
                ${escapeHtml(f.name)} (${escapeHtml(formatBytes(f.size))})
                <button type="button" class="chip-remove" data-vq-rm="${idx}">&times;</button>
              </span>
            `
          )
          .join("");
        qWrap.querySelectorAll("[data-vq-rm]").forEach((btn) => {
          btn.addEventListener("click", () => {
            queued.splice(Number(btn.dataset.vqRm), 1);
            renderQueued();
          });
        });
      };

      const addFiles = (list) => {
        for (const f of Array.from(list || [])) {
          if (f.size > MAX_CHALLENGE_FILE_BYTES) {
            showToast(translate("\"{name}\" exceeds 25 MiB limit.", { name: f.name }), "error");
            continue;
          }
          queued.push(f);
        }
        renderQueued();
      };

      dz.addEventListener("click", () => inp.click());
      dz.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          inp.click();
        }
      });
      dz.addEventListener("dragover", (e) => {
        e.preventDefault();
        dz.classList.add("is-over");
      });
      dz.addEventListener("dragleave", () => dz.classList.remove("is-over"));
      dz.addEventListener("drop", (e) => {
        e.preventDefault();
        dz.classList.remove("is-over");
        addFiles(e.dataTransfer?.files);
      });
      inp.addEventListener("change", () => {
        addFiles(inp.files);
        inp.value = "";
      });

      body.querySelectorAll("[data-vault-copy-hash]").forEach((btn) => {
        btn.addEventListener("click", () => copyText(btn.dataset.vaultCopyHash, translate("SHA-256 copied.")));
      });

      body.querySelectorAll("[data-vault-del-file]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = Number(btn.dataset.vaultDelFile);
          const ok = await confirmAction({
            title: translate("REMOVE ARTIFACT"),
            message: translate("Remove this file artifact from the challenge?"),
            confirmLabel: translate("Remove File"),
          });
          if (!ok) {
            await openManageFilesModal(challengeId);
            return;
          }
          try {
            await deleteChallengeFile(client, { path: { id } });
            showToast(translate("Artifact removed."), "info");
            await refreshAllData();
            await openManageFilesModal(challengeId);
          } catch (error) {
            showToast(apiErrorMessage(error, translate("Could not remove artifact")), "error");
          }
        });
      });

      body.querySelector("#vault-upload-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        if (queued.length === 0) {
          showToast(translate("Select or drop at least one file to upload."), "info");
          return;
        }
        const uploadBtn = body.querySelector("#btn-vault-upload");
        const desc = body.querySelector("#vault-upload-desc").value.trim() || null;
        uploadBtn.disabled = true;
        uploadBtn.textContent = translate("Uploading…");
        try {
          const count = await uploadAndAttachChallengeFiles(challengeId, queued, desc);
          showToast(plural("Attached {count} file.", "Attached {count} files.", count), "success");
          await refreshAllData();
          await openManageFilesModal(challengeId);
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Upload failed")), "error");
          uploadBtn.disabled = false;
          uploadBtn.textContent = translate("Upload & Attach Selected Files");
        }
      });

      body.querySelector("#vault-external-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await createChallengeFile(client, {
            body: {
              challenge_id: challengeId,
              file_name: body.querySelector("#ext-file-name").value.trim(),
              download_url: body.querySelector("#ext-file-url").value.trim(),
              object_key: null,
              content_type: "application/octet-stream",
              size_bytes: 0,
              sha256: null,
              description: body.querySelector("#ext-file-desc").value.trim() || null,
            },
          });
          showToast(translate("External artifact link attached."), "success");
          await refreshAllData();
          await openManageFilesModal(challengeId);
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Could not attach external link")), "error");
        }
      });
    }
  );
}

function openEditFlagModal(challengeId, secretId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  const existing = state.secrets.find((s) => s.id === secretId || s.challenge_id === challengeId);
  openModal(
    translate("SECRET VAULT // {value}", { value: ch?.title || `#${challengeId}` }),
    `
      <form id="edit-flag-form" class="form-grid">
        <div class="field-group">
          <label for="secret-flag-val">${translate("Flag Value (Admin-Only)")}</label>
          <input id="secret-flag-val" required minlength="4" class="mono" value="${escapeHtml(
            existing?.flag_value || ""
          )}" placeholder="FLAG{...}" />
        </div>
        <div class="field-group">
          <label for="secret-notes-val">${translate("Organizer Notes")}</label>
          <textarea id="secret-notes-val">${escapeHtml(existing?.solution_notes || "")}</textarea>
        </div>
        <button type="submit" class="btn btn-primary">${
          existing ? translate("Update Secret Flag") : translate("Store Secret Flag")
        }</button>
      </form>
    `,
    (body) => {
      body.querySelector("#edit-flag-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const flagValue = body.querySelector("#secret-flag-val").value.trim();
        const notes = body.querySelector("#secret-notes-val").value.trim() || null;
        try {
          if (existing?.id) {
            await updateChallengeSecret(client, {
              path: { id: existing.id },
              body: { challenge_id: challengeId, flag_value: flagValue, solution_notes: notes },
            });
          } else {
            await createChallengeSecret(client, {
              body: { challenge_id: challengeId, flag_value: flagValue, solution_notes: notes },
            });
          }
          closeModal();
          showToast(translate("Secret flag updated."), "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Could not save secret flag")), "error");
        }
      });
    }
  );
}

function openAddHintModal(challengeId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  openModal(
    translate("INTEL HINT // {value}", { value: ch?.title || `#${challengeId}` }),
    `
      <form id="hint-form" class="form-grid">
        <div class="field-group">
          <label for="hint-title">${translate("Hint Title")}</label>
          <input id="hint-title" required minlength="2" maxlength="120" placeholder="${escapeHtml(translate("Inspect headers"))}" />
        </div>
        <div class="field-group">
          <label for="hint-body">${translate("Hint Body")}</label>
          <textarea id="hint-body" required minlength="2" maxlength="2000"></textarea>
        </div>
        <div class="field-group">
          <label for="hint-order">${translate("Order")}</label>
          <input id="hint-order" type="number" min="1" max="50" value="1" required />
        </div>
        <button type="submit" class="btn btn-primary">${translate("Attach Hint")}</button>
      </form>
    `,
    (body) => {
      body.querySelector("#hint-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await createChallengeHint(client, {
            body: {
              challenge_id: challengeId,
              title: body.querySelector("#hint-title").value.trim(),
              body: body.querySelector("#hint-body").value.trim(),
              sort_order: Number(body.querySelector("#hint-order").value),
            },
          });
          closeModal();
          showToast(translate("Hint attached."), "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, translate("Could not attach hint")), "error");
        }
      });
    }
  );
}

function openSecretsModal() {
  openModal(
    translate("SECRET VAULT // ADMIN-ONLY CHALLENGE FLAGS"),
    `
      <p class="small text-muted" style="margin:0;">
        ${translate("Only organizers can view the correct flags.")}
      </p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>${translate("Target")}</th>
              <th>${translate("Flag Value")}</th>
            </tr>
          </thead>
          <tbody>
            ${
              state.secrets.length === 0
                ? `<tr><td colspan="2" class="text-muted">${translate("No secrets configured yet.")}</td></tr>`
                : state.secrets
                    .map((sec) => {
                      const ch = state.challenges.find((c) => c.id === sec.challenge_id);
                      return `
                        <tr>
                          <td>${escapeHtml(ch?.title || translate("Challenge #{id}", { id: String(sec.challenge_id) }))}</td>
                          <td class="mono" style="color:var(--amber-bright);">${escapeHtml(sec.flag_value)}</td>
                        </tr>
                      `;
                    })
                    .join("")
            }
          </tbody>
        </table>
      </div>
    `
  );
}

async function seedStarterCtfEvent() {
  const starterSlug = "nordic-cyber-ops-2026";
  if (state.events.some((e) => e.slug === starterSlug)) {
    showToast(translate("Starter operation 'Nordic Cyber Ops 2026' is already deployed."), "info");
    return;
  }

  try {
    const pack = await getStarterPack(client, { path: { id: 1 } });
    const starterChallenges = JSON.parse(pack.payload);
    await createEvent(client, {
      body: {
        slug: starterSlug,
        title: "Nordic Cyber Ops 2026",
        summary: translate("Practice event with six starter challenges. Their answers are published with the FlagForge example."),
        description:
          translate("Welcome to Nordic Cyber Ops 2026!\n\nForm a squad (up to 4 operators), register for this operation, and capture flags in `FLAG{...}` format. Flags are verified server-side via declarative VSR SQL policies, and counters update atomically."),
        status: "live",
        starts_at: "2026-12-01 00:00 UTC",
        ends_at: "2027-01-31 23:59 UTC",
        max_team_size: 4,
      },
    });

    const evLookup = await listEvent(client, { query: { filter_slug: starterSlug, limit: 1 } });
    const eventId = evLookup.items?.[0]?.id;
    if (!eventId) throw new UserFacingError(translate("Failed to resolve created starter event"));

    await createAnnouncement(client, {
      body: {
        event_id: eventId,
        title: translate("Arena is LIVE — Welcome Operators!"),
        body: translate("All 6 opening targets are live. Create or join a squad in NETWORK, click `Register` on this event, then submit flags inside CHALLENGES."),
        pinned: true,
      },
    });

    for (const item of starterChallenges) {
      await createChallenge(client, {
        body: {
          event_id: eventId,
          slug: item.slug,
          title: item.title,
          category: item.category,
          difficulty: item.difficulty,
          points: item.points,
          status: "published",
          prompt: item.prompt,
          connection_info: item.connection_info,
          attachment_url: null,
          author_handle: item.author_handle,
          solve_count: 0,
        },
      });
      const chLookup = await listChallenge(client, { query: { filter_slug: item.slug, limit: 1 } });
      const chId = chLookup.items?.[0]?.id;
      if (chId) {
        await createChallengeSecret(client, {
          body: {
            challenge_id: chId,
            flag_value: item.flag,
            solution_notes: translate("Starter pack challenge"),
          },
        });
        await createChallengeHint(client, {
          body: {
            challenge_id: chId,
            title: item.hintTitle,
            body: item.hintBody,
            sort_order: 1,
          },
        });
      }
    }

    state.selectedEventId = eventId;
    showToast(translate("Deployed 'Nordic Cyber Ops 2026' with 6 playable targets."), "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, translate("Failed to seed starter event")), "error");
  }
}

/* ─────────────────────────────── Bootstrap ──────────────────────────────── */

function bindGlobalListeners() {
  document.querySelectorAll(".side-link").forEach((tab) => {
    tab.addEventListener("click", () => setView(tab.dataset.view));
  });

  document.getElementById("brand-home").addEventListener("click", () => setView("events"));
  document.getElementById("brand-home").addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") setView("events");
  });

  document.getElementById("mobile-brand-home")?.addEventListener("click", () => setView("events"));
  document.getElementById("mobile-brand-home")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") setView("events");
  });

  document.getElementById("btn-sidebar-collapse")?.addEventListener("click", () => {
    applySidebarCollapsed(!isSidebarCollapsed());
  });

  document.getElementById("btn-mobile-menu")?.addEventListener("click", () => {
    const isOpen = document.getElementById("app")?.classList.contains("is-mobile-nav-open");
    setMobileNavOpen(!isOpen);
  });

  document.getElementById("btn-mobile-close")?.addEventListener("click", () => setMobileNavOpen(false));
  document.getElementById("mobile-nav-backdrop")?.addEventListener("click", () => setMobileNavOpen(false));

  mobileNavLayout.addEventListener("change", () => setMobileNavOpen(false));
  setMobileNavOpen(false);

  if (localStorage.getItem(STORAGE_NAV_COLLAPSED_KEY) === "1") {
    applySidebarCollapsed(true);
  }

  document.getElementById("active-team-select").addEventListener("change", (e) => {
    state.activeTeamId = Number(e.target.value) || null;
    if (state.activeTeamId) {
      localStorage.setItem(STORAGE_TEAM_KEY, String(state.activeTeamId));
    }
    renderCurrentView();
  });

  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "modal-backdrop") closeModal();
  });

  document.getElementById("btn-live-sync")?.addEventListener("click", () => {
    state.liveSync = !state.liveSync;
    localStorage.setItem(STORAGE_LIVE_SYNC_KEY, state.liveSync ? "1" : "0");
    applyLiveSyncUi();
    showToast(
      state.liveSync ? translate("Live telemetry sync enabled (15s interval).") : translate("Live telemetry sync paused."),
      "info"
    );
  });

  document.getElementById("btn-gpu-toggle")?.addEventListener("click", () => {
    state.gpuPaused = !state.gpuPaused;
    localStorage.setItem(STORAGE_GPU_PAUSED_KEY, state.gpuPaused ? "1" : "0");
    if (!state.gpuPaused && !bgEngine) {
      backgroundStarter?.();
    } else {
      bgEngine?.setPaused(state.gpuPaused);
    }
    applyGpuToggleUi();
  });

  window.addEventListener("hashchange", () => {
    if (!state.initialized) return;
    const route = parseHashRoute();
    if (route) applyHashRoute(route);
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeModal();
      setMobileNavOpen(false);
      return;
    }

    const activeTag = document.activeElement?.tagName;
    const isTyping =
      activeTag === "INPUT" ||
      activeTag === "TEXTAREA" ||
      activeTag === "SELECT" ||
      document.activeElement?.isContentEditable;

    if (e.key === "/" && !isTyping && !isModalOpen() && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      if (state.view !== "challenges") setView("challenges");
      requestAnimationFrame(() => {
        const search = document.getElementById("filter-search");
        if (search) {
          search.focus();
          search.select();
        }
      });
      return;
    }

    if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && isModalOpen() && activeChallengeModalId && !isTyping) {
      const btnId = e.key === "ArrowLeft" ? "btn-modal-prev-ch" : "btn-modal-next-ch";
      const btn = document.getElementById(btnId);
      if (btn && !btn.disabled) {
        e.preventDefault();
        btn.click();
      }
    }
  });
}

function initBackground() {
  const layer = document.getElementById("scene-background");
  const badge = document.getElementById("gpu-backend-badge");
  if (!layer || !badge) return;
  let started = false;
  async function start() {
    if (started || document.hidden || state.gpuPaused) return;
    started = true;
    document.removeEventListener("visibilitychange", start);
    try {
      const { createWebGpuBackground } = await import("./webgpu-bg.js");
      const canvas = document.createElement("canvas");
      canvas.id = "webgpu-bg";
      layer.replaceChildren(canvas);
      bgEngine = createWebGpuBackground(canvas, {
        onBackendReady: (label) => {
          gpuBackendLabel = label;
          bgEngine?.setPaused(state.gpuPaused);
          applyGpuToggleUi();
        },
      });
      bgEngine.setScene(state.view);
      bgEngine.setActivity(Math.min(1, state.solves.length / Math.max(1, state.publishedCount)));
    } catch {
      started = false;
      layer.replaceChildren();
      gpuBackendLabel = translate("STATIC BACKGROUND");
      applyGpuToggleUi();
    }
  }
  backgroundStarter = start;
  document.addEventListener("visibilitychange", start);
  if (!state.gpuPaused) start();
}

initLocalization();
initBackground();
initChartTooltips();
bindGlobalListeners();
applyLiveSyncUi();
applyGpuToggleUi();

const initialEventsEl = document.getElementById("view-events");
if (initialEventsEl) {
  initialEventsEl.innerHTML = renderSkeletonCards(3);
}

refreshAllData()
  .then(async () => {
    startBackgroundTimers();
    const initialRoute = parseHashRoute();
    if (initialRoute) {
      await applyHashRoute(initialRoute);
    } else {
      syncCurrentHash({ replace: true });
    }
  })
  .catch((error) => {
    showToast(apiErrorMessage(error, translate("Failed to connect to FlagForge API")), "error");
  });
