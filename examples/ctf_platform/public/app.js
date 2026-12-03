import {
  ApiError,
  ArchiveChallenge,
  EndEventEvent,
  GoLiveEvent,
  PublishChallenge,
  createAnnouncement,
  createChallenge,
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
  deleteSolve,
  deleteTeam,
  deleteTeamMember,
  getAccountRecord,
  getChallenge,
  getEvent,
  listAnnouncement,
  listChallenge,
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
  updateChallengeSecret,
  updateTeamInvite,
} from "./gen/client/index.js";
import { createWebGpuBackground } from "./webgpu-bg.js";
import {
  initChartTooltips,
  renderChallengeSolveRateChart,
  renderDomainPerformanceChart,
  renderLiveNetworkGraph,
  renderScoreProgressionChart,
  renderSolveVelocityChart,
  renderSquadMetricsChart,
} from "./charts.js";

const STORAGE_TOKEN_KEY = "flagforge_access_token";
const STORAGE_TEAM_KEY = "flagforge_active_team_id";
const STORAGE_HANDLE_KEY = "flagforge_player_handle";

const CATEGORIES = ["web", "crypto", "pwn", "rev", "forensics", "osint", "misc"];
const DIFFICULTIES = ["easy", "medium", "hard", "insane"];
const EVENT_STATUSES = ["draft", "upcoming", "live", "ended"];

let bgEngine = null;

const state = {
  view: "events",
  orgTab: "analytics",
  token: localStorage.getItem(STORAGE_TOKEN_KEY) || "",
  account: null,
  events: [],
  selectedEventId: null,
  selectedEventDetail: null,
  challenges: [],
  teams: [],
  teamMembers: [],
  teamInvites: [],
  registrations: [],
  solves: [],
  announcements: [],
  secrets: [],
  activeTeamId: Number(localStorage.getItem(STORAGE_TEAM_KEY) || 0) || null,
  playerHandle: localStorage.getItem(STORAGE_HANDLE_KEY) || "",
  filters: {
    category: "all",
    difficulty: "all",
    search: "",
    hideSolved: false,
    scoreboardEventId: "all",
    adminEventId: "all",
  },
};

const client = createClient({
  serverUrl: "/api",
  getAccessToken: () => state.token || null,
  fetch: (input, init = {}) => {
    const headers = new Headers(init.headers ?? undefined);
    if (state.token && !headers.has("authorization")) {
      headers.set("authorization", `Bearer ${state.token}`);
    }
    return globalThis.fetch(input, { ...init, headers });
  },
});

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderInlineCode(text) {
  return escapeHtml(text).replace(/`([^`]+)`/g, '<code class="inline-code">$1</code>');
}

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

function slugify(value) {
  return String(value || "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
}

function randomInviteCode() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return `FF-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;
}

function formatDate(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return String(value);
  return parsed.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function apiErrorMessage(error, fallback = "Request failed") {
  if (error instanceof ApiError) {
    const body = error.body;
    if (body && typeof body === "object" && "message" in body && body.message) {
      return `${body.message} (HTTP ${error.status})`;
    }
    return `${error.message} (HTTP ${error.status})`;
  }
  return error instanceof Error ? error.message : fallback;
}

function showToast(message, kind = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast is-${kind}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4600);
}

async function copyText(text, label = "Copied to clipboard") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label, "success");
  } catch {
    showToast(`Copy manually: ${text}`, "info");
  }
}

function openModal(title, htmlContent, bindEvents) {
  document.getElementById("modal-title").textContent = title;
  const body = document.getElementById("modal-body");
  body.innerHTML = htmlContent;
  document.getElementById("modal-backdrop").classList.remove("is-hidden");
  if (typeof bindEvents === "function") bindEvents(body);
}

function closeModal() {
  document.getElementById("modal-backdrop").classList.add("is-hidden");
  document.getElementById("modal-body").innerHTML = "";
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

async function loadSelectedEventDetail() {
  if (!state.selectedEventId) {
    state.selectedEventDetail = null;
    return;
  }
  try {
    state.selectedEventDetail = await getEvent(client, {
      path: { id: state.selectedEventId },
      query: { context: "detail" },
    });
  } catch {
    state.selectedEventDetail = null;
  }
}

async function hydrateAccount() {
  if (!state.token) {
    state.account = null;
    return;
  }
  try {
    state.account = await getAccountRecord(client);
  } catch {
    state.token = "";
    state.account = null;
    localStorage.removeItem(STORAGE_TOKEN_KEY);
  }
}

async function refreshAllData() {
  await hydrateAccount();

  const [eventsRes, challengesRes, teamsRes, membersRes, regsRes, solvesRes, announcementsRes] =
    await Promise.all([
      listEvent(client, { query: { limit: 100, sort: "id", order: "desc" } }),
      listChallenge(client, { query: { limit: 200, sort: "points", order: "asc" } }),
      listTeam(client, { query: { limit: 200, sort: "total_solves", order: "desc" } }),
      listTeamMember(client, { query: { limit: 200, sort: "id", order: "asc" } }),
      listEventRegistration(client, { query: { limit: 200, sort: "id", order: "desc" } }),
      listSolve(client, { query: { limit: 200, sort: "id", order: "asc" } }),
      listAnnouncement(client, { query: { limit: 100, sort: "id", order: "desc" } }),
    ]);

  state.events = eventsRes.items || [];
  state.challenges = challengesRes.items || [];
  state.teams = teamsRes.items || [];
  state.teamMembers = membersRes.items || [];
  state.registrations = regsRes.items || [];
  state.solves = solvesRes.items || [];
  state.announcements = announcementsRes.items || [];

  if (state.account) {
    try {
      const invitesRes = await listTeamInvite(client, { query: { limit: 100 } });
      state.teamInvites = invitesRes.items || [];
    } catch {
      state.teamInvites = [];
    }
  } else {
    state.teamInvites = [];
  }

  if (isAdmin()) {
    try {
      const secretsRes = await listChallengeSecret(client, { query: { limit: 200 } });
      state.secrets = secretsRes.items || [];
    } catch {
      state.secrets = [];
    }
  } else {
    state.secrets = [];
  }

  if (!state.selectedEventId || !state.events.some((e) => e.id === state.selectedEventId)) {
    state.selectedEventId = pickBestDefaultEventId(state.events);
  }

  await loadSelectedEventDetail();

  bgEngine?.setActivity(Math.min(1, state.solves.length / Math.max(1, state.challenges.length)));
  renderChrome();
  renderCurrentView();
}

function setView(viewName) {
  if (viewName === "organizer" && !isAdmin()) viewName = "events";
  state.view = viewName;
  bgEngine?.setScene(viewName);
  document.querySelectorAll(".side-link").forEach((tab) => {
    tab.classList.toggle("is-active", tab.dataset.view === viewName);
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("is-hidden", panel.id !== `view-${viewName}`);
  });
  renderCurrentView();
}

function renderChrome() {
  const organizerTab = document.getElementById("nav-organizer");
  organizerTab.classList.toggle("is-hidden", !isAdmin());

  const publishedCount = state.challenges.filter((c) => c.status === "published").length;
  document.getElementById("nav-count-events").textContent = state.events.length
    ? String(state.events.length).padStart(2, "0")
    : "";
  document.getElementById("nav-count-challenges").textContent = publishedCount
    ? String(publishedCount).padStart(2, "0")
    : "";
  document.getElementById("nav-count-teams").textContent = state.teams.length
    ? String(state.teams.length).padStart(2, "0")
    : "";

  const activeTeamWrap = document.getElementById("active-team-wrap");
  const activeTeamSelect = document.getElementById("active-team-select");
  const myTeams = getMyTeams();
  if (state.account && myTeams.length > 0) {
    const active = getActiveTeam();
    activeTeamWrap.classList.remove("is-hidden");
    activeTeamSelect.innerHTML = myTeams
      .map(
        (t) =>
          `<option value="${t.id}" ${t.id === active?.id ? "selected" : ""}>[${escapeHtml(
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
      <div class="operator-badge">
        <div class="micro-label">${isAdmin() ? "ADMIN OPERATOR" : "PLAYER SESSION"}</div>
        <div class="operator-email" title="${escapeHtml(state.account.email)}">${escapeHtml(
      state.account.email
    )}</div>
      </div>
      <button class="btn btn-sm" id="btn-logout">Sign Out</button>
    `;
    document.getElementById("btn-logout").addEventListener("click", handleLogout);
  } else {
    authEl.innerHTML = `
      <button class="btn btn-sm btn-primary" id="btn-open-register">Register Operator</button>
      <button class="btn btn-sm" id="btn-open-login">Sign In</button>
    `;
    document
      .getElementById("btn-open-login")
      .addEventListener("click", () => openAuthModal("login"));
    document
      .getElementById("btn-open-register")
      .addEventListener("click", () => openAuthModal("register"));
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
    case "organizer":
      renderOrganizerView();
      break;
  }
}

/* ─────────────────────────────── Auth Modal ─────────────────────────────── */

function openAuthModal(mode = "login") {
  const isRegister = mode === "register";
  openModal(
    isRegister ? "REGISTER // NEW OPERATOR" : "AUTHENTICATE // OPERATOR SIGN IN",
    `
      <form id="auth-form" class="form-grid">
        <div class="field-group">
          <label for="auth-email">Email</label>
          <input id="auth-email" type="email" required placeholder="operator@flagforge.local" autocomplete="email" />
        </div>
        <div class="field-group">
          <label for="auth-password">Password</label>
          <input id="auth-password" type="password" required minlength="8" placeholder="Minimum 8 characters" autocomplete="${
            isRegister ? "new-password" : "current-password"
          }" />
        </div>
        ${
          isRegister
            ? `<div class="field-group">
                <label for="auth-handle">Callsign / Handle</label>
                <input id="auth-handle" type="text" minlength="2" maxlength="48" placeholder="e.g. cyber_fox" value="${escapeHtml(
                  state.playerHandle
                )}" />
              </div>`
            : ""
        }
        <div class="card-actions">
          <button type="submit" class="btn btn-primary">${
            isRegister ? "Register &amp; Authenticate" : "Authenticate"
          }</button>
          <button type="button" class="btn" id="btn-switch-auth">
            ${isRegister ? "Have credentials? Sign In" : "New operator? Register"}
          </button>
        </div>
      </form>
    `,
    (body) => {
      body.querySelector("#btn-switch-auth").addEventListener("click", () => {
        openAuthModal(isRegister ? "login" : "register");
      });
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
          const authRes = await loginUser(client, { body: { email, password } });
          state.token = authRes.token;
          localStorage.setItem(STORAGE_TOKEN_KEY, state.token);
          closeModal();
          showToast(isRegister ? "Operator registered & authenticated." : "Session authenticated.", "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, "Authentication failed"), "error");
        }
      });
    }
  );
}

async function handleLogout() {
  try {
    await logoutUser(client);
  } catch {
    // Ignore expired session logout error
  }
  state.token = "";
  state.account = null;
  state.activeTeamId = null;
  localStorage.removeItem(STORAGE_TOKEN_KEY);
  localStorage.removeItem(STORAGE_TEAM_KEY);
  if (state.view === "organizer") state.view = "events";
  showToast("Session terminated.", "info");
  await refreshAllData();
}

/* ─────────────────────────────── Overview / Events View ────────────────────────────── */

function renderEventsView() {
  const container = document.getElementById("view-events");
  const activeTeam = getActiveTeam();
  const liveCount = state.events.filter((e) => e.status === "live").length;
  const publishedChallenges = state.challenges.filter((c) => c.status === "published").length;

  const selectedEvent =
    state.selectedEventDetail || state.events.find((e) => e.id === state.selectedEventId) || null;
  const eventAnnouncements = selectedEvent?.announcements?.length
    ? selectedEvent.announcements
    : state.announcements.filter((a) => a.event_id === selectedEvent?.id);

  container.innerHTML = `
    <section class="hud-panel overview-hero">
      <div>
        <div class="eyebrow">SYSTEM OVERVIEW</div>
        <h1 class="display-title">FLAGFORGE</h1>
        <p class="display-sub">ADVANCED CYBER CTF OPERATIONS</p>

        <div class="kpi-strip">
          <div class="kpi-item">
            <span class="kpi-label">EVENTS</span>
            <span class="kpi-value">${state.events.length}</span>
            <span class="kpi-delta">&#9650; ${liveCount} LIVE</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">CHALLENGES</span>
            <span class="kpi-value">${publishedChallenges}</span>
            <span class="kpi-delta">&#9650; PUBLISHED</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">TEAMS</span>
            <span class="kpi-value">${state.teams.length}</span>
            <span class="kpi-delta">${state.teamMembers.length} OPERATORS</span>
          </div>
          <div class="kpi-item">
            <span class="kpi-label">SOLVES</span>
            <span class="kpi-value">${state.solves.length}</span>
            <span class="kpi-delta">SQL-VERIFIED</span>
          </div>
        </div>

        <div class="card-actions">
          ${
            !state.account
              ? `<button class="btn btn-primary" id="hero-register">Register Operator</button>
                 <button class="btn" id="hero-login">Sign In</button>`
              : !activeTeam
                ? `<button class="btn btn-primary" id="hero-create-team">Form / Join Squad</button>`
                : `<button class="btn btn-primary" id="hero-open-challenges">Enter Challenge Matrix &rarr;</button>`
          }
          ${isAdmin() ? `<button class="btn" id="hero-open-studio">Open Lab Studio</button>` : ""}
          <a class="btn" href="/docs" target="_blank" rel="noreferrer">API Docs</a>
        </div>
      </div>

      <div class="hud-viewport-window" aria-hidden="true">
        <span class="hud-coord-tag">WEBGPU // ORBITAL TELEMETRY</span>
        <span class="hud-coord-tag">${liveCount} LIVE OP${liveCount === 1 ? "" : "S"} &middot; ${publishedChallenges} TARGETS &middot; ${state.solves.length} CAPTURES</span>
      </div>
    </section>

    ${
      state.solves.length > 0
        ? `<section class="viz-panel hud-panel" style="margin-bottom: 1.5rem;">
            <div class="section-header" style="margin-bottom:0.55rem;">
              <h2>LIVE CAPTURE VELOCITY // VERIFIED TELEMETRY</h2>
              <button class="btn btn-sm" id="btn-hero-open-analysis">Full Analysis &rarr;</button>
            </div>
            ${renderSolveVelocityChart({ solves: state.solves })}
          </section>`
        : ""
    }

    <div class="section-header">
      <h2>ACTIVE OPERATIONS // EVENTS</h2>
      <button class="btn btn-sm" id="btn-refresh-events">Sync Telemetry</button>
    </div>

    ${
      state.events.length === 0
        ? `<div class="empty-state">
            <p class="mono">NO OPERATIONS DEPLOYED</p>
            <p class="small">Authenticate as an admin operator and launch Lab Studio to seed or author events.</p>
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
                          <span class="badge badge-${escapeHtml(ev.status)}">${escapeHtml(ev.status)}</span>
                          <span>${escapeHtml(ev.slug)}</span>
                        </div>
                      </div>
                      <span class="points-tag">${ev.published_challenges ?? 0} CH</span>
                    </div>
                    <p class="text-secondary small" style="margin:0;">${escapeHtml(ev.summary)}</p>
                    <div class="card-meta">
                      <span>${escapeHtml(ev.starts_at)} &rarr; ${escapeHtml(ev.ends_at)}</span>
                    </div>
                    <div class="card-meta">
                      <span>${ev.registered_teams ?? 0} TEAMS</span>
                      <span>&middot;</span>
                      <span>${ev.total_solves ?? 0} SOLVES</span>
                      <span>&middot;</span>
                      <span>CAP ${ev.max_team_size}</span>
                    </div>
                    <div class="card-actions">
                      <button class="btn btn-sm btn-primary" data-enter-event="${ev.id}">
                        Enter Arena &rarr;
                      </button>
                      <button class="btn btn-sm" data-scoreboard-event="${ev.id}">
                        Analysis
                      </button>
                      ${
                        activeTeam && canRegister && !registered
                          ? `<button class="btn btn-sm btn-success" data-register-event="${ev.id}">
                              Register [${escapeHtml(activeTeam.tag)}]
                            </button>`
                          : registered
                            ? `<span class="badge badge-solved">REGISTERED</span>`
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
        <h2>MISSION BRIEFING // ${escapeHtml(selectedEvent.title)}</h2>
        <span class="badge badge-${escapeHtml(selectedEvent.status)}">${escapeHtml(selectedEvent.status)}</span>
      </div>
      <div class="grid-2">
        <div class="hud-panel">
          <div class="micro-label">DIRECTIVES &amp; RULES</div>
          <div class="prompt-box" style="margin-top:0.5rem;">${renderInlineCode(selectedEvent.description)}</div>
        </div>
        <div class="hud-panel">
          <div class="micro-label">LIVE TRANSMISSIONS (${eventAnnouncements.length})</div>
          ${
            eventAnnouncements.length === 0
              ? `<p class="text-muted small" style="margin-top:0.6rem;">No transmissions logged for this operation.</p>`
              : `<div class="announcement-list" style="margin-top:0.6rem;">
                  ${[...eventAnnouncements]
                    .sort((a, b) => Number(b.pinned) - Number(a.pinned) || (b.id ?? 0) - (a.id ?? 0))
                    .map(
                      (ann) => `
                        <div class="announcement-item ${ann.pinned ? "is-pinned" : ""}">
                          <div class="card-top">
                            <strong>${escapeHtml(ann.title)}</strong>
                            ${ann.pinned ? '<span class="badge badge-upcoming">PINNED</span>' : ""}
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
  container.querySelector("#btn-hero-open-analysis")?.addEventListener("click", () => setView("scoreboard"));
  container.querySelector("#btn-refresh-events")?.addEventListener("click", () => {
    bgEngine?.pulse(0.65);
    refreshAllData();
  });

  container.querySelectorAll("[data-select-event]").forEach((card) => {
    card.addEventListener("click", async (e) => {
      if (e.target.closest("button")) return;
      state.selectedEventId = Number(card.dataset.selectEvent);
      await loadSelectedEventDetail();
      renderEventsView();
    });
  });

  container.querySelectorAll("[data-enter-event]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      state.selectedEventId = Number(btn.dataset.enterEvent);
      await loadSelectedEventDetail();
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
    showToast("Form or join a squad before registering for an operation.", "error");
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
    showToast(`Squad [${activeTeam.tag}] registered for operation.`, "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, "Could not register squad"), "error");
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

  const solvedCount = eventChallenges.filter((c) => isChallengeSolvedByActiveTeam(c.id)).length;
  const totalPoints = eventChallenges.reduce((sum, c) => sum + Number(c.points || 0), 0);
  const earnedPoints = eventChallenges
    .filter((c) => isChallengeSolvedByActiveTeam(c.id))
    .reduce((sum, c) => sum + Number(c.points || 0), 0);
  const pct = eventChallenges.length ? Math.round((solvedCount / eventChallenges.length) * 100) : 0;

  const visibleChallenges = eventChallenges.filter((ch) => {
    if (state.filters.hideSolved && isChallengeSolvedByActiveTeam(ch.id)) return false;
    if (state.filters.category !== "all" && ch.category !== state.filters.category) return false;
    if (state.filters.difficulty !== "all" && ch.difficulty !== state.filters.difficulty) return false;
    if (state.filters.search) {
      const q = state.filters.search.toLowerCase();
      const hay = `${ch.title} ${ch.category} ${ch.prompt} ${ch.author_handle}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">CHALLENGE MATRIX ${activeEvent ? `// ${escapeHtml(activeEvent.title)}` : ""}</h1>
        <div class="view-subtitle">ISOLATED &middot; SERVER-VERIFIED &middot; ZERO FLAG LEAKAGE</div>
      </div>
      <div class="card-actions" style="margin:0; padding:0;">
        ${
          activeEvent && activeTeam && !isRegistered && ["upcoming", "live"].includes(activeEvent.status)
            ? `<button class="btn btn-success btn-sm" id="btn-reg-arena">Register [${escapeHtml(
                activeTeam.tag
              )}]</button>`
            : ""
        }
        <button class="btn btn-sm" id="btn-refresh-challenges">Refresh</button>
      </div>
    </div>

    ${
      activeEvent && eventChallenges.length > 0
        ? `<div class="arena-progress-bar">
            <div>
              <div class="micro-label">${
                activeTeam ? `SQUAD [${escapeHtml(activeTeam.tag)}] COMPLETION` : "ARENA COMPLETION"
              }</div>
              <div class="mono" style="font-size:1.15rem; color:var(--amber-bright);">
                ${solvedCount} / ${eventChallenges.length} CAPTURED &nbsp;&middot;&nbsp; ${earnedPoints} / ${totalPoints} PTS
              </div>
              <div class="small text-muted" style="margin-top:0.2rem;">
                Click any target card below to inspect mission payload, hints, and submit a flag.
              </div>
            </div>
            <div style="min-width:200px; flex:0.65;">
              <div style="display:flex; justify-content:space-between; margin-bottom:0.3rem;" class="mono small">
                <span class="text-muted">PROGRESS</span>
                <span style="color:var(--amber-bright);">${pct}%</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width:${pct}%"></div>
              </div>
            </div>
          </div>`
        : ""
    }

    <div class="pill-strip" aria-label="Filter by category">
      <button class="filter-pill ${state.filters.category === "all" ? "is-active" : ""}" data-cat-pill="all">
        ALL (${eventChallenges.length})
      </button>
      ${CATEGORIES.map((cat) => {
        const count = eventChallenges.filter((c) => c.category === cat).length;
        return `<button class="filter-pill ${
          state.filters.category === cat ? "is-active" : ""
        }" data-cat-pill="${cat}">${cat} (${count})</button>`;
      }).join("")}
    </div>

    <div class="filters-bar">
      <select id="filter-event" aria-label="Filter by event">
        ${state.events
          .map(
            (ev) =>
              `<option value="${ev.id}" ${ev.id === state.selectedEventId ? "selected" : ""}>${escapeHtml(
                ev.title
              )} (${escapeHtml(ev.status)} &middot; ${ev.published_challenges ?? 0} ch)</option>`
          )
          .join("")}
      </select>
      <select id="filter-difficulty" aria-label="Filter by difficulty">
        <option value="all">ALL DIFFICULTIES</option>
        ${DIFFICULTIES.map(
          (diff) =>
            `<option value="${diff}" ${state.filters.difficulty === diff ? "selected" : ""}>${diff.toUpperCase()}</option>`
        ).join("")}
      </select>
      <input
        id="filter-search"
        type="search"
        placeholder="SEARCH TARGETS, PAYLOADS, AUTHORS..."
        value="${escapeHtml(state.filters.search)}"
        style="min-width: 230px; flex: 1;"
      />
      <label class="checkbox-pill">
        <input id="filter-hide-solved" type="checkbox" ${state.filters.hideSolved ? "checked" : ""} />
        HIDE SOLVED
      </label>
    </div>

    ${
      visibleChallenges.length === 0
        ? `<div class="empty-state">
            <p class="mono">NO TARGETS MATCH CURRENT FILTER PARAMETERS</p>
            <p class="small">Switch operations or clear active filters.</p>
          </div>`
        : `<div class="grid-cards">
            ${visibleChallenges
              .map((ch) => {
                const solved = isChallengeSolvedByActiveTeam(ch.id);
                const snippet = ch.prompt.replace(/\s+/g, " ").trim();
                const preview = snippet.length > 136 ? `${snippet.slice(0, 136)}...` : snippet;
                return `
                  <article class="card challenge-card is-clickable ${solved ? "is-solved" : ""}" data-open-challenge="${ch.id}">
                    <div class="card-top">
                      <div>
                        <h3 class="card-title">${escapeHtml(ch.title)}</h3>
                        <div class="card-meta" style="margin-top:0.35rem;">
                          <span class="badge badge-category">${escapeHtml(ch.category)}</span>
                          <span class="badge badge-${escapeHtml(ch.difficulty)}">${escapeHtml(
                  ch.difficulty
                )}</span>
                          ${
                            ch.status !== "published"
                              ? `<span class="badge badge-${escapeHtml(ch.status)}">${escapeHtml(
                                  ch.status
                                )}</span>`
                              : ""
                          }
                          ${solved ? '<span class="badge badge-solved">CAPTURED</span>' : ""}
                        </div>
                      </div>
                      <div class="points-tag">${ch.points} PTS</div>
                    </div>
                    <p class="text-secondary small" style="margin:0;">
                      ${renderInlineCode(preview)}
                    </p>
                    <div class="card-footer-row">
                      <span>OP: ${escapeHtml(ch.author_handle)} &middot; ${ch.solve_count ?? 0} SOLVE${
                  ch.solve_count === 1 ? "" : "S"
                }</span>
                      <span class="card-cta">${solved ? "INSPECT &rarr;" : "ENGAGE &rarr;"}</span>
                    </div>
                  </article>
                `;
              })
              .join("")}
          </div>`
    }
  `;

  container.querySelector("#btn-refresh-challenges")?.addEventListener("click", () => refreshAllData());
  container.querySelector("#btn-reg-arena")?.addEventListener("click", async () => {
    if (activeEvent) await registerActiveTeamForEvent(activeEvent.id);
  });

  container.querySelectorAll("[data-cat-pill]").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.filters.category = pill.dataset.catPill;
      renderChallengesView();
    });
  });

  container.querySelector("#filter-event")?.addEventListener("change", async (e) => {
    state.selectedEventId = Number(e.target.value);
    await loadSelectedEventDetail();
    renderChallengesView();
  });
  container.querySelector("#filter-difficulty")?.addEventListener("change", (e) => {
    state.filters.difficulty = e.target.value;
    renderChallengesView();
  });
  container.querySelector("#filter-search")?.addEventListener("input", (e) => {
    state.filters.search = e.target.value;
    renderChallengesView();
  });
  container.querySelector("#filter-hide-solved")?.addEventListener("change", (e) => {
    state.filters.hideSolved = e.target.checked;
    renderChallengesView();
  });

  container.querySelectorAll("[data-open-challenge]").forEach((card) => {
    card.addEventListener("click", () => openChallengeModal(Number(card.dataset.openChallenge)));
  });
}

async function openChallengeModal(challengeId) {
  let detail;
  try {
    detail = await getChallenge(client, {
      path: { id: challengeId },
      query: { context: "detail" },
    });
  } catch (error) {
    showToast(apiErrorMessage(error, "Could not load challenge"), "error");
    return;
  }

  const eventObj = state.events.find((e) => e.id === detail.event_id);
  const activeTeam = getActiveTeam();
  const registered = activeTeam ? isTeamRegisteredForEvent(activeTeam.id, detail.event_id) : false;
  const solved = isChallengeSolvedByActiveTeam(detail.id);
  const challengeSolves = state.solves.filter((s) => s.challenge_id === detail.id);
  const hints = detail.hints || [];
  const isEventLive = eventObj?.status === "live";

  const canSubmit =
    Boolean(state.account) &&
    Boolean(activeTeam) &&
    registered &&
    !solved &&
    isEventLive &&
    detail.status === "published";

  openModal(
    `TARGET // ${detail.title} (${detail.points} PTS)`,
    `
      <div class="card-meta">
        <span class="badge badge-category">${escapeHtml(detail.category)}</span>
        <span class="badge badge-${escapeHtml(detail.difficulty)}">${escapeHtml(
      detail.difficulty
    )}</span>
        <span class="badge badge-${escapeHtml(detail.status)}">${escapeHtml(detail.status)}</span>
        ${solved ? '<span class="badge badge-solved">CAPTURED</span>' : ""}
        <span>AUTHOR: ${escapeHtml(detail.author_handle)}</span>
        <span>&middot;</span>
        <span>${detail.solve_count ?? 0} SOLVES</span>
      </div>

      <div class="prompt-box">${renderInlineCode(detail.prompt)}</div>

      ${
        detail.connection_info
          ? `<div class="code-box">
              <span>&gt; ${escapeHtml(detail.connection_info)}</span>
              <button class="btn btn-sm" id="btn-copy-conn" type="button">Copy</button>
            </div>`
          : ""
      }

      ${
        detail.attachment_url
          ? `<div class="small mono">ATTACHMENT: <a href="${escapeHtml(
              detail.attachment_url
            )}" target="_blank" rel="noreferrer">${escapeHtml(detail.attachment_url)}</a></div>`
          : ""
      }

      ${
        hints.length > 0
          ? `<div class="form-grid">
              <div class="micro-label">INTEL HINTS (${hints.length})</div>
              ${hints
                .map(
                  (h, idx) => `
                    <details class="hint-box">
                      <summary>HINT 0${idx + 1} // ${escapeHtml(h.title)}</summary>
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
          ${state.account ? "&#10003;" : "!"} OPERATOR
        </span>
        <span class="check-pill ${activeTeam ? "is-ok" : "is-missing"}">
          ${activeTeam ? "&#10003;" : "!"} SQUAD ${activeTeam ? `[${escapeHtml(activeTeam.tag)}]` : ""}
        </span>
        <span class="check-pill ${registered ? "is-ok" : "is-missing"}">
          ${registered ? "&#10003;" : "!"} REGISTERED
        </span>
        <span class="check-pill ${isEventLive ? "is-ok" : "is-missing"}">
          ${isEventLive ? "&#10003;" : "!"} OP ${escapeHtml(eventObj?.status || "unknown")}
        </span>
      </div>

      ${
        canSubmit
          ? `<form id="flag-submit-form" class="form-grid">
              <div class="form-row-2">
                <div class="field-group">
                  <label for="flag-input">&gt; Flag Payload</label>
                  <input id="flag-input" type="text" required placeholder="FLAG{...}" class="mono" autocomplete="off" />
                </div>
                <div class="field-group">
                  <label for="solver-handle-input">Operator Callsign</label>
                  <input id="solver-handle-input" type="text" required minlength="2" maxlength="48" value="${escapeHtml(
                    defaultHandle()
                  )}" />
                </div>
              </div>
              <div class="card-actions">
                <button type="submit" class="btn btn-primary">Verify &amp; Submit Flag [${escapeHtml(
                  activeTeam.tag
                )}]</button>
              </div>
            </form>`
          : `<div class="console-box">
              <div>
                ${
                  solved
                    ? `<span class="console-line-ok">[+] target already captured by squad [${escapeHtml(
                        activeTeam?.tag || ""
                      )}]</span>`
                    : !state.account
                      ? `<span class="console-line-amber">[!] authentication required to submit flags</span>`
                      : !activeTeam
                        ? `<span class="console-line-amber">[!] join or create a squad in NETWORK tab first</span>`
                        : !registered
                          ? `<span class="console-line-amber">[!] squad [${escapeHtml(
                              activeTeam.tag
                            )}] is not registered for "${escapeHtml(eventObj?.title || "event")}"</span>`
                          : `<span class="console-line-amber">[!] submissions locked unless event is LIVE and challenge is PUBLISHED</span>`
                }
              </div>
              <div class="card-actions" style="margin-top:0.65rem;">
                ${
                  !state.account
                    ? `<button class="btn btn-sm btn-primary" id="btn-modal-auth" type="button">Authenticate / Register</button>`
                    : ""
                }
                ${
                  state.account && !activeTeam
                    ? `<button class="btn btn-sm btn-primary" id="btn-modal-teams" type="button">Open Network / Teams</button>`
                    : ""
                }
                ${
                  activeTeam && !registered && eventObj && ["upcoming", "live"].includes(eventObj.status)
                    ? `<button class="btn btn-sm btn-success" id="btn-modal-register-event" type="button">
                        Register [${escapeHtml(activeTeam.tag)}] Now
                      </button>`
                    : ""
                }
              </div>
            </div>`
      }

      ${
        challengeSolves.length > 0
          ? `<div>
              <div class="micro-label">VERIFIED CAPTURES (${challengeSolves.length})</div>
              <div class="card-meta" style="margin-top:0.4rem;">
                ${challengeSolves
                  .slice(0, 14)
                  .map((s, idx) => {
                    const team = state.teams.find((t) => t.id === s.team_id);
                    const label = team ? `[${team.tag}] ${team.name}` : `Team #${s.team_id}`;
                    return `<span class="badge ${idx === 0 ? "badge-danger" : "badge-muted"}">
                      ${idx === 0 ? "FIRST BLOOD " : ""}${escapeHtml(label)} (${escapeHtml(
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
      body.querySelector("#btn-copy-conn")?.addEventListener("click", () => {
        copyText(detail.connection_info, "Command copied to clipboard.");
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
        const submittedFlag = body.querySelector("#flag-input").value.trim();
        const solverHandle = body.querySelector("#solver-handle-input").value.trim();
        state.playerHandle = solverHandle;
        localStorage.setItem(STORAGE_HANDLE_KEY, solverHandle);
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
          showToast(`[+] Flag accepted! +${detail.points} PTS awarded to [${activeTeam.tag}]`, "success");
          closeModal();
          await refreshAllData();
        } catch (error) {
          if (error instanceof ApiError && error.status === 403) {
            showToast("[!] Flag rejected by server policy verification.", "error");
          } else if (
            error instanceof ApiError &&
            (error.status === 409 ||
              String(error.message || "").toLowerCase().includes("unique constraint"))
          ) {
            showToast("Squad has already captured this target.", "info");
          } else {
            showToast(apiErrorMessage(error, "Flag submission failed"), "error");
          }
        }
      });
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
        name: `Team #${solve.team_id}`,
        tag: "TEAM",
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
  const completionRatio = maxScopePoints ? (topScore / maxScopePoints).toFixed(2) : "0.00";
  const recentSolves = [...filteredSolves].reverse().slice(0, 20);

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">SCOREBOARD ANALYSIS</h1>
        <div class="view-subtitle">RANKINGS &middot; POINT DISTRIBUTION &middot; FIRST BLOOD STREAM</div>
      </div>
      <div class="filters-bar" style="margin:0;">
        <select id="scoreboard-event-select" aria-label="Scoreboard event filter">
          <option value="all" ${filterEventId === null ? "selected" : ""}>ALL OPERATIONS (GLOBAL)</option>
          ${state.events
            .map(
              (ev) =>
                `<option value="${ev.id}" ${filterEventId === ev.id ? "selected" : ""}>${escapeHtml(
                  ev.title
                )}</option>`
            )
            .join("")}
        </select>
        <button class="btn btn-sm" id="btn-refresh-scoreboard">Refresh</button>
      </div>
    </div>

    <div class="split-with-rail">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.5rem;">SQUAD SCORE PROGRESSION OVER TIME (TOP 5)</div>
        ${renderScoreProgressionChart({
          solves: filteredSolves,
          teams: state.teams,
          maxPoints: maxScopePoints,
        })}
      </div>

      <aside class="rail-panel">
        <div class="rail-metric">
          <div class="micro-label">LEADER COMPLETION RATIO</div>
          <div class="rail-metric-val">${completionRatio}</div>
          <div class="progress-track" style="margin-top:0.45rem;">
            <div class="progress-fill" style="width:${Math.min(100, Math.round(Number(completionRatio) * 100))}%"></div>
          </div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">ARENA POINT POOL</div>
          <div class="rail-metric-val">${maxScopePoints} PTS</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">VERIFIED CAPTURES</div>
          <div class="rail-metric-val">${filteredSolves.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">RANKED SQUADS</div>
          <div class="rail-metric-val">${standings.length}</div>
        </div>
      </aside>
    </div>

    <div class="grid-2" style="margin-bottom:1.5rem;">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">DOMAIN POINT POOL VS. CAPTURED POINTS</div>
        ${renderDomainPerformanceChart({
          challenges: scopeChallenges,
          solves: filteredSolves,
          categories: CATEGORIES,
        })}
      </div>

      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">TARGET SOLVE DISTRIBUTION (${scopeChallenges.length} PUBLISHED)</div>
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
                      <span class="badge ${rank === 1 ? "badge-upcoming" : "badge-muted"}">RANK #0${rank}</span>
                      <span class="points-tag">${entry.points} PTS</span>
                    </div>
                    <h3 class="card-title">[${escapeHtml(entry.team.tag)}] ${escapeHtml(entry.team.name)}</h3>
                    <div class="small text-muted">${escapeHtml(entry.team.affiliation || "Independent")}</div>
                    <div class="card-meta">
                      <span>${entry.solves} SOLVES</span>
                      <span>&middot;</span>
                      <span>${entry.firstBloods} FIRST BLOODS</span>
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
      <h2>SQUAD LEADERBOARD</h2>
    </div>
    ${
      standings.length === 0
        ? `<div class="empty-state" style="margin-bottom:1.5rem;">
            <p class="mono">NO SQUADS RANKED FOR THIS SCOPE</p>
            <p class="small">Create a squad in the NETWORK tab and register for an operation.</p>
          </div>`
        : `<div class="table-wrap" style="margin-bottom: 1.75rem;">
            <table>
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Squad</th>
                  <th>Affiliation</th>
                  <th>Members</th>
                  <th>Solves</th>
                  <th>First Bloods</th>
                  <th>Points</th>
                  <th>Last Capture</th>
                </tr>
              </thead>
              <tbody>
                ${standings
                  .map((entry, idx) => {
                    const rank = idx + 1;
                    const rankStr = String(rank).padStart(2, "0");
                    return `
                      <tr>
                        <td class="rank-cell"><span class="badge ${
                          rank <= 3 ? "badge-upcoming" : "badge-muted"
                        }">#${rankStr}</span></td>
                        <td><strong>[${escapeHtml(entry.team.tag)}] ${escapeHtml(entry.team.name)}</strong></td>
                        <td class="text-muted">${escapeHtml(entry.team.affiliation || "—")}</td>
                        <td class="mono">${entry.team.member_count ?? 0}</td>
                        <td class="mono">${entry.solves}</td>
                        <td class="mono">${entry.firstBloods}</td>
                        <td class="points-tag">${entry.points}</td>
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
      <h2>CAPTURE TELEMETRY STREAM</h2>
    </div>
    ${
      recentSolves.length === 0
        ? `<div class="empty-state">No flag captures logged yet.</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Target</th>
                  <th>Squad</th>
                  <th>Operator</th>
                  <th>Points</th>
                  <th>Time</th>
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
                      isFirstBlood ? "FIRST BLOOD" : "VERIFIED"
                    }</span></td>
                        <td>${escapeHtml(ch?.title || `Challenge #${solve.challenge_id}`)}</td>
                        <td><strong>${
                          team ? `[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}` : `#${solve.team_id}`
                        }</strong></td>
                        <td class="mono">${escapeHtml(solve.solver_handle)}</td>
                        <td class="points-tag">+${solve.awarded_points}</td>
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

  container.querySelector("#scoreboard-event-select")?.addEventListener("change", (e) => {
    state.filters.scoreboardEventId = e.target.value;
    renderScoreboardView();
  });
  container.querySelector("#btn-refresh-scoreboard")?.addEventListener("click", () => refreshAllData());
}

/* ─────────────────────────────── Network / Teams View ─────────────────────────────── */

function renderTeamsView() {
  const container = document.getElementById("view-teams");
  const myTeams = getMyTeams();
  const uid = currentUserId();

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">SQUAD NETWORK TOPOLOGY</h1>
        <div class="view-subtitle">REAL-TIME ROSTER &middot; PRIVATE INVITE CHANNELS &middot; EVENT LINKS</div>
      </div>
      <button class="btn btn-sm" id="btn-refresh-teams">Refresh</button>
    </div>

    <div class="split-with-rail">
      <div class="viz-panel hud-panel">
        <div class="micro-label" style="margin-bottom:0.55rem;">LIVE OPERATION-TO-SQUAD REGISTRATION TOPOLOGY</div>
        ${renderLiveNetworkGraph({
          teams: state.teams,
          events: state.events,
          registrations: state.registrations,
          solves: state.solves,
        })}
      </div>

      <aside class="rail-panel">
        <div class="rail-metric">
          <div class="micro-label">ACTIVE SQUADS</div>
          <div class="rail-metric-val">${state.teams.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">ROSTER OPERATORS</div>
          <div class="rail-metric-val">${state.teamMembers.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">EVENT LINKS</div>
          <div class="rail-metric-val">${state.registrations.length}</div>
        </div>
        <div class="rail-metric">
          <div class="micro-label">TOTAL CAPTURES</div>
          <div class="rail-metric-val">${state.solves.length}</div>
        </div>
      </aside>
    </div>

    ${
      state.teams.length > 0
        ? `<div class="viz-panel hud-panel" style="margin-bottom:1.5rem;">
            <div class="micro-label" style="margin-bottom:0.65rem;">SQUAD PERFORMANCE &amp; ROSTER TELEMETRY</div>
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
            <p class="mono">OPERATOR AUTHENTICATION REQUIRED TO DEPLOY OR JOIN A SQUAD</p>
            <button class="btn btn-primary" id="teams-open-register">Register / Sign In</button>
          </div>`
        : `<div class="grid-2" style="margin-bottom: 1.5rem;">
            <div class="hud-panel">
              <div class="micro-label" style="margin-bottom:0.65rem;">DEPLOY NEW SQUAD</div>
              <form id="create-team-form" class="form-grid">
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-name">Squad Name</label>
                    <input id="team-name" required minlength="2" maxlength="64" placeholder="Null Pointer Wizards" />
                  </div>
                  <div class="field-group">
                    <label for="team-tag">Tag (2–12 chars)</label>
                    <input id="team-tag" required minlength="2" maxlength="12" placeholder="0xNPW" />
                  </div>
                </div>
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-handle">Captain Callsign</label>
                    <input id="team-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                  <div class="field-group">
                    <label for="team-affiliation">Affiliation</label>
                    <input id="team-affiliation" maxlength="120" placeholder="University / Lab" />
                  </div>
                </div>
                <div class="field-group">
                  <label for="team-bio">Bio</label>
                  <input id="team-bio" maxlength="500" placeholder="Pwn, crypto, and midnight telemetry" />
                </div>
                <button type="submit" class="btn btn-primary">Deploy Squad &amp; Issue Invite Key</button>
              </form>
            </div>

            <div class="hud-panel">
              <div class="micro-label" style="margin-bottom:0.4rem;">JOIN VIA PRIVATE INVITE KEY</div>
              <p class="small text-muted" style="margin:0 0 0.75rem;">
                Keys are verified server-side against <code class="inline-code">TeamInvite</code> and
                redacted from all public responses.
              </p>
              <form id="join-team-form" class="form-grid">
                <div class="field-group">
                  <label for="join-team-id">Target Squad</label>
                  <select id="join-team-id" required>
                    <option value="">Select squad...</option>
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
                    <label for="join-code">Private Invite Key</label>
                    <input id="join-code" required minlength="6" maxlength="64" class="mono" placeholder="FF-XXXX-XXXX-XXXX" />
                  </div>
                  <div class="field-group">
                    <label for="join-handle">Operator Callsign</label>
                    <input id="join-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                </div>
                <button type="submit" class="btn btn-success">Verify &amp; Join Squad</button>
              </form>
            </div>
          </div>`
    }

    ${
      myTeams.length > 0
        ? `
      <div class="section-header">
        <h2>ASSIGNED SQUADS (${myTeams.length})</h2>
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
                      ${isCaptain ? '<span class="badge badge-captain">CAPTAIN</span>' : '<span class="badge badge-info">MEMBER</span>'}
                      <span>${team.member_count ?? members.length} OPS</span>
                      <span>&middot;</span>
                      <span>${team.total_solves ?? 0} SOLVES</span>
                    </div>
                  </div>
                  ${
                    team.id === state.activeTeamId
                      ? '<span class="badge badge-solved">ACTIVE</span>'
                      : `<button class="btn btn-sm" data-set-active-team="${team.id}">Activate</button>`
                  }
                </div>

                ${
                  invite
                    ? `<div class="code-box">
                        <span>KEY: <strong>${escapeHtml(invite.code)}</strong></span>
                        <div style="display:flex; gap:0.35rem;">
                          <button class="btn btn-sm" data-copy-invite="${escapeHtml(invite.code)}">Copy</button>
                          ${
                            isCaptain
                              ? `<button class="btn btn-sm" data-rotate-invite="${invite.id}" data-team-id="${team.id}">Rotate</button>`
                              : ""
                          }
                        </div>
                      </div>`
                    : isCaptain
                      ? `<button class="btn btn-sm" data-create-invite="${team.id}">Issue Invite Key</button>`
                      : ""
                }

                <div>
                  <div class="micro-label">ROSTER</div>
                  <div class="card-meta">
                    ${members
                      .map(
                        (m) => `
                          <span class="badge ${m.role === "captain" ? "badge-captain" : "badge-muted"}">
                            ${escapeHtml(m.handle)} (${escapeHtml(m.role)})
                          </span>
                        `
                      )
                      .join("")}
                  </div>
                </div>

                <div>
                  <div class="micro-label">LINKED OPERATIONS</div>
                  <div class="card-meta">
                    ${
                      teamRegs.length === 0
                        ? '<span class="small text-muted">No operations registered</span>'
                        : teamRegs
                            .map((r) => {
                              const ev = state.events.find((e) => e.id === r.event_id);
                              return `<span class="badge badge-info">${escapeHtml(
                                ev?.title || `Event #${r.event_id}`
                              )}</span>`;
                            })
                            .join("")
                    }
                  </div>
                </div>

                <div class="card-actions">
                  ${
                    myMembership && !isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-leave-member="${myMembership.id}">Leave</button>`
                      : ""
                  }
                  ${
                    isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-delete-team="${team.id}">Disband</button>`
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
      <h2>REGISTERED SQUADS (${state.teams.length})</h2>
    </div>
    ${
      state.teams.length === 0
        ? `<div class="empty-state">No squads deployed yet.</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Squad</th>
                  <th>Affiliation</th>
                  <th>Operators</th>
                  <th>Captures</th>
                  <th>Brief</th>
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
        showToast(`Squad [${tag}] deployed! Invite key: ${inviteCode}`, "success");
      }
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not create squad"), "error");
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
      showToast("Squad invite verified. Roster updated.", "success");
      await refreshAllData();
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        showToast("[!] Invalid invite key.", "error");
      } else {
        showToast(apiErrorMessage(error, "Could not join squad"), "error");
      }
    }
  });

  container.querySelectorAll("[data-set-active-team]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTeamId = Number(btn.dataset.setActiveTeam);
      localStorage.setItem(STORAGE_TEAM_KEY, String(state.activeTeamId));
      renderChrome();
      renderTeamsView();
      showToast("Active squad switched.", "info");
    });
  });

  container.querySelectorAll("[data-copy-invite]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copyInvite, "Invite key copied."));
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
        showToast(`Invite key rotated: ${nextCode}`, "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not rotate invite key"), "error");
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
        showToast(`Invite key issued: ${nextCode}`, "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not issue invite key"), "error");
      }
    });
  });

  container.querySelectorAll("[data-leave-member]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await deleteTeamMember(client, { path: { id: Number(btn.dataset.leaveMember) } });
        showToast("Left squad.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not leave squad"), "error");
      }
    });
  });

  container.querySelectorAll("[data-delete-team]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const teamId = Number(btn.dataset.deleteTeam);
      if (!confirm("Disband this squad and remove its registrations/solves?")) return;
      try {
        await deleteTeam(client, { path: { id: teamId } });
        if (state.activeTeamId === teamId) {
          state.activeTeamId = null;
          localStorage.removeItem(STORAGE_TEAM_KEY);
        }
        showToast("Squad disbanded.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not disband squad"), "error");
      }
    });
  });
}

/* ──────────────────────────── Lab Studio / Organizer View ──────────────────────────── */

function renderOrganizerView() {
  const container = document.getElementById("view-organizer");
  if (!isAdmin()) {
    container.innerHTML = `<div class="empty-state">LAB STUDIO requires an authenticated admin operator.</div>`;
    return;
  }

  const tabs = [
    { id: "analytics", label: `TELEMETRY & ANALYTICS` },
    { id: "overview", label: `OPERATIONS (${state.events.length})` },
    { id: "create-event", label: "+ NEW EVENT" },
    { id: "create-challenge", label: "+ NEW TARGET" },
    { id: "challenges", label: `TARGETS & FLAGS (${state.challenges.length})` },
    { id: "comms", label: `COMMS & AUDIT (${state.solves.length})` },
  ];

  let bodyHtml = "";
  if (state.orgTab === "analytics") {
    const adminEventId =
      state.filters.adminEventId === "all" ? null : Number(state.filters.adminEventId);
    const scopedChallenges = adminEventId
      ? state.challenges.filter((c) => c.event_id === adminEventId)
      : state.challenges;
    const publishedScoped = scopedChallenges.filter((c) => c.status === "published");
    const draftScoped = scopedChallenges.filter((c) => c.status !== "published");
    const scopedSolves = adminEventId
      ? state.solves.filter((s) => s.event_id === adminEventId)
      : state.solves;
    const scopedRegs = adminEventId
      ? state.registrations.filter((r) => r.event_id === adminEventId)
      : state.registrations;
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
    const missingSecrets = scopedChallenges.filter(
      (c) => !state.secrets.some((s) => s.challenge_id === c.id)
    ).length;

    bodyHtml = `
      <div class="filters-bar" style="justify-content:space-between; margin-bottom:1.1rem;">
        <div style="display:flex; gap:0.65rem; align-items:center; flex-wrap:wrap;">
          <span class="micro-label" style="margin:0;">TELEMETRY SCOPE</span>
          <select id="admin-analytics-event" aria-label="Admin analytics event scope">
            <option value="all" ${adminEventId === null ? "selected" : ""}>ALL OPERATIONS (GLOBAL)</option>
            ${state.events
              .map(
                (ev) =>
                  `<option value="${ev.id}" ${adminEventId === ev.id ? "selected" : ""}>${escapeHtml(
                    ev.title
                  )} (${escapeHtml(ev.status)})</option>`
              )
              .join("")}
          </select>
        </div>
        <button class="btn btn-sm" id="btn-admin-refresh-analytics">Sync Live Telemetry</button>
      </div>

      <div class="kpi-grid-4">
        <div class="kpi-card">
          <span class="kpi-label">TARGETS (PUBLISHED / DRAFT)</span>
          <span class="kpi-value">${publishedScoped.length} <span class="small text-muted">/ ${draftScoped.length}</span></span>
          <span class="kpi-delta">${scopedPointPool} PTS POOL</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">VERIFIED CAPTURES</span>
          <span class="kpi-value">${scopedSolves.length}</span>
          <span class="kpi-delta">${awardedPts} PTS AWARDED &middot; ${avgSolveRatePct}% RATE</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">ACTIVE SQUADS / LINKS</span>
          <span class="kpi-value">${scopedTeams.length}</span>
          <span class="kpi-delta">${scopedRegs.length} REG &middot; ${state.teamMembers.length} OPERATORS</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">UNCRACKED TARGETS</span>
          <span class="kpi-value">${uncrackedCount}</span>
          <span class="kpi-delta">${
            missingSecrets > 0 ? `! ${missingSecrets} MISSING SECRET` : `${state.secrets.length} FLAGS ISOLATED`
          }</span>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:1.25rem;">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">CAPTURE VELOCITY &amp; CUMULATIVE TELEMETRY</div>
          ${renderSolveVelocityChart({ solves: scopedSolves })}
        </div>

        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">TOP SQUAD SCORE PROGRESSION</div>
          ${renderScoreProgressionChart({
            solves: scopedSolves,
            teams: state.teams,
            maxPoints: scopedPointPool,
          })}
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:1.25rem;">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">TARGET SOLVE RATE &amp; BOTTLENECK MONITOR (${scopedChallenges.length})</div>
          ${renderChallengeSolveRateChart({
            challenges: scopedChallenges,
            solves: scopedSolves,
            teams: state.teams,
            registeredCount: scopedTeams.length,
          })}
        </div>

        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.55rem;">DOMAIN POINT ALLOCATION VS. CAPTURES</div>
          ${renderDomainPerformanceChart({
            challenges: publishedScoped,
            solves: scopedSolves,
            categories: CATEGORIES,
          })}
        </div>
      </div>

      <div class="grid-2">
        <div class="viz-panel hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">SQUAD PERFORMANCE &amp; ROSTER DENSITY</div>
          ${renderSquadMetricsChart({
            teams: scopedTeams,
            solves: scopedSolves,
            registrations: scopedRegs,
          })}
        </div>

        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">LIVE TELEMETRY CONSOLE</div>
          <div class="console-box">
            <div>&gt; telemetry --scope ${adminEventId ? `event:${adminEventId}` : "global"}</div>
            <div class="console-line-ok">[+] runtime: flagforge_ctf (sqlx + declarative policies)</div>
            <div class="console-line-ok">[+] secret vault: ${state.secrets.length} flags isolated (admin-only)</div>
            <div class="console-line-amber">[+] live events: ${
              state.events.filter((e) => e.status === "live").length
            } / ${state.events.length} &middot; uncracked targets: ${uncrackedCount}</div>
            <div>[+] latest capture: ${
              latestSolve
                ? `#${latestSolve.id} by ${escapeHtml(latestSolve.solver_handle)} (+${latestSolve.awarded_points} PTS @ ${formatDate(
                    latestSolve.created_at
                  )})`
                : "awaiting first verified flag submission"
            }</div>
          </div>
          <div class="card-actions" style="margin-top:0.85rem;">
            <button class="btn btn-sm btn-primary" id="btn-seed-demo">Seed Starter CTF (6 Targets)</button>
            <button class="btn btn-sm" id="btn-view-secrets">Inspect Secret Vault (${state.secrets.length})</button>
          </div>
        </div>
      </div>
    `;
  } else if (state.orgTab === "overview") {
    bodyHtml = `
      <div class="grid-2">
        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.75rem;">DEPLOYED OPERATIONS</div>
          ${
            state.events.length === 0
              ? `<p class="text-muted small">No events yet. Use the console to seed the 6-target starter operation.</p>`
              : `<div class="form-grid">
                  ${state.events
                    .map(
                      (ev) => `
                        <div class="announcement-item">
                          <div class="card-top">
                            <div>
                              <strong>${escapeHtml(ev.title)}</strong>
                              <div class="card-meta" style="margin-top:0.25rem;">
                                <span class="badge badge-${escapeHtml(ev.status)}">${escapeHtml(ev.status)}</span>
                                <span>${ev.published_challenges ?? 0} CH</span>
                                <span>&middot;</span>
                                <span>${ev.total_solves ?? 0} SOLVES</span>
                              </div>
                            </div>
                            <div style="display:flex; gap:0.35rem;">
                              ${
                                ev.status !== "live"
                                  ? `<button class="btn btn-sm btn-success" data-ev-live="${ev.id}">Go Live</button>`
                                  : ""
                              }
                              ${
                                ev.status !== "ended"
                                  ? `<button class="btn btn-sm btn-danger" data-ev-end="${ev.id}">End</button>`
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
          <div class="micro-label" style="margin-bottom:0.65rem;">LAB CONSOLE</div>
          <div class="console-box">
            <div>&gt; status --engine flagforge_ctf</div>
            <div class="console-line-ok">[+] sqlx runtime: READY</div>
            <div class="console-line-ok">[+] challenge_secret isolation: ENFORCED (ADMIN-ONLY)</div>
            <div class="console-line-amber">[+] tracked secrets: ${state.secrets.length} &middot; active events: ${
      state.events.filter((e) => e.status === "live").length
    }</div>
            <div>&gt; _</div>
          </div>
          <div class="card-actions" style="margin-top:0.9rem;">
            <button class="btn btn-primary" id="btn-seed-demo">Seed Starter CTF (6 Targets)</button>
            <button class="btn" id="btn-view-secrets">Inspect Secret Flags (${state.secrets.length})</button>
          </div>
        </div>
      </div>
    `;
  } else if (state.orgTab === "create-event") {
    bodyHtml = `
      <div class="hud-panel" style="max-width:740px;">
        <div class="micro-label" style="margin-bottom:0.75rem;">AUTHOR NEW CTF EVENT</div>
        <form id="org-event-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-title">Event Title</label>
              <input id="ev-title" required minlength="3" maxlength="140" placeholder="Winter Cyber Cup 2026" />
            </div>
            <div class="field-group">
              <label for="ev-slug">Slug</label>
              <input id="ev-slug" required minlength="2" maxlength="80" class="mono" placeholder="winter-cyber-cup-2026" />
            </div>
          </div>
          <div class="field-group">
            <label for="ev-summary">Summary</label>
            <input id="ev-summary" required minlength="3" maxlength="280" placeholder="48-hour Jeopardy CTF for security squads." />
          </div>
          <div class="field-group">
            <label for="ev-desc">Directives / Rules</label>
            <textarea id="ev-desc" required minlength="3" placeholder="Flag format: FLAG{...}."></textarea>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-starts">Starts At</label>
              <input id="ev-starts" required value="2026-12-01 12:00 UTC" />
            </div>
            <div class="field-group">
              <label for="ev-ends">Ends At</label>
              <input id="ev-ends" required value="2026-12-31 23:59 UTC" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ev-status">Status</label>
              <select id="ev-status">
                ${EVENT_STATUSES.map(
                  (st) => `<option value="${st}" ${st === "live" ? "selected" : ""}>${st.toUpperCase()}</option>`
                ).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ev-max-team">Max Squad Size</label>
              <input id="ev-max-team" type="number" min="1" max="32" value="4" required />
            </div>
          </div>
          <button type="submit" class="btn btn-primary">Deploy Event</button>
        </form>
      </div>
    `;
  } else if (state.orgTab === "create-challenge") {
    bodyHtml = `
      <div class="hud-panel" style="max-width:780px;">
        <div class="micro-label" style="margin-bottom:0.75rem;">AUTHOR CUSTOM TARGET + SECRET FLAG</div>
        <form id="org-challenge-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-event">Event</label>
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
              <label for="ch-title">Target Title</label>
              <input id="ch-title" required minlength="2" maxlength="140" placeholder="Cookie Jar Overflow" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-category">Domain</label>
              <select id="ch-category">
                ${CATEGORIES.map((c) => `<option value="${c}">${c.toUpperCase()}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-difficulty">Difficulty</label>
              <select id="ch-difficulty">
                ${DIFFICULTIES.map((d) => `<option value="${d}">${d.toUpperCase()}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-points">Points</label>
              <input id="ch-points" type="number" min="10" max="5000" value="250" required />
            </div>
          </div>
          <div class="field-group">
            <label for="ch-prompt">Mission Prompt (supports inline \`code\`)</label>
            <textarea id="ch-prompt" required minlength="5" placeholder="Describe the vulnerability, target, and objective..."></textarea>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-conn">Connection Info (optional)</label>
              <input id="ch-conn" class="mono" placeholder="nc challenge.local 31337" />
            </div>
            <div class="field-group">
              <label for="ch-author">Author Callsign</label>
              <input id="ch-author" required value="${escapeHtml(defaultHandle())}" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-flag">Secret Flag (Admin-Only ChallengeSecret)</label>
              <input id="ch-flag" required minlength="4" class="mono" placeholder="FLAG{custom_secret_flag}" />
            </div>
            <div class="field-group">
              <label for="ch-status">Status</label>
              <select id="ch-status">
                <option value="published" selected>PUBLISHED</option>
                <option value="draft">DRAFT</option>
              </select>
            </div>
          </div>
          <div class="field-group">
            <label for="ch-hint">Optional First Hint</label>
            <input id="ch-hint" placeholder="Optional intel hint..." />
          </div>
          <button type="submit" class="btn btn-primary" ${
            state.events.length === 0 ? "disabled" : ""
          }>Deploy Target</button>
        </form>
      </div>
    `;
  } else if (state.orgTab === "challenges") {
    bodyHtml = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Target</th>
              <th>Operation</th>
              <th>Domain</th>
              <th>Points</th>
              <th>Status</th>
              <th>Solves</th>
              <th>Controls</th>
            </tr>
          </thead>
          <tbody>
            ${
              state.challenges.length === 0
                ? `<tr><td colspan="7" class="text-muted">No targets authored yet.</td></tr>`
                : state.challenges
                    .map((ch) => {
                      const ev = state.events.find((e) => e.id === ch.event_id);
                      const secret = state.secrets.find((s) => s.challenge_id === ch.id);
                      return `
                        <tr>
                          <td><strong>${escapeHtml(ch.title)}</strong></td>
                          <td class="small text-muted">${escapeHtml(ev?.title || `#${ch.event_id}`)}</td>
                          <td><span class="badge badge-category">${escapeHtml(ch.category)}</span></td>
                          <td class="points-tag">${ch.points}</td>
                          <td><span class="badge badge-${escapeHtml(ch.status)}">${escapeHtml(
                        ch.status
                      )}</span></td>
                          <td class="mono">${ch.solve_count ?? 0}</td>
                          <td>
                            <div style="display:flex; gap:0.35rem; flex-wrap:wrap;">
                              ${
                                ch.status !== "published"
                                  ? `<button class="btn btn-sm btn-success" data-ch-publish="${ch.id}">Publish</button>`
                                  : `<button class="btn btn-sm" data-ch-archive="${ch.id}">Archive</button>`
                              }
                              <button class="btn btn-sm" data-ch-add-hint="${ch.id}">+ Hint</button>
                              <button class="btn btn-sm" data-ch-edit-flag="${ch.id}" data-secret-id="${
                        secret?.id ?? ""
                      }">Flag</button>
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
          <div class="micro-label" style="margin-bottom:0.65rem;">BROADCAST ANNOUNCEMENT</div>
          <form id="org-announcement-form" class="form-grid">
            <div class="form-row-2">
              <div class="field-group">
                <label for="ann-event">Operation</label>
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
                <label for="ann-title">Title</label>
                <input id="ann-title" required minlength="3" maxlength="140" placeholder="Wave 2 unlocked" />
              </div>
            </div>
            <div class="field-group">
              <label for="ann-body">Transmission</label>
              <textarea id="ann-body" required minlength="3"></textarea>
            </div>
            <label class="checkbox-pill">
              <input id="ann-pinned" type="checkbox" checked /> PIN TRANSMISSION
            </label>
            <button type="submit" class="btn btn-primary" ${
              state.events.length === 0 ? "disabled" : ""
            }>Broadcast</button>
          </form>
        </div>

        <div class="hud-panel">
          <div class="micro-label" style="margin-bottom:0.65rem;">ACTIVE TRANSMISSIONS (${state.announcements.length})</div>
          ${
            state.announcements.length === 0
              ? `<p class="text-muted small">No transmissions logged.</p>`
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
                            <button class="btn btn-sm btn-danger" data-del-ann="${ann.id}">Delete</button>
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
        <h2>CAPTURE AUDIT LOG (${state.solves.length})</h2>
      </div>
      ${
        state.solves.length === 0
          ? `<div class="empty-state">No solves recorded yet.</div>`
          : `<div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Squad</th>
                    <th>Target</th>
                    <th>Operator</th>
                    <th>Points</th>
                    <th>Control</th>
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
                          <td class="points-tag">${s.awarded_points}</td>
                          <td><button class="btn btn-sm btn-danger" data-revoke-solve="${s.id}">Revoke</button></td>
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
        <h1 class="view-title">FLAGFORGE // LAB STUDIO</h1>
        <div class="view-subtitle">ISOLATED &middot; ADMIN-CONTROLLED &middot; CHALLENGE AUTHORING</div>
      </div>
      <div class="card-actions" style="margin:0; padding:0;">
        <button class="btn btn-sm btn-primary" id="btn-seed-demo-top">Seed Starter Event</button>
        <button class="btn btn-sm" id="btn-view-secrets-top">Secret Vault (${state.secrets.length})</button>
      </div>
    </div>

    <div class="subtabs">
      ${tabs
        .map(
          (t) =>
            `<button class="subtab ${state.orgTab === t.id ? "is-active" : ""}" data-org-tab="${
              t.id
            }">${escapeHtml(t.label)}</button>`
        )
        .join("")}
    </div>

    ${bodyHtml}
  `;

  container.querySelectorAll("[data-org-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.orgTab = btn.dataset.orgTab;
      renderOrganizerView();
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

  container.querySelector("#btn-seed-demo")?.addEventListener("click", seedStarterCtfEvent);
  container.querySelector("#btn-seed-demo-top")?.addEventListener("click", seedStarterCtfEvent);
  container.querySelector("#btn-view-secrets")?.addEventListener("click", openSecretsModal);
  container.querySelector("#btn-view-secrets-top")?.addEventListener("click", openSecretsModal);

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
      showToast("Operation deployed.", "success");
      state.orgTab = "overview";
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not create event"), "error");
    }
  });

  container.querySelector("#org-challenge-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const eventId = Number(container.querySelector("#ch-event").value);
    const title = container.querySelector("#ch-title").value.trim();
    const slug = `${slugify(title)}-${Math.floor(1000 + Math.random() * 9000)}`;
    const flagValue = container.querySelector("#ch-flag").value.trim();
    const hintText = container.querySelector("#ch-hint").value.trim();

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
      if (created?.id) {
        await createChallengeSecret(client, {
          body: {
            challenge_id: created.id,
            flag_value: flagValue,
            solution_notes: "Authored in Lab Studio",
          },
        });
        if (hintText) {
          await createChallengeHint(client, {
            body: {
              challenge_id: created.id,
              title: "Operator Intel",
              body: hintText,
              sort_order: 1,
            },
          });
        }
      }
      showToast(`Target "${title}" deployed with isolated secret flag.`, "success");
      state.orgTab = "challenges";
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not create challenge"), "error");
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
      showToast("Transmission broadcasted.", "success");
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not publish announcement"), "error");
    }
  });

  container.querySelectorAll("[data-ev-live]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await GoLiveEvent(client, { path: { id: Number(btn.dataset.evLive) } });
        showToast("Operation is now LIVE.", "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not start operation"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ev-end]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await EndEventEvent(client, { path: { id: Number(btn.dataset.evEnd) } });
        showToast("Operation ended.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not end operation"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-publish]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await PublishChallenge(client, { path: { id: Number(btn.dataset.chPublish) } });
        showToast("Target published.", "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not publish target"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-archive]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await ArchiveChallenge(client, { path: { id: Number(btn.dataset.chArchive) } });
        showToast("Target archived.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not archive target"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-add-hint]").forEach((btn) => {
    btn.addEventListener("click", () => openAddHintModal(Number(btn.dataset.chAddHint)));
  });

  container.querySelectorAll("[data-ch-edit-flag]").forEach((btn) => {
    btn.addEventListener("click", () =>
      openEditFlagModal(Number(btn.dataset.chEditFlag), Number(btn.dataset.secretId) || null)
    );
  });

  container.querySelectorAll("[data-del-ann]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await deleteAnnouncement(client, { path: { id: Number(btn.dataset.delAnn) } });
        showToast("Transmission deleted.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not delete transmission"), "error");
      }
    });
  });

  container.querySelectorAll("[data-revoke-solve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const solveId = Number(btn.dataset.revokeSolve);
      if (!confirm("Revoke this solve? Atomic counters will decrement automatically.")) return;
      try {
        await deleteSolve(client, { path: { id: solveId } });
        showToast("Solve revoked and counters decremented.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not revoke solve"), "error");
      }
    });
  });
}

function openEditFlagModal(challengeId, secretId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  const existing = state.secrets.find((s) => s.id === secretId || s.challenge_id === challengeId);
  openModal(
    `SECRET VAULT // ${ch?.title || `#${challengeId}`}`,
    `
      <form id="edit-flag-form" class="form-grid">
        <div class="field-group">
          <label for="secret-flag-val">Flag Value (Admin-Only)</label>
          <input id="secret-flag-val" required minlength="4" class="mono" value="${escapeHtml(
            existing?.flag_value || ""
          )}" placeholder="FLAG{...}" />
        </div>
        <div class="field-group">
          <label for="secret-notes-val">Organizer Notes</label>
          <textarea id="secret-notes-val">${escapeHtml(existing?.solution_notes || "")}</textarea>
        </div>
        <button type="submit" class="btn btn-primary">${
          existing ? "Update Secret Flag" : "Store Secret Flag"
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
          showToast("Secret flag updated.", "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, "Could not save secret flag"), "error");
        }
      });
    }
  );
}

function openAddHintModal(challengeId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  openModal(
    `INTEL HINT // ${ch?.title || `#${challengeId}`}`,
    `
      <form id="hint-form" class="form-grid">
        <div class="field-group">
          <label for="hint-title">Hint Title</label>
          <input id="hint-title" required minlength="2" maxlength="120" placeholder="Inspect headers" />
        </div>
        <div class="field-group">
          <label for="hint-body">Hint Body</label>
          <textarea id="hint-body" required minlength="2" maxlength="2000"></textarea>
        </div>
        <div class="field-group">
          <label for="hint-order">Order</label>
          <input id="hint-order" type="number" min="1" max="50" value="1" required />
        </div>
        <button type="submit" class="btn btn-primary">Attach Hint</button>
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
          showToast("Hint attached.", "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, "Could not attach hint"), "error");
        }
      });
    }
  );
}

function openSecretsModal() {
  openModal(
    "SECRET VAULT // ADMIN-ONLY CHALLENGE FLAGS",
    `
      <p class="small text-muted" style="margin:0;">
        Only admin operators can read <code class="inline-code">/api/challenge-secrets</code>. Regular
        operators receive <code class="inline-code">403 Forbidden</code>, while
        <code class="inline-code">POST /api/solves</code> verifies flags inside SQL.
      </p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Target</th>
              <th>Flag Value</th>
            </tr>
          </thead>
          <tbody>
            ${
              state.secrets.length === 0
                ? `<tr><td colspan="2" class="text-muted">No secrets configured yet.</td></tr>`
                : state.secrets
                    .map((sec) => {
                      const ch = state.challenges.find((c) => c.id === sec.challenge_id);
                      return `
                        <tr>
                          <td>${escapeHtml(ch?.title || `Challenge #${sec.challenge_id}`)}</td>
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
    showToast("Starter operation 'Nordic Cyber Ops 2026' is already deployed.", "info");
    return;
  }

  try {
    await createEvent(client, {
      body: {
        slug: starterSlug,
        title: "Nordic Cyber Ops 2026",
        summary: "Live 6-challenge Jeopardy CTF showcasing Web, Crypto, Forensics, Rev, OSINT, and Pwn.",
        description:
          "Welcome to Nordic Cyber Ops 2026!\n\nForm a squad (up to 4 operators), register for this operation, and capture flags in `FLAG{...}` format. Flags are verified server-side via declarative VSR SQL policies, and counters update atomically.",
        status: "live",
        starts_at: "2026-12-01 00:00 UTC",
        ends_at: "2027-01-31 23:59 UTC",
        max_team_size: 4,
      },
    });

    const evLookup = await listEvent(client, { query: { filter_slug: starterSlug, limit: 1 } });
    const eventId = evLookup.items?.[0]?.id;
    if (!eventId) throw new Error("Failed to resolve created starter event");

    await createAnnouncement(client, {
      body: {
        event_id: eventId,
        title: "Arena is LIVE — Welcome Operators!",
        body: "All 6 opening targets are live. Create or join a squad in NETWORK, click `Register` on this event, then submit flags inside CHALLENGES.",
        pinned: true,
      },
    });

    const starterChallenges = [
      {
        slug: "sanity-base64-beacon",
        title: "Base64 Beacon",
        category: "misc",
        difficulty: "easy",
        points: 100,
        author_handle: "ops_lead",
        prompt:
          "An automated telemetry beacon broadcast the following payload on startup:\n\n`RkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ==`\n\nDecode the payload to recover the flag.",
        connection_info: "echo 'RkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ==' | base64 -d",
        flag: "FLAG{welcome_to_flagforge_2026}",
        hintTitle: "Standard encoding",
        hintBody: "That trailing `==` is a classic Base64 padding signature.",
      },
      {
        slug: "caesar-shift-cipher",
        title: "Nordic Shift",
        category: "crypto",
        difficulty: "easy",
        points: 150,
        author_handle: "crypt0_nora",
        prompt:
          "We intercepted an old Caesar-shifted message using ROT13:\n\n`SYNT{ebg13_vf_abg_rapelcgvba}`\n\nRecover the original `FLAG{...}` plaintext.",
        connection_info: null,
        flag: "FLAG{rot13_is_not_encryption}",
        hintTitle: "Look at the prefix",
        hintBody: "Notice how `SYNT` maps to `FLAG` when shifted by 13 letters.",
      },
      {
        slug: "jwt-header-inspect",
        title: "OpenAPI Recon",
        category: "web",
        difficulty: "medium",
        points: 250,
        author_handle: "web_hawk",
        prompt:
          "A developer accidentally left a hex-encoded secret string in their debug notes:\n\n`464c41477b7673725f706f6c69636965735f72756c657d`\n\nConvert the hex bytes to ASCII to claim the flag.",
        connection_info: "GET /openapi.json",
        flag: "FLAG{vsr_policies_rule}",
        hintTitle: "ASCII hex",
        hintBody: "`0x46` = 'F', `0x4c` = 'L', `0x41` = 'A', `0x47` = 'G'.",
      },
      {
        slug: "xor-packet-capture",
        title: "Single-Byte XOR Frame",
        category: "forensics",
        difficulty: "medium",
        points: 300,
        author_handle: "pcap_sven",
        prompt:
          "A suspicious network frame was XOR-masked with a single constant key byte `0x2A`.\n\nHex bytes:\n`6c 66 6b 6d 51 52 45 58 75 4f 4b 59 53 75 4c 46 4b 4d 57`\n\nXOR every byte with `0x2A` to reveal the flag.",
        connection_info: null,
        flag: "FLAG{xor_easy_flag}",
        hintTitle: "Quick Python one-liner",
        hintBody: "`bytes(b ^ 0x2A for b in bytes.fromhex('6c666b6d51524558754f4b5953754c464b4d57'))`",
      },
      {
        slug: "rev-reversed-binary-check",
        title: "Mirror Crackme",
        category: "rev",
        difficulty: "hard",
        points: 400,
        author_handle: "ghidra_kai",
        prompt:
          "Decompiling `check_license()` reveals the binary compares `input.chars().rev()` against:\n\n`}tsur_ni_esrever{GALF`\n\nWhat input passes the check?",
        connection_info: null,
        flag: "FLAG{reverse_in_rust}",
        hintTitle: "Read right to left",
        hintBody: "Reverse the entire string character-by-character.",
      },
      {
        slug: "pwn-stack-canary-notes",
        title: "Canary Blueprint",
        category: "pwn",
        difficulty: "insane",
        points: 500,
        author_handle: "rop_mira",
        prompt:
          "A hardened service prints a 4-word leak in little-endian 32-bit hex:\n\n`0x47414c46 0x706f727b 0x6168635f 0x7d36326e`\n\nDecode each 32-bit little-endian integer as 4 ASCII characters and concatenate them.",
        connection_info: "nc pwn.flagforge.local 31337",
        flag: "FLAG{rop_chan26}",
        hintTitle: "Endianness matters",
        hintBody: "`0x47414c46` in little-endian byte order is `46 4C 41 47` = `FLAG`.",
      },
    ];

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
            solution_notes: "Starter pack challenge",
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
    showToast("Deployed 'Nordic Cyber Ops 2026' with 6 playable targets.", "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, "Failed to seed starter event"), "error");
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
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });
}

const bgCanvas = document.getElementById("webgpu-bg");
if (bgCanvas) {
  bgEngine = createWebGpuBackground(bgCanvas, {
    onBackendReady: (label) => {
      const badge = document.getElementById("gpu-backend-badge");
      if (badge) badge.textContent = label;
    },
  });
  bgEngine.setScene(state.view);
}

initChartTooltips();
bindGlobalListeners();
refreshAllData().catch((error) => {
  showToast(apiErrorMessage(error, "Failed to connect to FlagForge API"), "error");
});
