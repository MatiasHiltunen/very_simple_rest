import {
  ArchiveChallenge,
  EndEventEvent,
  GoLiveEvent,
  PublishChallenge,
  ApiError,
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
  deleteChallengeHint,
  deleteEventRegistration,
  deleteSolve,
  deleteTeam,
  deleteTeamMember,
  getAccountRecord,
  getChallenge,
  getEvent,
  getTeam,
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

const STORAGE_TOKEN_KEY = "flagforge_access_token";
const STORAGE_TEAM_KEY = "flagforge_active_team_id";
const STORAGE_HANDLE_KEY = "flagforge_player_handle";

const CATEGORIES = ["web", "crypto", "pwn", "rev", "forensics", "osint", "misc"];
const DIFFICULTIES = ["easy", "medium", "hard", "insane"];
const EVENT_STATUSES = ["draft", "upcoming", "live", "ended"];

const state = {
  view: "events",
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
    scoreboardEventId: "all",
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

function isAdmin() {
  return Boolean(state.account?.roles?.includes("admin"));
}

function currentUserId() {
  return state.account?.id ?? null;
}

function defaultHandle() {
  if (state.playerHandle) return state.playerHandle;
  if (state.account?.email) {
    return state.account.email.split("@")[0].slice(0, 32);
  }
  return "player";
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
  setTimeout(() => {
    el.remove();
  }, 4600);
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
  if (typeof bindEvents === "function") {
    bindEvents(body);
  }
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

function getEventRegistration(teamId, eventId) {
  return state.registrations.find((r) => r.team_id === teamId && r.event_id === eventId) || null;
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
    const liveEvent = state.events.find((e) => e.status === "live");
    state.selectedEventId = liveEvent?.id ?? state.events[0]?.id ?? null;
  }

  if (state.selectedEventId) {
    try {
      state.selectedEventDetail = await getEvent(client, {
        path: { id: state.selectedEventId },
        query: { context: "detail" },
      });
    } catch {
      state.selectedEventDetail = null;
    }
  } else {
    state.selectedEventDetail = null;
  }

  renderChrome();
  renderCurrentView();
}

function setView(viewName) {
  if (viewName === "organizer" && !isAdmin()) {
    viewName = "events";
  }
  state.view = viewName;
  document.querySelectorAll(".nav-tab").forEach((tab) => {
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
      <span class="user-pill">
        <span>${escapeHtml(state.account.email)}</span>
        ${isAdmin() ? '<span class="badge badge-admin">Admin</span>' : '<span class="badge badge-info">Player</span>'}
      </span>
      <button class="btn btn-sm" id="btn-logout">Sign Out</button>
    `;
    document.getElementById("btn-logout").addEventListener("click", handleLogout);
  } else {
    authEl.innerHTML = `
      <button class="btn btn-sm" id="btn-open-login">Sign In</button>
      <button class="btn btn-sm btn-primary" id="btn-open-register">Register</button>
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
    isRegister ? "Create Player Account" : "Sign In to FlagForge CTF",
    `
      <form id="auth-form" class="form-grid">
        <div class="field-group">
          <label for="auth-email">Email</label>
          <input id="auth-email" type="email" required placeholder="player@flagforge.local" autocomplete="email" />
        </div>
        <div class="field-group">
          <label for="auth-password">Password</label>
          <input id="auth-password" type="password" required minlength="8" placeholder="At least 8 characters" autocomplete="${
            isRegister ? "new-password" : "current-password"
          }" />
        </div>
        ${
          isRegister
            ? `<div class="field-group">
                <label for="auth-handle">Display Handle (for team roster &amp; scoreboard)</label>
                <input id="auth-handle" type="text" minlength="2" maxlength="48" placeholder="e.g. cyber_fox" value="${escapeHtml(
                  state.playerHandle
                )}" />
              </div>`
            : ""
        }
        <div class="card-actions">
          <button type="submit" class="btn btn-primary">${
            isRegister ? "Register &amp; Sign In" : "Sign In"
          }</button>
          <button type="button" class="btn" id="btn-switch-auth">
            ${isRegister ? "Already have an account? Sign In" : "Need an account? Register"}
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
          showToast(isRegister ? "Account registered and signed in!" : "Signed in!", "success");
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
    // Ignore logout transport errors if token expired
  }
  state.token = "";
  state.account = null;
  state.activeTeamId = null;
  localStorage.removeItem(STORAGE_TOKEN_KEY);
  localStorage.removeItem(STORAGE_TEAM_KEY);
  if (state.view === "organizer") {
    state.view = "events";
  }
  showToast("Signed out", "info");
  await refreshAllData();
}

/* ─────────────────────────────── Events View ────────────────────────────── */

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
    <div class="hero-banner">
      <div>
        <h1>Capture The Flag Arena</h1>
        <p>
          Join competitive cybersecurity events, form teams with private invite codes, and submit
          server-verified flags — powered by a pure TypeScript <code>vsr.config.ts</code> backend.
        </p>
      </div>
      <div class="card-actions">
        ${
          !state.account
            ? `<button class="btn btn-primary" id="hero-register">Register as Player</button>`
            : !activeTeam
              ? `<button class="btn btn-primary" id="hero-create-team">Create or Join a Team</button>`
              : `<button class="btn btn-primary" id="hero-open-challenges">Open Challenge Arena</button>`
        }
        ${
          isAdmin()
            ? `<button class="btn" id="hero-open-studio">Organizer Studio</button>`
            : ""
        }
      </div>
    </div>

    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-label">Active Events</div>
        <div class="stat-value">${liveCount}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Published Challenges</div>
        <div class="stat-value">${publishedChallenges}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Competing Teams</div>
        <div class="stat-value">${state.teams.length}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Verified Solves</div>
        <div class="stat-value">${state.solves.length}</div>
      </div>
    </div>

    <div class="section-header">
      <h2>CTF Events</h2>
      <button class="btn btn-sm" id="btn-refresh-events">Refresh</button>
    </div>

    ${
      state.events.length === 0
        ? `<div class="empty-state">
            <p><strong>No CTF events yet.</strong></p>
            <p class="small">Sign in with an admin account and open <strong>Organizer Studio</strong> to create a custom event or load the 6-challenge starter pack.</p>
          </div>`
        : `<div class="grid-cards">
            ${state.events
              .map((ev) => {
                const registered = activeTeam ? isTeamRegisteredForEvent(activeTeam.id, ev.id) : false;
                const canRegister = ev.status === "live" || ev.status === "upcoming";
                return `
                  <article class="card ${ev.id === state.selectedEventId ? "is-solved" : ""}">
                    <div class="card-top">
                      <div>
                        <h3 class="card-title">${escapeHtml(ev.title)}</h3>
                        <div class="card-meta">
                          <span class="badge badge-${escapeHtml(ev.status)}">${escapeHtml(ev.status)}</span>
                          <span class="mono">${escapeHtml(ev.slug)}</span>
                        </div>
                      </div>
                    </div>
                    <p class="text-muted small" style="margin:0">${escapeHtml(ev.summary)}</p>
                    <div class="card-meta">
                      <span>Window: <strong>${escapeHtml(ev.starts_at)}</strong> &rarr; <strong>${escapeHtml(ev.ends_at)}</strong></span>
                    </div>
                    <div class="card-meta">
                      <span>${ev.published_challenges ?? 0} challenges</span>
                      <span>&bull;</span>
                      <span>${ev.registered_teams ?? 0} teams</span>
                      <span>&bull;</span>
                      <span>${ev.total_solves ?? 0} solves</span>
                      <span>&bull;</span>
                      <span>Max ${ev.max_team_size}/team</span>
                    </div>
                    <div class="card-actions">
                      <button class="btn btn-sm btn-primary" data-enter-event="${ev.id}">
                        Enter Arena
                      </button>
                      <button class="btn btn-sm" data-scoreboard-event="${ev.id}">
                        Scoreboard
                      </button>
                      ${
                        activeTeam && canRegister && !registered
                          ? `<button class="btn btn-sm btn-success" data-register-event="${ev.id}">
                              Register [${escapeHtml(activeTeam.tag)}]
                            </button>`
                          : registered
                            ? `<span class="badge badge-solved">Registered</span>`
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
      <hr class="divider" style="margin: 1.75rem 0 1.25rem;" />
      <div class="section-header">
        <h2>Event Briefing: ${escapeHtml(selectedEvent.title)}</h2>
        <span class="badge badge-${escapeHtml(selectedEvent.status)}">${escapeHtml(selectedEvent.status)}</span>
      </div>
      <div class="grid-2">
        <div class="card">
          <h3 class="card-title">About This Event</h3>
          <p class="text-muted" style="margin:0; white-space: pre-wrap;">${escapeHtml(
            selectedEvent.description
          )}</p>
        </div>
        <div class="card">
          <h3 class="card-title">Announcements (${eventAnnouncements.length})</h3>
          ${
            eventAnnouncements.length === 0
              ? `<p class="text-muted small" style="margin:0;">No announcements posted for this event yet.</p>`
              : `<div class="announcement-list">
                  ${[...eventAnnouncements]
                    .sort((a, b) => Number(b.pinned) - Number(a.pinned) || (b.id ?? 0) - (a.id ?? 0))
                    .map(
                      (ann) => `
                        <div class="announcement-item ${ann.pinned ? "is-pinned" : ""}">
                          <div class="card-top">
                            <strong>${escapeHtml(ann.title)}</strong>
                            ${ann.pinned ? '<span class="badge badge-upcoming">Pinned</span>' : ""}
                          </div>
                          <p class="small text-muted" style="margin:0.3rem 0 0; white-space: pre-wrap;">${escapeHtml(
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
  container.querySelector("#hero-create-team")?.addEventListener("click", () => setView("teams"));
  container
    .querySelector("#hero-open-challenges")
    ?.addEventListener("click", () => setView("challenges"));
  container
    .querySelector("#hero-open-studio")
    ?.addEventListener("click", () => setView("organizer"));
  container
    .querySelector("#btn-refresh-events")
    ?.addEventListener("click", () => refreshAllData());

  container.querySelectorAll("[data-enter-event]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.selectedEventId = Number(btn.dataset.enterEvent);
      try {
        state.selectedEventDetail = await getEvent(client, {
          path: { id: state.selectedEventId },
          query: { context: "detail" },
        });
      } catch {
        state.selectedEventDetail = null;
      }
      setView("challenges");
    });
  });

  container.querySelectorAll("[data-scoreboard-event]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filters.scoreboardEventId = String(btn.dataset.scoreboardEvent);
      setView("scoreboard");
    });
  });

  container.querySelectorAll("[data-register-event]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const eventId = Number(btn.dataset.registerEvent);
      await registerActiveTeamForEvent(eventId);
    });
  });
}

async function registerActiveTeamForEvent(eventId) {
  const activeTeam = getActiveTeam();
  if (!activeTeam) {
    showToast("Create or join a team first before registering for an event.", "error");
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
    showToast(`Team [${activeTeam.tag}] registered for event!`, "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, "Could not register team for event"), "error");
  }
}

/* ───────────────────────────── Challenges View ──────────────────────────── */

function renderChallengesView() {
  const container = document.getElementById("view-challenges");
  const activeEvent = state.events.find((e) => e.id === state.selectedEventId) || null;
  const activeTeam = getActiveTeam();
  const isRegistered =
    activeTeam && activeEvent ? isTeamRegisteredForEvent(activeTeam.id, activeEvent.id) : false;

  const visibleChallenges = state.challenges.filter((ch) => {
    if (activeEvent && ch.event_id !== activeEvent.id) return false;
    if (!isAdmin() && ch.status !== "published") return false;
    if (state.filters.category !== "all" && ch.category !== state.filters.category) return false;
    if (state.filters.difficulty !== "all" && ch.difficulty !== state.filters.difficulty) {
      return false;
    }
    if (state.filters.search) {
      const q = state.filters.search.toLowerCase();
      const hay = `${ch.title} ${ch.category} ${ch.prompt} ${ch.author_handle}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const solvedInEvent = visibleChallenges.filter((c) => isChallengeSolvedByActiveTeam(c.id)).length;

  container.innerHTML = `
    <div class="section-header">
      <div>
        <h2>Challenge Arena ${activeEvent ? `&mdash; ${escapeHtml(activeEvent.title)}` : ""}</h2>
        <div class="card-meta" style="margin-top:0.25rem;">
          ${
            activeEvent
              ? `<span class="badge badge-${escapeHtml(activeEvent.status)}">${escapeHtml(
                  activeEvent.status
                )}</span>
                 <span>${visibleChallenges.length} shown &bull; ${solvedInEvent} solved by your team</span>`
              : `<span>Select an event to view challenges</span>`
          }
        </div>
      </div>
      <div class="card-actions">
        ${
          activeEvent && activeTeam && !isRegistered && ["upcoming", "live"].includes(activeEvent.status)
            ? `<button class="btn btn-success btn-sm" id="btn-reg-arena">Register [${escapeHtml(
                activeTeam.tag
              )}] for This Event</button>`
            : ""
        }
        <button class="btn btn-sm" id="btn-refresh-challenges">Refresh</button>
      </div>
    </div>

    <div class="filters-bar">
      <select id="filter-event" aria-label="Filter by event">
        ${state.events
          .map(
            (ev) =>
              `<option value="${ev.id}" ${ev.id === state.selectedEventId ? "selected" : ""}>${escapeHtml(
                ev.title
              )} (${escapeHtml(ev.status)})</option>`
          )
          .join("")}
      </select>
      <select id="filter-category" aria-label="Filter by category">
        <option value="all">All categories</option>
        ${CATEGORIES.map(
          (cat) =>
            `<option value="${cat}" ${state.filters.category === cat ? "selected" : ""}>${cat.toUpperCase()}</option>`
        ).join("")}
      </select>
      <select id="filter-difficulty" aria-label="Filter by difficulty">
        <option value="all">All difficulties</option>
        ${DIFFICULTIES.map(
          (diff) =>
            `<option value="${diff}" ${state.filters.difficulty === diff ? "selected" : ""}>${diff}</option>`
        ).join("")}
      </select>
      <input
        id="filter-search"
        type="search"
        placeholder="Search challenges..."
        value="${escapeHtml(state.filters.search)}"
        style="min-width: 220px; flex: 1;"
      />
    </div>

    ${
      visibleChallenges.length === 0
        ? `<div class="empty-state">
            <p>No challenges match the current filters.</p>
          </div>`
        : `<div class="grid-cards">
            ${visibleChallenges
              .map((ch) => {
                const solved = isChallengeSolvedByActiveTeam(ch.id);
                return `
                  <article class="card is-clickable ${solved ? "is-solved" : ""}" data-open-challenge="${ch.id}">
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
                          ${solved ? '<span class="badge badge-solved">Solved</span>' : ""}
                        </div>
                      </div>
                      <div class="points-tag">${ch.points} pts</div>
                    </div>
                    <p class="text-muted small" style="margin:0;">
                      ${escapeHtml(ch.prompt.slice(0, 145))}${ch.prompt.length > 145 ? "..." : ""}
                    </p>
                    <div class="card-meta" style="margin-top:auto;">
                      <span>Author: <strong>${escapeHtml(ch.author_handle)}</strong></span>
                      <span>&bull;</span>
                      <span>${ch.solve_count ?? 0} solves</span>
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

  container.querySelector("#filter-event")?.addEventListener("change", (e) => {
    state.selectedEventId = Number(e.target.value);
    renderChallengesView();
  });
  container.querySelector("#filter-category")?.addEventListener("change", (e) => {
    state.filters.category = e.target.value;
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

  const canSubmit =
    Boolean(state.account) &&
    Boolean(activeTeam) &&
    registered &&
    !solved &&
    eventObj?.status === "live" &&
    detail.status === "published";

  let statusNote = "";
  if (!state.account) {
    statusNote = "Sign in or register an account to submit flags.";
  } else if (!activeTeam) {
    statusNote = "Create or join a team in the Teams tab before submitting flags.";
  } else if (!registered) {
    statusNote = `Your team [${activeTeam.tag}] must register for "${eventObj?.title || "this event"}" before submitting flags.`;
  } else if (eventObj?.status !== "live") {
    statusNote = `Flag submissions are only accepted while the event is LIVE (current status: ${
      eventObj?.status || "unknown"
    }).`;
  } else if (solved) {
    statusNote = `Your team [${activeTeam.tag}] has already solved this challenge!`;
  }

  openModal(
    `${detail.title} (${detail.points} pts)`,
    `
      <div class="card-meta">
        <span class="badge badge-category">${escapeHtml(detail.category)}</span>
        <span class="badge badge-${escapeHtml(detail.difficulty)}">${escapeHtml(
      detail.difficulty
    )}</span>
        <span class="badge badge-${escapeHtml(detail.status)}">${escapeHtml(detail.status)}</span>
        ${solved ? '<span class="badge badge-solved">Solved</span>' : ""}
        <span>Author: <strong>${escapeHtml(detail.author_handle)}</strong></span>
        <span>&bull;</span>
        <span>${detail.solve_count ?? 0} solves</span>
      </div>

      <div style="white-space: pre-wrap;">${escapeHtml(detail.prompt)}</div>

      ${
        detail.connection_info
          ? `<div class="code-box">
              <span>${escapeHtml(detail.connection_info)}</span>
              <button class="btn btn-sm" id="btn-copy-conn" type="button">Copy</button>
            </div>`
          : ""
      }

      ${
        detail.attachment_url
          ? `<div class="small">Attachment: <a href="${escapeHtml(
              detail.attachment_url
            )}" target="_blank" rel="noreferrer">${escapeHtml(detail.attachment_url)}</a></div>`
          : ""
      }

      ${
        hints.length > 0
          ? `<div class="form-grid">
              <strong class="small text-muted">HINTS (${hints.length})</strong>
              ${hints
                .map(
                  (h, idx) => `
                    <details class="hint-box">
                      <summary>Hint ${idx + 1}: ${escapeHtml(h.title)}</summary>
                      <p class="small" style="margin:0.5rem 0 0; white-space: pre-wrap;">${escapeHtml(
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

      ${
        canSubmit
          ? `<form id="flag-submit-form" class="form-grid">
              <div class="form-row-2">
                <div class="field-group">
                  <label for="flag-input">Submit Flag</label>
                  <input id="flag-input" type="text" required placeholder="FLAG{...}" class="mono" autocomplete="off" />
                </div>
                <div class="field-group">
                  <label for="solver-handle-input">Solver Handle</label>
                  <input id="solver-handle-input" type="text" required minlength="2" maxlength="48" value="${escapeHtml(
                    defaultHandle()
                  )}" />
                </div>
              </div>
              <div class="card-actions">
                <button type="submit" class="btn btn-primary">Verify &amp; Submit Flag for [${escapeHtml(
                  activeTeam.tag
                )}]</button>
              </div>
            </form>`
          : `<div class="card" style="background: var(--bg-elevated);">
              <div class="small text-muted">${escapeHtml(statusNote)}</div>
              ${
                activeTeam && !registered && eventObj && ["upcoming", "live"].includes(eventObj.status)
                  ? `<div class="card-actions">
                      <button class="btn btn-sm btn-success" id="btn-modal-register-event" type="button">
                        Register [${escapeHtml(activeTeam.tag)}] for Event
                      </button>
                    </div>`
                  : ""
              }
            </div>`
      }

      ${
        challengeSolves.length > 0
          ? `<div>
              <strong class="small text-muted">SOLVERS (${challengeSolves.length})</strong>
              <div class="card-meta" style="margin-top:0.45rem;">
                ${challengeSolves
                  .slice(0, 12)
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
        copyText(detail.connection_info, "Connection command copied!");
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
          showToast(`Flag accepted! +${detail.points} pts for [${activeTeam.tag}]`, "success");
          closeModal();
          await refreshAllData();
        } catch (error) {
          if (error instanceof ApiError && error.status === 403) {
            showToast(
              "Incorrect flag (or event/team eligibility check rejected by server).",
              "error"
            );
          } else if (
            error instanceof ApiError &&
            (error.status === 409 ||
              String(error.message || "").toLowerCase().includes("unique constraint"))
          ) {
            showToast("Your team already solved this challenge!", "info");
          } else {
            showToast(apiErrorMessage(error, "Flag submission failed"), "error");
          }
        }
      });
    }
  );
}

/* ───────────────────────────── Scoreboard View ──────────────────────────── */

function renderScoreboardView() {
  const container = document.getElementById("view-scoreboard");
  const filterEventId =
    state.filters.scoreboardEventId === "all" ? null : Number(state.filters.scoreboardEventId);

  const filteredSolves = filterEventId
    ? state.solves.filter((s) => s.event_id === filterEventId)
    : state.solves;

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

  const recentSolves = [...filteredSolves].reverse().slice(0, 20);

  container.innerHTML = `
    <div class="section-header">
      <h2>Live Scoreboard</h2>
      <div class="filters-bar" style="margin:0;">
        <select id="scoreboard-event-select" aria-label="Scoreboard event filter">
          <option value="all" ${filterEventId === null ? "selected" : ""}>All Events (Global)</option>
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

    ${
      standings.length === 0
        ? `<div class="empty-state">No competing teams registered yet for this scope.</div>`
        : `<div class="table-wrap" style="margin-bottom: 1.5rem;">
            <table>
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Team</th>
                  <th>Affiliation</th>
                  <th>Members</th>
                  <th>Solves</th>
                  <th>First Bloods</th>
                  <th>Points</th>
                  <th>Last Solve</th>
                </tr>
              </thead>
              <tbody>
                ${standings
                  .map((entry, idx) => {
                    const rank = idx + 1;
                    const rankBadge =
                      rank === 1
                        ? `<span class="badge badge-upcoming">#1</span>`
                        : rank === 2
                          ? `<span class="badge badge-info">#2</span>`
                          : rank === 3
                            ? `<span class="badge badge-admin">#3</span>`
                            : `#${rank}`;
                    return `
                      <tr>
                        <td class="rank-cell">${rankBadge}</td>
                        <td>
                          <strong>[${escapeHtml(entry.team.tag)}] ${escapeHtml(
                      entry.team.name
                    )}</strong>
                        </td>
                        <td class="text-muted">${escapeHtml(entry.team.affiliation || "—")}</td>
                        <td class="mono">${entry.team.member_count ?? 0}</td>
                        <td class="mono">${entry.solves}</td>
                        <td class="mono">${entry.firstBloods}</td>
                        <td class="points-tag">${entry.points}</td>
                        <td class="small text-muted">${formatDate(entry.lastSolveAt)}</td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
    }

    <div class="section-header">
      <h2>Recent Solve Feed</h2>
    </div>
    ${
      recentSolves.length === 0
        ? `<div class="empty-state">No flags captured yet. Be the first blood!</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Team</th>
                  <th>Player</th>
                  <th>Challenge</th>
                  <th>Points</th>
                  <th>Event</th>
                </tr>
              </thead>
              <tbody>
                ${recentSolves
                  .map((solve) => {
                    const team = state.teams.find((t) => t.id === solve.team_id);
                    const ch = state.challenges.find((c) => c.id === solve.challenge_id);
                    const ev = state.events.find((e) => e.id === solve.event_id);
                    const isFirstBlood = firstBloodByChallenge.get(solve.challenge_id) === solve.id;
                    return `
                      <tr>
                        <td class="small text-muted">${formatDate(solve.created_at)}</td>
                        <td><strong>${
                          team ? `[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}` : `#${solve.team_id}`
                        }</strong></td>
                        <td class="mono">${escapeHtml(solve.solver_handle)}</td>
                        <td>
                          ${escapeHtml(ch?.title || `Challenge #${solve.challenge_id}`)}
                          ${isFirstBlood ? '<span class="badge badge-danger" style="margin-left:0.35rem;">First Blood</span>' : ""}
                        </td>
                        <td class="points-tag">+${solve.awarded_points}</td>
                        <td class="small text-muted">${escapeHtml(ev?.title || `#${solve.event_id}`)}</td>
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
  container
    .querySelector("#btn-refresh-scoreboard")
    ?.addEventListener("click", () => refreshAllData());
}

/* ─────────────────────────────── Teams View ─────────────────────────────── */

function renderTeamsView() {
  const container = document.getElementById("view-teams");
  const myTeams = getMyTeams();
  const uid = currentUserId();

  container.innerHTML = `
    <div class="section-header">
      <h2>Teams &amp; Event Registrations</h2>
      <button class="btn btn-sm" id="btn-refresh-teams">Refresh</button>
    </div>

    ${
      !state.account
        ? `<div class="empty-state" style="margin-bottom:1.5rem;">
            <p><strong>Sign in to create a team or join with an invite code.</strong></p>
            <button class="btn btn-primary" id="teams-open-register">Register / Sign In</button>
          </div>`
        : `<div class="grid-2" style="margin-bottom: 1.5rem;">
            <div class="card">
              <h3 class="card-title">Create a New Team</h3>
              <form id="create-team-form" class="form-grid">
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-name">Team Name</label>
                    <input id="team-name" required minlength="2" maxlength="64" placeholder="Null Pointer Wizards" />
                  </div>
                  <div class="field-group">
                    <label for="team-tag">Short Tag (2–12 chars)</label>
                    <input id="team-tag" required minlength="2" maxlength="12" placeholder="0xNPW" />
                  </div>
                </div>
                <div class="form-row-2">
                  <div class="field-group">
                    <label for="team-handle">Your Captain Handle</label>
                    <input id="team-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                  <div class="field-group">
                    <label for="team-affiliation">Affiliation (optional)</label>
                    <input id="team-affiliation" maxlength="120" placeholder="University / Org" />
                  </div>
                </div>
                <div class="field-group">
                  <label for="team-bio">Bio (optional)</label>
                  <input id="team-bio" maxlength="500" placeholder="Pwn, crypto, and midnight coffee" />
                </div>
                <button type="submit" class="btn btn-primary">Create Team &amp; Generate Invite Code</button>
              </form>
            </div>

            <div class="card">
              <h3 class="card-title">Join an Existing Team</h3>
              <p class="small text-muted" style="margin:0;">
                Invite codes are verified server-side via <code>TeamInvite</code> and never exposed
                in public API responses.
              </p>
              <form id="join-team-form" class="form-grid">
                <div class="field-group">
                  <label for="join-team-id">Select Team</label>
                  <select id="join-team-id" required>
                    <option value="">Choose a team...</option>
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
                    <label for="join-code">Private Invite Code</label>
                    <input id="join-code" required minlength="6" maxlength="64" class="mono" placeholder="FF-XXXX-XXXX-XXXX" />
                  </div>
                  <div class="field-group">
                    <label for="join-handle">Your Handle</label>
                    <input id="join-handle" required minlength="2" maxlength="48" value="${escapeHtml(
                      defaultHandle()
                    )}" />
                  </div>
                </div>
                <button type="submit" class="btn btn-success">Join Team</button>
              </form>
            </div>
          </div>`
    }

    ${
      myTeams.length > 0
        ? `
      <div class="section-header">
        <h2>My Teams (${myTeams.length})</h2>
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
              <article class="card">
                <div class="card-top">
                  <div>
                    <h3 class="card-title">[${escapeHtml(team.tag)}] ${escapeHtml(team.name)}</h3>
                    <div class="card-meta" style="margin-top:0.25rem;">
                      ${isCaptain ? '<span class="badge badge-captain">Captain</span>' : '<span class="badge badge-info">Member</span>'}
                      <span>${team.member_count ?? members.length} members</span>
                      <span>&bull;</span>
                      <span>${team.total_solves ?? 0} solves</span>
                    </div>
                  </div>
                  ${
                    team.id === state.activeTeamId
                      ? '<span class="badge badge-solved">Active</span>'
                      : `<button class="btn btn-sm" data-set-active-team="${team.id}">Use Team</button>`
                  }
                </div>

                ${
                  invite
                    ? `<div class="code-box">
                        <span>Invite: <strong>${escapeHtml(invite.code)}</strong></span>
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
                      ? `<button class="btn btn-sm" data-create-invite="${team.id}">Generate Invite Code</button>`
                      : ""
                }

                <div>
                  <div class="small text-muted" style="margin-bottom:0.35rem;"><strong>Roster</strong></div>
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
                  <div class="small text-muted" style="margin-bottom:0.35rem;"><strong>Registered Events</strong></div>
                  <div class="card-meta">
                    ${
                      teamRegs.length === 0
                        ? '<span class="small text-muted">Not registered in any event yet</span>'
                        : teamRegs
                            .map((r) => {
                              const ev = state.events.find((e) => e.id === r.event_id);
                              return `<span class="badge badge-info">
                                ${escapeHtml(ev?.title || `Event #${r.event_id}`)}
                              </span>`;
                            })
                            .join("")
                    }
                  </div>
                </div>

                <div class="card-actions">
                  ${
                    myMembership && !isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-leave-member="${myMembership.id}">Leave Team</button>`
                      : ""
                  }
                  ${
                    isCaptain
                      ? `<button class="btn btn-sm btn-danger" data-delete-team="${team.id}">Disband Team</button>`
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
      <h2>All Competing Teams (${state.teams.length})</h2>
    </div>
    ${
      state.teams.length === 0
        ? `<div class="empty-state">No teams formed yet. Create the first team above!</div>`
        : `<div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Team</th>
                  <th>Affiliation</th>
                  <th>Members</th>
                  <th>Total Solves</th>
                  <th>Bio</th>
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
          body: {
            team_id: created.id,
            captain_user_id: currentUserId(),
            code: inviteCode,
          },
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
        showToast(`Team [${tag}] created! Share invite code: ${inviteCode}`, "success");
      }
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not create team"), "error");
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
      showToast("Joined team successfully!", "success");
      await refreshAllData();
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        showToast("Invalid team invite code.", "error");
      } else {
        showToast(apiErrorMessage(error, "Could not join team"), "error");
      }
    }
  });

  container.querySelectorAll("[data-set-active-team]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTeamId = Number(btn.dataset.setActiveTeam);
      localStorage.setItem(STORAGE_TEAM_KEY, String(state.activeTeamId));
      renderChrome();
      renderTeamsView();
      showToast("Active team switched.", "info");
    });
  });

  container.querySelectorAll("[data-copy-invite]").forEach((btn) => {
    btn.addEventListener("click", () =>
      copyText(btn.dataset.copyInvite, "Team invite code copied!")
    );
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
        showToast(`Invite code rotated: ${nextCode}`, "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not rotate invite code"), "error");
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
        showToast(`Invite code created: ${nextCode}`, "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not create invite code"), "error");
      }
    });
  });

  container.querySelectorAll("[data-leave-member]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const memberId = Number(btn.dataset.leaveMember);
      try {
        await deleteTeamMember(client, { path: { id: memberId } });
        showToast("Left team.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not leave team"), "error");
      }
    });
  });

  container.querySelectorAll("[data-delete-team]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const teamId = Number(btn.dataset.deleteTeam);
      if (!confirm("Disband this team and remove its registrations/solves?")) return;
      try {
        await deleteTeam(client, { path: { id: teamId } });
        if (state.activeTeamId === teamId) {
          state.activeTeamId = null;
          localStorage.removeItem(STORAGE_TEAM_KEY);
        }
        showToast("Team disbanded.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not delete team"), "error");
      }
    });
  });
}

/* ──────────────────────────── Organizer Studio ──────────────────────────── */

function renderOrganizerView() {
  const container = document.getElementById("view-organizer");
  if (!isAdmin()) {
    container.innerHTML = `<div class="empty-state">Organizer Studio requires an admin account.</div>`;
    return;
  }

  container.innerHTML = `
    <div class="hero-banner">
      <div>
        <h1>Organizer Studio</h1>
        <p>
          Create CTF events, author custom challenges with admin-only <code>ChallengeSecret</code>
          flags, attach hints, post live announcements, and manage solves.
        </p>
      </div>
      <div class="card-actions">
        <button class="btn btn-primary" id="btn-seed-demo">Seed Starter CTF Event (6 Challenges)</button>
        <button class="btn" id="btn-view-secrets">Inspect Secret Flags (${state.secrets.length})</button>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 1.5rem;">
      <div class="card">
        <h3 class="card-title">Create CTF Event</h3>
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
            <input id="ev-summary" required minlength="3" maxlength="280" placeholder="48-hour Jeopardy CTF for university and indie security teams." />
          </div>
          <div class="field-group">
            <label for="ev-desc">Description / Rules</label>
            <textarea id="ev-desc" required minlength="3" placeholder="Flag format: FLAG{...}. No brute forcing infrastructure."></textarea>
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
              <label for="ev-status">Initial Status</label>
              <select id="ev-status">
                ${EVENT_STATUSES.map(
                  (st) => `<option value="${st}" ${st === "live" ? "selected" : ""}>${st}</option>`
                ).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ev-max-team">Max Team Size</label>
              <input id="ev-max-team" type="number" min="1" max="32" value="4" required />
            </div>
          </div>
          <button type="submit" class="btn btn-primary">Create Event</button>
        </form>
      </div>

      <div class="card">
        <h3 class="card-title">Create Custom Challenge + Secret Flag</h3>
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
              <label for="ch-title">Challenge Title</label>
              <input id="ch-title" required minlength="2" maxlength="140" placeholder="Cookie Jar Overflow" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-category">Category</label>
              <select id="ch-category">
                ${CATEGORIES.map((c) => `<option value="${c}">${c.toUpperCase()}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-difficulty">Difficulty</label>
              <select id="ch-difficulty">
                ${DIFFICULTIES.map((d) => `<option value="${d}">${d}</option>`).join("")}
              </select>
            </div>
            <div class="field-group">
              <label for="ch-points">Points</label>
              <input id="ch-points" type="number" min="10" max="5000" value="250" required />
            </div>
          </div>
          <div class="field-group">
            <label for="ch-prompt">Challenge Prompt</label>
            <textarea id="ch-prompt" required minlength="5" placeholder="Describe the vulnerability, target, and objective..."></textarea>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-conn">Connection Info (optional)</label>
              <input id="ch-conn" class="mono" placeholder="nc challenge.local 31337" />
            </div>
            <div class="field-group">
              <label for="ch-author">Author Handle</label>
              <input id="ch-author" required value="${escapeHtml(defaultHandle())}" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="field-group">
              <label for="ch-flag">Secret Flag (stored in admin-only ChallengeSecret)</label>
              <input id="ch-flag" required minlength="4" class="mono" placeholder="FLAG{custom_secret_flag}" />
            </div>
            <div class="field-group">
              <label for="ch-status">Status</label>
              <select id="ch-status">
                <option value="published" selected>published</option>
                <option value="draft">draft</option>
              </select>
            </div>
          </div>
          <div class="field-group">
            <label for="ch-hint">Optional First Hint</label>
            <input id="ch-hint" placeholder="Optional hint shown in challenge details..." />
          </div>
          <button type="submit" class="btn btn-primary" ${
            state.events.length === 0 ? "disabled" : ""
          }>Create Challenge</button>
        </form>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 1.5rem;">
      <div class="card">
        <h3 class="card-title">Post Event Announcement</h3>
        <form id="org-announcement-form" class="form-grid">
          <div class="form-row-2">
            <div class="field-group">
              <label for="ann-event">Event</label>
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
              <input id="ann-title" required minlength="3" maxlength="140" placeholder="Wave 2 challenges unlocked!" />
            </div>
          </div>
          <div class="field-group">
            <label for="ann-body">Message</label>
            <textarea id="ann-body" required minlength="3"></textarea>
          </div>
          <label class="small" style="display:flex; align-items:center; gap:0.4rem;">
            <input id="ann-pinned" type="checkbox" checked /> Pin to top of event briefing
          </label>
          <button type="submit" class="btn btn-primary" ${
            state.events.length === 0 ? "disabled" : ""
          }>Publish Announcement</button>
        </form>
      </div>

      <div class="card">
        <h3 class="card-title">Manage Events (${state.events.length})</h3>
        ${
          state.events.length === 0
            ? `<p class="text-muted small">No events yet.</p>`
            : `<div class="form-grid">
                ${state.events
                  .map(
                    (ev) => `
                      <div class="announcement-item">
                        <div class="card-top">
                          <div>
                            <strong>${escapeHtml(ev.title)}</strong>
                            <span class="badge badge-${escapeHtml(ev.status)}" style="margin-left:0.4rem;">${escapeHtml(
                      ev.status
                    )}</span>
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
    </div>

    <div class="section-header">
      <h2>Manage Challenges (${state.challenges.length})</h2>
    </div>
    <div class="table-wrap" style="margin-bottom: 1.5rem;">
      <table>
        <thead>
          <tr>
            <th>Challenge</th>
            <th>Event</th>
            <th>Category</th>
            <th>Points</th>
            <th>Status</th>
            <th>Solves</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${
            state.challenges.length === 0
              ? `<tr><td colspan="7" class="text-muted">No challenges created yet.</td></tr>`
              : state.challenges
                  .map((ch) => {
                    const ev = state.events.find((e) => e.id === ch.event_id);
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

    ${
      state.solves.length > 0
        ? `
      <div class="section-header">
        <h2>Audit &amp; Revoke Solves (${state.solves.length})</h2>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Team</th>
              <th>Challenge</th>
              <th>Solver</th>
              <th>Points</th>
              <th>Action</th>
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
      </div>
    `
        : ""
    }
  `;

  const evTitleInput = container.querySelector("#ev-title");
  const evSlugInput = container.querySelector("#ev-slug");
  evTitleInput?.addEventListener("input", () => {
    if (!evSlugInput.dataset.touched) {
      evSlugInput.value = slugify(evTitleInput.value);
    }
  });
  evSlugInput?.addEventListener("input", () => {
    evSlugInput.dataset.touched = "1";
  });

  container.querySelector("#btn-seed-demo")?.addEventListener("click", seedStarterCtfEvent);
  container.querySelector("#btn-view-secrets")?.addEventListener("click", openSecretsModal);

  container.querySelector("#org-event-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const slug = slugify(container.querySelector("#ev-slug").value);
      await createEvent(client, {
        body: {
          title: container.querySelector("#ev-title").value.trim(),
          slug,
          summary: container.querySelector("#ev-summary").value.trim(),
          description: container.querySelector("#ev-desc").value.trim(),
          status: container.querySelector("#ev-status").value,
          starts_at: container.querySelector("#ev-starts").value.trim(),
          ends_at: container.querySelector("#ev-ends").value.trim(),
          max_team_size: Number(container.querySelector("#ev-max-team").value),
        },
      });
      showToast("CTF event created!", "success");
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
            solution_notes: "Created in Organizer Studio",
          },
        });
        if (hintText) {
          await createChallengeHint(client, {
            body: {
              challenge_id: created.id,
              title: "Organizer Hint",
              body: hintText,
              sort_order: 1,
            },
          });
        }
      }
      showToast(`Challenge "${title}" created with protected flag!`, "success");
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
      showToast("Announcement published!", "success");
      await refreshAllData();
    } catch (error) {
      showToast(apiErrorMessage(error, "Could not publish announcement"), "error");
    }
  });

  container.querySelectorAll("[data-ev-live]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await GoLiveEvent(client, { path: { id: Number(btn.dataset.evLive) } });
        showToast("Event is now LIVE!", "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not start event"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ev-end]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await EndEventEvent(client, { path: { id: Number(btn.dataset.evEnd) } });
        showToast("Event ended.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not end event"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-publish]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await PublishChallenge(client, { path: { id: Number(btn.dataset.chPublish) } });
        showToast("Challenge published!", "success");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not publish challenge"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-archive]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await ArchiveChallenge(client, { path: { id: Number(btn.dataset.chArchive) } });
        showToast("Challenge archived.", "info");
        await refreshAllData();
      } catch (error) {
        showToast(apiErrorMessage(error, "Could not archive challenge"), "error");
      }
    });
  });

  container.querySelectorAll("[data-ch-add-hint]").forEach((btn) => {
    btn.addEventListener("click", () => openAddHintModal(Number(btn.dataset.chAddHint)));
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

function openAddHintModal(challengeId) {
  const ch = state.challenges.find((c) => c.id === challengeId);
  openModal(
    `Add Hint: ${ch?.title || `#${challengeId}`}`,
    `
      <form id="hint-form" class="form-grid">
        <div class="field-group">
          <label for="hint-title">Hint Title</label>
          <input id="hint-title" required minlength="2" maxlength="120" placeholder="Check the response headers" />
        </div>
        <div class="field-group">
          <label for="hint-body">Hint Body</label>
          <textarea id="hint-body" required minlength="2" maxlength="2000"></textarea>
        </div>
        <div class="field-group">
          <label for="hint-order">Display Order</label>
          <input id="hint-order" type="number" min="1" max="50" value="1" required />
        </div>
        <button type="submit" class="btn btn-primary">Save Hint</button>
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
          showToast("Hint added!", "success");
          await refreshAllData();
        } catch (error) {
          showToast(apiErrorMessage(error, "Could not add hint"), "error");
        }
      });
    }
  );
}

function openSecretsModal() {
  openModal(
    "Admin-Only Challenge Secrets",
    `
      <p class="small text-muted" style="margin:0;">
        Only admin accounts can read <code>/api/challenge-secrets</code>. Regular players receive
        <code>403 Forbidden</code>, while <code>POST /api/solves</code> verifies submitted flags
        server-side inside SQL.
      </p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Challenge</th>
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
                          <td class="mono">${escapeHtml(sec.flag_value)}</td>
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
    showToast("Starter event 'Nordic Cyber Ops 2026' is already loaded!", "info");
    return;
  }

  try {
    await createEvent(client, {
      body: {
        slug: starterSlug,
        title: "Nordic Cyber Ops 2026",
        summary: "Live 6-challenge Jeopardy CTF showcasing Web, Crypto, Forensics, Rev, OSINT, and Pwn.",
        description:
          "Welcome to Nordic Cyber Ops 2026!\n\nForm a team (up to 4 players), register your team for this event, and capture flags in FLAG{...} format. All flags are verified server-side via declarative VSR row policies, and team/challenge counters update atomically in the database.",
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
        title: "Arena is LIVE — Welcome Players!",
        body: "All 6 opening challenges are live. Remember: create or join a team in the Teams tab, click 'Register' on this event, then submit flags inside any challenge card.",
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
          "An automated telemetry beacon broadcast the following payload on startup:\n\nRkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ==\n\nDecode the payload to recover the flag.",
        connection_info: "echo 'RkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ==' | base64 -d",
        flag: "FLAG{welcome_to_flagforge_2026}",
        hintTitle: "Standard encoding",
        hintBody: "That trailing '==' is a classic Base64 padding signature.",
      },
      {
        slug: "caesar-shift-cipher",
        title: "Nordic Shift",
        category: "crypto",
        difficulty: "easy",
        points: 150,
        author_handle: "crypt0_nora",
        prompt:
          "We intercepted an old Caesar-shifted message using ROT13:\n\nSYNT{ebg13_vf_abg_rapelcgvba}\n\nRecover the original FLAG{...} plaintext.",
        connection_info: null,
        flag: "FLAG{rot13_is_not_encryption}",
        hintTitle: "Look at the prefix",
        hintBody: "Notice how SYNT maps to FLAG when shifted by 13 letters.",
      },
      {
        slug: "jwt-header-inspect",
        title: "OpenAPI Recon",
        category: "web",
        difficulty: "medium",
        points: 250,
        author_handle: "web_hawk",
        prompt:
          "A developer accidentally left a hex-encoded secret string in their debug notes:\n\n464c41477b7673725f706f6c69636965735f72756c657d\n\nConvert the hex bytes to ASCII to claim the flag.",
        connection_info: "GET /openapi.json",
        flag: "FLAG{vsr_policies_rule}",
        hintTitle: "ASCII hex",
        hintBody: "0x46 = 'F', 0x4c = 'L', 0x41 = 'A', 0x47 = 'G'.",
      },
      {
        slug: "xor-packet-capture",
        title: "Single-Byte XOR Frame",
        category: "forensics",
        difficulty: "medium",
        points: 300,
        author_handle: "pcap_sven",
        prompt:
          "A suspicious network frame was XOR-masked with a single constant key byte 0x2A.\n\nHex bytes:\n6c 66 6b 6d 51 52 45 58 75 4f 4b 59 53 75 4c 46 4b 4d 57\n\nXOR every byte with 0x2A to reveal the flag.",
        connection_info: null,
        flag: "FLAG{xor_easy_flag}",
        hintTitle: "Quick Python one-liner",
        hintBody: "bytes(b ^ 0x2A for b in bytes.fromhex('6c666b6d51524558754f4b5953754c464b4d57'))",
      },
      {
        slug: "rev-reversed-binary-check",
        title: "Mirror Crackme",
        category: "rev",
        difficulty: "hard",
        points: 400,
        author_handle: "ghidra_kai",
        prompt:
          "Decompiling `check_license()` reveals the binary compares `input.chars().rev()` against:\n\n}tsur_ni_esrever{GALF\n\nWhat input passes the check?",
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
          "A hardened service prints a 4-word leak in little-endian 32-bit hex:\n\n0x47414c46 0x706f727b 0x6168635f 0x7d36326e\n\nDecode each 32-bit little-endian integer as 4 ASCII characters and concatenate them.",
        connection_info: "nc pwn.flagforge.local 31337",
        flag: "FLAG{rop_chan26}",
        hintTitle: "Endianness matters",
        hintBody: "0x47414c46 in little-endian byte order is 46 4C 41 47 = 'FLAG'.",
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
    showToast("Seeded 'Nordic Cyber Ops 2026' with 6 playable challenges!", "success");
    await refreshAllData();
  } catch (error) {
    showToast(apiErrorMessage(error, "Failed to seed starter event"), "error");
  }
}

/* ─────────────────────────────── Bootstrap ──────────────────────────────── */

function bindGlobalListeners() {
  document.querySelectorAll(".nav-tab").forEach((tab) => {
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

bindGlobalListeners();
refreshAllData().catch((error) => {
  showToast(apiErrorMessage(error, "Failed to connect to FlagForge API"), "error");
});
