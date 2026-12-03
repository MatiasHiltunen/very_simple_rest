/**
 * FlagForge CTF — Bidirectional URL Hash Router
 *
 * Supported routes:
 *   #overview
 *   #challenges?event=2&target=1
 *   #analysis?event=2
 *   #network
 *   #account
 *   #studio/analytics | #studio/integrity | #studio/users | #studio/squads | #studio/overview | ...
 */

const VIEW_TO_HASH = {
  events: "overview",
  challenges: "challenges",
  scoreboard: "analysis",
  teams: "network",
  account: "account",
  organizer: "studio",
};

const HASH_TO_VIEW = {
  overview: "events",
  events: "events",
  challenges: "challenges",
  analysis: "scoreboard",
  scoreboard: "scoreboard",
  network: "teams",
  teams: "teams",
  account: "account",
  studio: "organizer",
  organizer: "organizer",
};

const VALID_ORG_TABS = new Set([
  "analytics",
  "integrity",
  "users",
  "squads",
  "overview",
  "create-event",
  "create-challenge",
  "challenges",
  "comms",
]);

export function parseHashRoute(hashStr = window.location.hash) {
  const raw = String(hashStr || "").replace(/^#\/?/, "");
  if (!raw) return null;

  const [pathPart, queryPart = ""] = raw.split("?");
  const segments = pathPart.split("/").filter(Boolean);
  const view = HASH_TO_VIEW[(segments[0] || "").toLowerCase()] || "events";
  const sub = segments[1] ? segments[1].toLowerCase() : null;
  const params = new URLSearchParams(queryPart);

  const eventParam = params.get("event");
  const targetParam = params.get("target");

  return {
    view,
    orgTab: view === "organizer" && sub && VALID_ORG_TABS.has(sub) ? sub : null,
    eventId: eventParam && eventParam !== "all" ? Number(eventParam) || null : eventParam === "all" ? "all" : null,
    targetId: targetParam ? Number(targetParam) || null : null,
  };
}

export function buildHashRoute({ view, orgTab, eventId, targetId }) {
  const base = VIEW_TO_HASH[view] || "overview";
  let path = `#${base}`;
  if (view === "organizer" && orgTab && VALID_ORG_TABS.has(orgTab)) {
    path += `/${orgTab}`;
  }
  const params = new URLSearchParams();
  if ((view === "challenges" || view === "scoreboard") && eventId) {
    params.set("event", String(eventId));
  }
  if (view === "challenges" && targetId) {
    params.set("target", String(targetId));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

export function syncHashRoute(route, { replace = false } = {}) {
  const next = buildHashRoute(route);
  if (window.location.hash === next) return;
  if (replace && typeof history.replaceState === "function") {
    history.replaceState(null, "", next);
  } else {
    window.location.hash = next;
  }
}
