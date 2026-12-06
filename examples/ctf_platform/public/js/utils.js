/**
 * FlagForge CTF — Core Formatting, Markdown-Lite, File & Export Utilities
 */

import { enumLabel, formatNumber, language, locale, translate } from "./i18n.js";

import { ApiError } from "../gen/client/index.js";

export const MAX_CHALLENGE_FILE_BYTES = 26_214_400; // 25 MiB

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderInlineCode(text) {
  return escapeHtml(text)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, '<code class="inline-code">$1</code>')
    .replace(
      /(https?:\/\/[^\s<>"')]+)/g,
      '<a href="$1" target="_blank" rel="noreferrer">$1</a>'
    );
}

/**
 * Safe Markdown-lite renderer (strictly HTML-escaped, zero XSS):
 * Supports fenced ```lang code blocks with Copy buttons, headings (## / ###),
 * bullet lists (- / *), bold (**text**), inline `code`, and http(s) links.
 */
export function renderRichPrompt(text) {
  const src = String(text ?? "").replace(/\r\n/g, "\n");
  const fenceRegex = /```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g;
  const parts = [];
  let lastIndex = 0;
  let match;

  while ((match = fenceRegex.exec(src)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ type: "text", content: src.slice(lastIndex, match.index) });
    }
    parts.push({ type: "code", lang: match[1] || "text", content: match[2].replace(/\n$/, "") });
    lastIndex = fenceRegex.lastIndex;
  }
  if (lastIndex < src.length) {
    parts.push({ type: "text", content: src.slice(lastIndex) });
  }

  return parts
    .map((part, idx) => {
      if (part.type === "code") {
        const blockId = `md-code-${idx}-${Math.random().toString(36).slice(2, 7)}`;
        return `
          <div class="md-code-block">
            <div class="md-code-head">
              <span class="mono small text-muted">${escapeHtml(part.lang.toUpperCase())}</span>
              <button type="button" class="btn btn-sm" data-copy-code="${blockId}">${translate("Copy")}</button>
            </div>
            <pre id="${blockId}" class="md-code-pre">${escapeHtml(part.content)}</pre>
          </div>
        `;
      }

      const lines = part.content.split("\n");
      const out = [];
      let inList = false;

      const closeList = () => {
        if (inList) {
          out.push("</ul>");
          inList = false;
        }
      };

      for (const rawLine of lines) {
        const trimmed = rawLine.trim();
        if (!trimmed) {
          closeList();
          continue;
        }
        const headingMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
        if (headingMatch) {
          closeList();
          out.push(`<div class="md-heading">${renderInlineCode(headingMatch[2])}</div>`);
          continue;
        }
        const bulletMatch = trimmed.match(/^[-*]\s+(.+)$/);
        if (bulletMatch) {
          if (!inList) {
            out.push('<ul class="md-list">');
            inList = true;
          }
          out.push(`<li>${renderInlineCode(bulletMatch[1])}</li>`);
          continue;
        }
        closeList();
        out.push(`<p class="md-para">${renderInlineCode(rawLine)}</p>`);
      }
      closeList();
      return out.join("");
    })
    .join("");
}

export function slugify(value) {
  return String(value || "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
}

export function randomInviteCode() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return `FF-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;
}

export function formatDate(value) {
  if (!value) return "—";
  const parsed = parseEventTimeMs(value);
  if (parsed === null) return String(value);
  return new Date(parsed).toLocaleString(locale, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Parses timestamps like "2026-12-01 00:00 UTC" or ISO-8601 into epoch ms.
 */
export function parseEventTimeMs(value) {
  if (!value) return null;
  let normalized = String(value).trim();
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(\s+UTC)?$/i.test(normalized)) {
    normalized = normalized.replace(/\s+UTC$/i, "").replace(" ", "T") + ":00Z";
  }
  const ms = Date.parse(normalized);
  return Number.isNaN(ms) ? null : ms;
}

export function formatEventCountdown(ev, nowMs = Date.now()) {
  if (!ev) return "";
  if (ev.status === "ended") return translate("OP ENDED");
  if (ev.status === "draft") return translate("DRAFT");

  const startMs = parseEventTimeMs(ev.starts_at);
  const endMs = parseEventTimeMs(ev.ends_at);

  const fmtSpan = (diffMs) => {
    const totalSec = Math.max(0, Math.floor(diffMs / 1000));
    const days = Math.floor(totalSec / 86400);
    const hrs = Math.floor((totalSec % 86400) / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const hms = [hrs, mins, secs].map((n) => String(n).padStart(2, "0")).join(":");
    return days > 0 ? translate("{days}d {time}", { days, time: hms }) : hms;
  };

  if (ev.status === "upcoming" && startMs && startMs > nowMs) {
    return translate("STARTS IN {nowMs}", { nowMs: fmtSpan(startMs - nowMs) });
  }
  if (endMs && endMs > nowMs) {
    return translate("ENDS IN {nowMs}", { nowMs: fmtSpan(endMs - nowMs) });
  }
  if (endMs && endMs <= nowMs) {
    return translate("WINDOW ELAPSED");
  }
  return enumLabel("status", ev.status);
}

export function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n <= 0) return translate("EXTERNAL");
  if (n < 1024) return `${formatNumber(n)} B`;
  if (n < 1024 * 1024) return `${formatNumber(n / 1024, { maximumFractionDigits: 1 })} KiB`;
  return `${formatNumber(n / (1024 * 1024), { maximumFractionDigits: 2 })} MiB`;
}

export function fileKindBadge(fileName, contentType) {
  const ext = String(fileName || "")
    .split(".")
    .pop()
    ?.toLowerCase();
  const extMap = {
    pcap: "PCAP",
    pcapng: "PCAP",
    cap: "PCAP",
    zip: "ZIP",
    gz: translate("ARCHIVE"),
    tar: translate("ARCHIVE"),
    tgz: translate("ARCHIVE"),
    "7z": translate("ARCHIVE"),
    elf: "ELF",
    bin: "BIN",
    exe: "PE/EXE",
    so: "LIB",
    dll: "DLL",
    py: "PY",
    c: "C",
    h: "C/H",
    cpp: "C++",
    rs: "RUST",
    go: "GO",
    js: "JS",
    ts: "TS",
    sh: "SH",
    asm: "ASM",
    s: "ASM",
    json: "JSON",
    txt: "TXT",
    md: "MD",
    log: "LOG",
    csv: "CSV",
    sql: "SQL",
    pdf: "PDF",
    png: translate("IMG"),
    jpg: translate("IMG"),
    jpeg: translate("IMG"),
    gif: translate("IMG"),
    webp: translate("IMG"),
    svg: "SVG",
  };
  if (ext && extMap[ext]) return extMap[ext];
  if (String(contentType || "").startsWith("image/")) return translate("IMG");
  if (String(contentType || "").startsWith("text/")) return "TXT";
  return translate("FILE");
}

export function isPreviewableTextFile(fileName, contentType, sizeBytes) {
  if (Number(sizeBytes || 0) > 131_072) return false;
  const ext = String(fileName || "")
    .split(".")
    .pop()
    ?.toLowerCase();
  const textExts = new Set([
    "txt", "py", "c", "h", "cpp", "rs", "go", "js", "ts", "mjs", "json", "yaml", "yml",
    "toml", "md", "csv", "log", "asm", "s", "sh", "sql", "xml", "ini", "cfg", "conf",
  ]);
  if (ext && textExts.has(ext)) return true;
  return String(contentType || "").startsWith("text/") || String(contentType || "").includes("json");
}

export function isImageFile(fileName, contentType) {
  const ext = String(fileName || "")
    .split(".")
    .pop()
    ?.toLowerCase();
  return (
    String(contentType || "").startsWith("image/") ||
    ["png", "jpg", "jpeg", "gif", "webp"].includes(ext || "")
  );
}

export async function computeSha256Hex(source) {
  try {
    if (!globalThis.crypto?.subtle) return null;
    const buf = source instanceof ArrayBuffer ? source : await source.arrayBuffer();
    const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return null;
  }
}

export class UserFacingError extends Error {}

const apiMessages = {
  account_changed: "The account changed. Sign in again and retry.",
  auth_email_unavailable: "Email delivery is unavailable. Contact the organizer.",
  authorization_required: "Sign in to continue.",
  duplicate_email: "An account already uses this email address.",
  email_not_verified: "Verify your email address before signing in.",
  expired_token: "The link or code has expired. Request a new one.",
  invalid_credentials: "Check your email address and password.",
  invalid_csrf: "Refresh the page and try again.",
  invalid_token: "The link or code is invalid. Request a new one.",
  rate_limited: "Too many attempts. Try again later.",
};

export function apiErrorMessage(error, fallback = translate("Request failed")) {
  if (error instanceof ApiError) {
    const body = typeof error.body === "object" ? error.body : null;
    let message = body?.message || error.message;
    if (language === "fi") {
      if (message === "Current password is incorrect") {
        message = translate("Current password is incorrect");
      } else if (Object.hasOwn(apiMessages, body?.code)) {
        message = translate(apiMessages[body.code]);
      } else if (error.status === 401) {
        message = translate("Sign in to continue.");
      } else if (error.status === 429) {
        message = translate("Too many attempts. Try again later.");
      } else {
        message = fallback;
      }
    }
    return `${message} (HTTP ${error.status})`;
  }
  return error instanceof UserFacingError || (language === "en" && error instanceof Error)
    ? error.message
    : fallback;
}

/* ─────────────────────────────── Client Exports ─────────────────────────────── */

export function downloadTextFile(filename, content, mime = "application/json;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function csvCell(value) {
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  const text = String(value ?? "");
  const prefix = /^[\s\uFEFF]*[=+@＝＋－＠-]|^[\t\r\n]/u.test(text) ? "'" : "";
  return `"${prefix}${text.replaceAll('"', '""')}"`;
}

export function exportScoreboardCsv(standings, scopeName = "global") {
  const header = ["Rank", "Tag", "Squad", "Affiliation", "Members", "Solves", "FirstBloods", "Points", "LastSolveAt"];
  const rows = standings.map((entry, idx) => [
    idx + 1,
    entry.team.tag,
    entry.team.name,
    entry.team.affiliation || "",
    entry.team.member_count ?? 0,
    entry.solves,
    entry.firstBloods,
    entry.points,
    entry.lastSolveAt || "",
  ]);
  const csv = [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\n");
  downloadTextFile(`flagforge-scoreboard-${slugify(scopeName) || "global"}.csv`, csv, "text/csv;charset=utf-8");
}

export function exportCtftimeJson(standings, scopeName = "global") {
  const payload = {
    standings: standings.map((entry, idx) => ({
      pos: idx + 1,
      team: entry.team.name,
      score: entry.points,
    })),
  };
  downloadTextFile(
    `flagforge-ctftime-${slugify(scopeName) || "global"}.json`,
    JSON.stringify(payload, null, 2)
  );
}

export function exportIntegrityJson(integrity, scopeName = "global") {
  const payload = {
    exported_at: new Date().toISOString(),
    scope: scopeName,
    integrity_index: integrity.integrityScore,
    summary: {
      critical: integrity.criticalCount,
      high: integrity.highCount,
      medium: integrity.mediumCount,
      total_alerts: integrity.alerts.length,
    },
    alerts: integrity.alerts,
  };
  downloadTextFile(
    `flagforge-integrity-${slugify(scopeName) || "global"}.json`,
    JSON.stringify(payload, null, 2)
  );
}
