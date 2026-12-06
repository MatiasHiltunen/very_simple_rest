/**
 * FlagForge CTF — Accessible Modals, Confirm Dialogs, Toasts & Skeletons
 */

import { translate } from "./i18n.js";

import { escapeHtml } from "./utils.js";

let lastFocusedBeforeModal = null;
let activeModalKeyHandler = null;

export function showToast(message, kind = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  el.className = `toast is-${kind}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4600);
}

export async function copyText(text, label = translate("Copied to clipboard")) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label, "success");
  } catch {
    showToast(translate("Copy manually: {text}", { text: text }), "info");
  }
}

export function isModalOpen() {
  const backdrop = document.getElementById("modal-backdrop");
  return Boolean(backdrop && !backdrop.classList.contains("is-hidden"));
}

function getFocusableElements(root) {
  if (!root) return [];
  return Array.from(
    root.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), details > summary, [tabindex]:not([tabindex="-1"])'
    )
  ).filter((el) => el.offsetParent !== null);
}

export function openModal(title, htmlContent, bindEvents, { onClose } = {}) {
  const backdrop = document.getElementById("modal-backdrop");
  const card = document.getElementById("modal-card");
  const titleEl = document.getElementById("modal-title");
  const body = document.getElementById("modal-body");
  if (!backdrop || !card || !titleEl || !body) return;

  if (!isModalOpen()) {
    lastFocusedBeforeModal = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }

  titleEl.textContent = title;
  body.innerHTML = htmlContent;
  body.scrollTop = 0;
  backdrop.classList.remove("is-hidden");
  backdrop._onCloseCallback = typeof onClose === "function" ? onClose : null;

  // Bind any Markdown fenced-code copy buttons automatically
  body.querySelectorAll("[data-copy-code]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pre = body.querySelector(`#${btn.dataset.copyCode}`);
      if (pre) copyText(pre.textContent || "", translate("Code block copied."));
    });
  });

  if (typeof bindEvents === "function") bindEvents(body);

  // Clean previous trap and install Tab focus trap
  if (activeModalKeyHandler) {
    document.removeEventListener("keydown", activeModalKeyHandler);
  }
  activeModalKeyHandler = (e) => {
    if (e.key !== "Tab" || !isModalOpen()) return;
    const focusables = getFocusableElements(card);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };
  document.addEventListener("keydown", activeModalKeyHandler);

  // Move focus into the modal cleanly
  const firstInput = body.querySelector("input:not([type='hidden']), textarea, select");
  const closeBtn = document.getElementById("modal-close");
  (firstInput || closeBtn)?.focus?.();
}

export function closeModal() {
  const backdrop = document.getElementById("modal-backdrop");
  const body = document.getElementById("modal-body");
  if (!backdrop || backdrop.classList.contains("is-hidden")) return;

  backdrop.classList.add("is-hidden");
  if (body) body.innerHTML = "";

  if (activeModalKeyHandler) {
    document.removeEventListener("keydown", activeModalKeyHandler);
    activeModalKeyHandler = null;
  }

  const cb = backdrop._onCloseCallback;
  backdrop._onCloseCallback = null;
  if (typeof cb === "function") cb();

  if (lastFocusedBeforeModal && document.contains(lastFocusedBeforeModal)) {
    lastFocusedBeforeModal.focus({ preventScroll: true });
  }
  lastFocusedBeforeModal = null;
}

/**
 * Replaces browser-native window.confirm() with a chamfered CyberLab dialog.
 */
export function confirmAction({
  title = translate("CONFIRM ACTION"),
  message = translate("Are you sure you want to proceed?"),
  confirmLabel = translate("Confirm"),
  cancelLabel = translate("Cancel"),
  danger = true,
}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(val);
    };

    openModal(
      title,
      `
        <div class="confirm-dialog-body">
          <p class="text-secondary" style="margin:0; line-height:1.6;">${escapeHtml(message)}</p>
          <div class="card-actions" style="margin-top:0.5rem;">
            <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" id="btn-confirm-yes">${escapeHtml(
              confirmLabel
            )}</button>
            <button type="button" class="btn" id="btn-confirm-no">${escapeHtml(cancelLabel)}</button>
          </div>
        </div>
      `,
      (body) => {
        body.querySelector("#btn-confirm-yes")?.addEventListener("click", () => finish(true));
        body.querySelector("#btn-confirm-no")?.addEventListener("click", () => finish(false));
      },
      {
        onClose: () => {
          if (!settled) {
            settled = true;
            resolve(false);
          }
        },
      }
    );
  });
}

export async function withButtonBusy(button, busyText, fn) {
  if (!button) return fn();
  const prevText = button.textContent;
  button.disabled = true;
  button.textContent = busyText;
  try {
    return await fn();
  } finally {
    button.disabled = false;
    button.textContent = prevText;
  }
}

export function renderSkeletonCards(count = 3) {
  return `
    <div class="grid-cards" aria-busy="true" aria-label="${escapeHtml(translate("Loading telemetry"))}">
      ${Array.from(
        { length: count },
        () => `
          <div class="card skeleton-card">
            <div class="skeleton-line w-60"></div>
            <div class="skeleton-line w-35"></div>
            <div class="skeleton-line w-100"></div>
            <div class="skeleton-line w-80"></div>
          </div>
        `
      ).join("")}
    </div>
  `;
}
