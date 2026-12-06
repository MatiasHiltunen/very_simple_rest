const languageCookie = "vsr_ui_lang";
const supported = new Set(["en", "fi"]);

function languageCode(value) {
  const code = String(value ?? "").trim().toLowerCase().split("-")[0];
  return supported.has(code) ? code : undefined;
}

export function resolveLanguage(preference, browserLanguages = []) {
  return languageCode(preference) ?? browserLanguages.map(languageCode).find(Boolean) ?? "en";
}

function readLanguageCookie() {
  return globalThis.document?.cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${languageCookie}=`))
    ?.slice(languageCookie.length + 1);
}

const requested = globalThis.location && new URLSearchParams(location.search).get("lang");
export const language = resolveLanguage(
  languageCode(requested) ?? readLanguageCookie(),
  globalThis.navigator?.languages,
);
export const locale = language === "fi" ? "fi-FI" : "en-GB";
const messages = language === "fi" ? (await import("../locales/fi.js")).default : {};
const numbers = new Intl.NumberFormat(locale);
const plurals = new Intl.PluralRules(locale);

export function translate(source, values) {
  const message = Object.hasOwn(messages, source) ? messages[source] : source;
  if (!values) return message;
  return message.replace(/\{(\w+)\}/g, (original, name) => {
    if (!Object.hasOwn(values, name)) return original;
    const value = values[name];
    return typeof value === "number" ? formatNumber(value) : String(value);
  });
}

export function formatNumber(value, options) {
  return (options ? new Intl.NumberFormat(locale, options) : numbers).format(value);
}

export function plural(singular, multiple, count, values = {}) {
  return translate(plurals.select(count) === "one" ? singular : multiple, {
    ...values,
    count: formatNumber(count),
  });
}

export const labels = {
  status: {
    draft: "DRAFT",
    upcoming: "UPCOMING",
    live: "LIVE",
    ended: "ENDED",
    published: "PUBLISHED",
    archived: "ARCHIVED",
  },
  category: {
    web: "WEB",
    crypto: "CRYPTO",
    pwn: "PWN",
    rev: "REVERSE ENGINEERING",
    forensics: "FORENSICS",
    osint: "OSINT",
    misc: "MISCELLANEOUS",
  },
  difficulty: {
    easy: "EASY",
    medium: "MEDIUM",
    hard: "HARD",
    insane: "VERY HARD",
  },
  role: { user: "PLAYER", admin: "ADMIN", captain: "CAPTAIN", member: "MEMBER" },
  severity: { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM SEVERITY" },
};

export function enumLabel(group, value) {
  const keys = labels[group];
  return keys && Object.hasOwn(keys, value) ? translate(keys[value]) : String(value ?? "—");
}

function rememberLanguage(next) {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${languageCookie}=${next}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
}

export function initLocalization() {
  document.documentElement.lang = language;
  if (languageCode(requested) && language !== readLanguageCookie()) rememberLanguage(language);
  for (const element of document.querySelectorAll("[data-i18n]")) {
    element.textContent = translate(element.dataset.i18n);
  }
  for (const attr of ["aria-label", "title", "placeholder", "alt"]) {
    const dataAttribute = `data-i18n-${attr}`;
    for (const element of document.querySelectorAll(`[${dataAttribute}]`)) {
      element.setAttribute(attr, translate(element.getAttribute(dataAttribute)));
    }
  }
  const select = document.getElementById("language-select");
  if (!select) return;
  select.value = language;
  select.addEventListener("change", () => {
    const next = languageCode(select.value);
    if (!next || next === language) return;
    rememberLanguage(next);
    const url = new URL(location.href);
    url.searchParams.set("lang", next);
    location.replace(url);
  });
}
