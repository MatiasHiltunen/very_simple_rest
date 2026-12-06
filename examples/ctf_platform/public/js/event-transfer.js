import {
  ApiError, createEventImport, getEvent, listAnnouncement, listChallenge, listChallengeFile,
  listChallengeHint, listChallengeSecret, listEventImport, uploadChallengeFileUpload,
} from "../gen/client/index.js";
import { labels, translate } from "./i18n.js";
import { MAX_CHALLENGE_FILE_BYTES, UserFacingError, computeSha256Hex } from "./utils.js";

const FORMAT = "flagforge-event";
const VERSION = 1;
const FILE_MOUNT = "/challenge-files/";
const FILE_API = "/uploads/challenge-files";
const MAX_MANIFEST_BYTES = 1_048_576;
const eventText = {
  slug: [2, 80], title: [3, 140], summary: [3, 280], description: [3, 8000],
  starts_at: [4, 64], ends_at: [4, 64],
};
const challengeText = {
  slug: [2, 100], title: [2, 140], prompt: [5, 12000], author_handle: [2, 64],
  connection_info: [0, 500],
};
const hintText = { title: [2, 120], body: [2, 2000] };
const secretText = { flag_value: [4, 256], solution_notes: [0, 8000] };
const announcementText = { title: [3, 140], body: [3, 4000] };
const fileText = { file_name: [1, 180], description: [0, 240], content_type: [0, 140] };

function invalid(field) {
  throw new UserFacingError(translate("The event file has an invalid value at {field}.", { field }));
}

function record(value, field) {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid(field);
  return value;
}

function array(value, field) {
  if (!Array.isArray(value)) invalid(field);
  return value;
}

function integer(value, min, max, field) {
  if (!Number.isInteger(value) || value < min || value > max) invalid(field);
  return value;
}

function textFields(value, fields, path) {
  const source = record(value, path);
  return Object.fromEntries(Object.entries(fields).map(([field, [min, max]]) => {
    const raw = source[field];
    if (raw == null && min === 0) return [field, null];
    if (typeof raw !== "string") invalid(`${path}.${field}`);
    const text = raw.trim();
    const length = [...text].length;
    if (length < min || length > max) invalid(`${path}.${field}`);
    return [field, text];
  }));
}

function linkUrl(value, field) {
  if (typeof value !== "string" || value.length > 500 || /[\s\\]/.test(value)) invalid(field);
  if (value.startsWith("/") && !value.startsWith("//")) return value;
  if (!/^https?:\/\//i.test(value)) invalid(field);
  let url;
  try {
    url = new URL(value);
  } catch {
    invalid(field);
  }
  if (url.username || url.password) invalid(field);
  return value;
}

function readFileEntry(value, field) {
  const data = record(value, field);
  const result = textFields(data, fileText, field);
  const maxBytes = data.kind === "upload" ? MAX_CHALLENGE_FILE_BYTES : 104_857_600;
  result.size_bytes = integer(data.size_bytes, 0, maxBytes, `${field}.size_bytes`);
  const hash = data.sha256 ?? null;
  if (hash !== null && (typeof hash !== "string" || !/^[0-9a-f]{64}$/i.test(hash))) invalid(`${field}.sha256`);
  result.sha256 = hash?.toLowerCase() ?? null;
  if (data.kind === "link") return { ...result, kind: "link", url: linkUrl(data.url, `${field}.url`) };
  if (data.kind !== "upload" || !result.sha256) invalid(field);

  const content = data.content_base64;
  if (typeof content !== "string" || content.length !== Math.ceil(result.size_bytes / 3) * 4
    || /[^A-Za-z0-9+/=]/.test(content)) invalid(`${field}.content_base64`);
  const padding = (3 - result.size_bytes % 3) % 3;
  const firstPadding = content.indexOf("=");
  if ((padding === 0 && firstPadding !== -1)
    || (padding > 0 && (firstPadding !== content.length - padding || !content.endsWith("=".repeat(padding))))) {
    invalid(`${field}.content_base64`);
  }
  return { ...result, kind: "upload", content_base64: content };
}

export function parseEventBundle(text) {
  let source;
  try {
    source = JSON.parse(text);
  } catch {
    throw new UserFacingError(translate("Choose a valid FlagForge event JSON file."));
  }
  if (source?.format !== FORMAT || source.version !== VERSION) {
    throw new UserFacingError(translate("This event file format or version is unsupported."));
  }
  const event = textFields(source.event, eventText, "event");
  event.max_team_size = integer(source.event.max_team_size, 1, 32, "event.max_team_size");
  if (!["draft", "upcoming", "live", "ended"].includes(source.event.status)) invalid("event.status");
  event.status = source.event.status;

  const slugs = new Set();
  const challenges = array(source.challenges, "challenges").map((challenge, index) => {
    const path = `challenges[${index}]`;
    const fields = textFields(challenge, challengeText, path);
    const slug = fields.slug.toLowerCase();
    if (slugs.has(slug)) invalid(`${path}.slug`);
    slugs.add(slug);
    if (!Object.hasOwn(labels.category, challenge.category)) invalid(`${path}.category`);
    if (!Object.hasOwn(labels.difficulty, challenge.difficulty)) invalid(`${path}.difficulty`);
    if (!["draft", "published", "archived"].includes(challenge.status)) invalid(`${path}.status`);
    return {
      ...fields, slug, category: challenge.category, difficulty: challenge.difficulty, status: challenge.status,
      points: integer(challenge.points, 10, 5000, `${path}.points`),
      secret: challenge.secret == null ? null : textFields(challenge.secret, secretText, `${path}.secret`),
      hints: array(challenge.hints, `${path}.hints`).map((hint, i) => ({
        ...textFields(hint, hintText, `${path}.hints[${i}]`),
        sort_order: integer(hint.sort_order, 0, 50, `${path}.hints[${i}].sort_order`),
      })),
      files: array(challenge.files, `${path}.files`).map((file, i) =>
        readFileEntry(file, `${path}.files[${i}]`)),
    };
  });
  const announcements = array(source.announcements, "announcements").map((announcement, index) => {
    const path = `announcements[${index}]`;
    const fields = textFields(announcement, announcementText, path);
    if (typeof announcement.pinned !== "boolean") invalid(`${path}.pinned`);
    return { ...fields, pinned: announcement.pinned };
  });
  return { format: FORMAT, version: VERSION, event, challenges, announcements };
}

function pick(value, fields) {
  return Object.fromEntries(fields.map((field) => [field, value[field] ?? null]));
}

async function listAll(client, list, filters) {
  const result = [];
  for (;;) {
    const page = await list(client, {
      query: { ...filters, limit: 100, offset: result.length, sort: "id", order: "asc" },
    });
    result.push(...page.items);
    if (page.items.length === 0 || result.length >= page.total) return result;
  }
}

function filePath(key) {
  return `${FILE_API}/${key.split("/").map(encodeURIComponent).join("/")}`;
}

function base64Encode(buffer) {
  const bytes = new Uint8Array(buffer);
  let result = "";
  const chunkSize = 24 * 1024;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    result += btoa(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)));
  }
  return result;
}

function base64Decode(content) {
  const binary = atob(content);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

async function exportAttachment(client, row) {
  const fields = pick(row, [...Object.keys(fileText), "size_bytes", "sha256"]);
  fields.sha256 = fields.sha256 || null;
  const key = row.object_key || (row.download_url.startsWith(FILE_MOUNT)
    ? decodeURIComponent(row.download_url.slice(FILE_MOUNT.length)) : null);
  if (!key) return { ...fields, kind: "link", url: linkUrl(row.download_url, row.file_name) };

  const { config } = client;
  const headers = new Headers(config.defaultHeaders);
  if (config.anonKey) headers.set(config.anonHeaderName, config.anonKey);
  const url = `${config.baseUrl}${config.serverUrl}${filePath(key)}`;
  const response = await config.fetch(url, { credentials: config.credentials, headers, redirect: "error" });
  if (!response.ok) {
    throw new UserFacingError(translate("Could not export the attachment {name}.", { name: row.file_name }));
  }
  if (Number(response.headers.get("content-length")) > MAX_CHALLENGE_FILE_BYTES) {
    throw new UserFacingError(translate("The attachment {name} exceeds the 25 MiB upload limit.", { name: row.file_name }));
  }
  const bytes = await response.arrayBuffer();
  if (bytes.byteLength > MAX_CHALLENGE_FILE_BYTES) {
    throw new UserFacingError(translate("The attachment {name} exceeds the 25 MiB upload limit.", { name: row.file_name }));
  }
  const sha256 = await computeSha256Hex(bytes);
  if (!sha256 || (row.sha256 && row.sha256.toLowerCase() !== sha256)) {
    throw new UserFacingError(translate("The checksum for {name} could not be verified.", { name: row.file_name }));
  }
  return { ...fields, kind: "upload", size_bytes: bytes.byteLength, sha256, content_base64: base64Encode(bytes) };
}

export async function exportEventBundle(client, eventId) {
  const [event, rows, announcements] = await Promise.all([
    getEvent(client, { path: { id: eventId } }),
    listAll(client, listChallenge, { filter_event_id: eventId }),
    listAll(client, listAnnouncement, { filter_event_id: eventId }),
  ]);
  const challenges = [];
  for (const row of rows) {
    const filters = { filter_challenge_id: row.id };
    const [secrets, hints, attachments] = await Promise.all([
      listChallengeSecret(client, { query: { ...filters, limit: 1 } }),
      listAll(client, listChallengeHint, filters),
      listAll(client, listChallengeFile, filters),
    ]);
    if (row.attachment_url && !attachments.some((file) => file.download_url === row.attachment_url)) {
      const path = row.attachment_url.split(/[?#]/)[0];
      attachments.push({
        file_name: path.split("/").filter(Boolean).at(-1)?.slice(-180) || "attachment",
        download_url: row.attachment_url,
        size_bytes: 0,
      });
    }
    const files = [];
    for (const attachment of attachments) files.push(await exportAttachment(client, attachment));
    challenges.push({
      ...pick(row, [...Object.keys(challengeText), "category", "difficulty", "status", "points"]),
      secret: secrets.items[0] ? pick(secrets.items[0], Object.keys(secretText)) : null,
      hints: hints.map((hint) => pick(hint, [...Object.keys(hintText), "sort_order"])),
      files,
    });
  }
  return {
    format: FORMAT, version: VERSION,
    event: pick(event, [...Object.keys(eventText), "max_team_size", "status"]),
    announcements: announcements.map((item) => pick(item, [...Object.keys(announcementText), "pinned"])),
    challenges,
  };
}

async function discardUploads(client, keys) {
  await Promise.allSettled(keys.map((key) => client.request({ method: "DELETE", path: filePath(key) })));
}

export async function prepareEventImport(client, bundle, onProgress) {
  const body = {
    import_key: crypto.randomUUID().replaceAll("-", ""),
    payload: { event: bundle.event, announcements: bundle.announcements, challenges: [] },
  };
  const uploaded = [];
  const total = bundle.challenges.reduce((sum, item) =>
    sum + item.files.filter((file) => file.kind === "upload").length, 0);
  try {
    for (const challenge of bundle.challenges) {
      const files = [];
      for (const entry of challenge.files) {
        const fields = pick(entry, [...Object.keys(fileText), "size_bytes", "sha256"]);
        if (entry.kind === "link") {
          files.push({ ...fields, download_url: entry.url });
          continue;
        }
        onProgress?.(uploaded.length + 1, total);
        const bytes = base64Decode(entry.content_base64);
        if (await computeSha256Hex(bytes) !== entry.sha256) {
          throw new UserFacingError(translate("The checksum for {name} could not be verified.", { name: entry.file_name }));
        }
        const form = new FormData();
        form.append("file", new Blob([bytes], { type: entry.content_type || "application/octet-stream" }), entry.file_name);
        const stored = await uploadChallengeFileUpload(client, { body: form });
        if (!stored?.object_key) throw new UserFacingError(translate("Upload failed"));
        uploaded.push(stored.object_key);
        if (stored.size_bytes !== bytes.byteLength) throw new UserFacingError(translate("Upload failed"));
        files.push({ ...fields, object_key: stored.object_key, download_url: `${FILE_MOUNT}${stored.object_key}` });
      }
      body.payload.challenges.push({ ...challenge, files });
    }
    if (new TextEncoder().encode(JSON.stringify(body)).length > MAX_MANIFEST_BYTES) {
      throw new UserFacingError(translate("The event details exceed the server’s 1 MiB request limit."));
    }
    return { body, uploaded, attempted: false };
  } catch (error) {
    await discardUploads(client, uploaded);
    throw error;
  }
}

export class EventImportPending extends UserFacingError {
  constructor() {
    super(translate("The server did not confirm the import. Retry to check the same import."));
  }
}

async function findImportedEvent(client, key) {
  const response = await listEventImport(client, {
    query: { filter_import_key: key, limit: 1 },
  });
  return response.items[0]?.event_id;
}

export async function commitEventImport(client, transfer) {
  const lookup = () => findImportedEvent(client, transfer.body.import_key)
    .catch(() => { throw new EventImportPending(); });
  const retrying = transfer.attempted;
  if (retrying) {
    const existing = await lookup();
    if (existing) return existing;
  }
  transfer.attempted = true;

  try {
    const receipt = await createEventImport(client, { body: transfer.body });
    if (receipt?.event_id) return receipt.event_id;
  } catch (error) {
    const existing = await lookup();
    if (existing) return existing;
    // A disconnected request or gateway timeout may still commit. Keep its files available for a retry.
    if (retrying || !(error instanceof ApiError) || [502, 503, 504].includes(error.status)) {
      throw new EventImportPending();
    }
    await discardUploads(client, transfer.uploaded);
    throw error;
  }
  const existing = await lookup();
  if (existing) return existing;
  throw new EventImportPending();
}
