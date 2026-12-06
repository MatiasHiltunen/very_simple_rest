import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { ApiError } from "../public/gen/client/index.js";
import {
  EventImportPending, commitEventImport, parseEventBundle, prepareEventImport,
} from "../public/js/event-transfer.js";

const bytes = Buffer.from([0, 0xff, 0x80, 2, 0x0a]);
const checksum = createHash("sha256").update(bytes).digest("hex");

function fixture() {
  return {
    format: "flagforge-event",
    version: 1,
    event: {
      slug: "fixture", title: "Testitapahtuma", summary: "Fixture introduction.",
      description: "Fixture instructions.", starts_at: "2027-01-01T10:00:00Z",
      ends_at: "2027-01-01T11:00:00Z", max_team_size: 4, status: "live",
    },
    announcements: [{ title: "Welcome", body: "Fixture announcement.", pinned: true }],
    challenges: [{
      slug: "fixture-task", title: "Testitehtävä", prompt: "Fixture prompt.", author_handle: "maker",
      category: "misc", difficulty: "easy", status: "published", points: 100,
      secret: { flag_value: "FLAG{fixture_example}", solution_notes: "Fixture notes." },
      hints: [{ title: "Hint", body: "Fixture hint.", sort_order: 1 }],
      files: [
        { kind: "upload", file_name: "octets.bin", content_type: "application/octet-stream",
          size_bytes: bytes.length, sha256: checksum, content_base64: bytes.toString("base64") },
        { kind: "link", file_name: "Notes", size_bytes: 0, url: "https://example.test/notes.txt" },
      ],
    }],
  };
}

test("event packages validate versions, related links, byte lengths, and challenge names", () => {
  const source = fixture();
  const parse = () => parseEventBundle(JSON.stringify(source));
  assert.equal(parse().event.title, "Testitapahtuma");
  assert.equal(parse().challenges[0].files[0].content_base64, bytes.toString("base64"));
  source.version = 2;
  assert.throws(parse, /version is unsupported/);
  source.version = 1;
  source.challenges[0].files[0].size_bytes = 99;
  assert.throws(parse, /content_base64/);
  source.challenges[0].files[0].size_bytes = bytes.length;
  source.challenges[0].files[1].url = "javascript:alert(1)";
  assert.throws(parse, /files\[1\]\.url/);
  source.challenges[0].files[1].url = "https://example.test/notes.txt";
  source.challenges.push({ ...source.challenges[0], slug: "FIXTURE-TASK" });
  assert.throws(parse, /challenges\[1\]\.slug/);
});

test("preparation sends exact bytes through the upload endpoint and keeps the final manifest small", async () => {
  const client = {
    async request({ path, body }) {
      assert.equal(path, "/uploads/challenge-files");
      const file = body.get("file");
      assert.equal(file.name, "octets.bin");
      assert.deepEqual(Buffer.from(await file.arrayBuffer()), bytes);
      return { object_key: "artifacts/new-file.bin", size_bytes: bytes.length };
    },
  };
  const bundle = parseEventBundle(JSON.stringify(fixture()));
  const transfer = await prepareEventImport(client, bundle);
  const [upload, link] = transfer.body.payload.challenges[0].files;
  assert.equal(upload.download_url, "/challenge-files/artifacts/new-file.bin");
  assert.equal(upload.sha256, checksum);
  assert.equal(link.download_url, "https://example.test/notes.txt");
  assert.equal(Object.hasOwn(upload, "content_base64"), false);
});

test("a later checksum failure discards files already staged for the same import", async () => {
  const bundle = fixture();
  bundle.challenges[0].files.push({
    ...bundle.challenges[0].files[0], file_name: "broken.bin", sha256: "0".repeat(64),
  });
  const requests = [];
  const client = {
    async request({ method, path }) {
      requests.push([method, path]);
      return { object_key: "artifacts/staged.bin", size_bytes: bytes.length };
    },
  };
  await assert.rejects(prepareEventImport(client, parseEventBundle(JSON.stringify(bundle))), /checksum for broken.bin/);
  assert.deepEqual(requests, [
    ["POST", "/uploads/challenge-files"],
    ["DELETE", "/uploads/challenge-files/artifacts/staged.bin"],
  ]);
});

test("a retry after a lost response looks up the same import receipt", async () => {
  const requests = [];
  const body = { import_key: "1".repeat(32), payload: {} };
  let visibleReceipt = null;
  let firstAttempt = true;
  const client = {
    async request(options) {
      requests.push(options);
      if (options.method === "POST") {
        assert.equal(options.body.import_key, body.import_key);
        if (firstAttempt) {
          firstAttempt = false;
          throw new TypeError("fixture disconnected during commit");
        }
        throw new ApiError("fixture write is busy", 500);
      }
      assert.equal(options.method, "GET");
      assert.equal(options.query.filter_import_key, body.import_key);
      return { items: visibleReceipt ? [visibleReceipt] : [] };
    },
  };
  const transfer = { body, uploaded: ["artifacts/staged.bin"], attempted: false };
  await assert.rejects(commitEventImport(client, transfer), EventImportPending);
  await assert.rejects(commitEventImport(client, transfer), EventImportPending);
  visibleReceipt = { event_id: 7 };
  assert.equal(await commitEventImport(client, transfer), 7);
  assert.deepEqual(requests.map(({ method }) => method), ["POST", "GET", "GET", "POST", "GET", "GET"]);
});
