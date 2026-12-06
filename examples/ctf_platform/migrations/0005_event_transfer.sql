CREATE VIEW ctf_attached_file_keys AS
SELECT object_key FROM ctf_challenge_file WHERE object_key IS NOT NULL
UNION
SELECT substr(download_url, length('/challenge-files/') + 1)
FROM ctf_challenge_file WHERE download_url LIKE '/challenge-files/%'
UNION
SELECT substr(attachment_url, length('/challenge-files/') + 1)
FROM ctf_challenge WHERE attachment_url LIKE '/challenge-files/%';

CREATE TABLE ctf_event_import (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_key TEXT NOT NULL UNIQUE CHECK (
        length(import_key) = 32 AND import_key NOT GLOB '*[^0-9a-f]*'
    ),
    event_id INTEGER REFERENCES ctf_event(id) ON DELETE CASCADE,
    payload TEXT NOT NULL CHECK (json_valid(payload))
);

-- Resolve a source challenge to a globally unique slug for this import. The
-- same mapping remains valid for the dependent inserts after the challenge exists.
CREATE VIEW ctf_import_challenge_rows AS
SELECT i.id AS import_id, i.event_id, item.value AS challenge,
    CASE WHEN EXISTS (
        SELECT 1 FROM ctf_challenge c
        WHERE c.event_id <> i.event_id AND c.slug = lower(trim(item.value->>'$.slug'))
    ) THEN substr(lower(trim(item.value->>'$.slug')), 1, 66 - length(item.key))
        || '-' || i.import_key || '-' || item.key
    ELSE lower(trim(item.value->>'$.slug')) END AS slug
FROM ctf_event_import i, json_each(i.payload, '$.challenges') item
WHERE i.event_id IS NOT NULL;

-- All import writes share the transaction of the organizer's POST.
CREATE TRIGGER ctf_event_import_apply AFTER INSERT ON ctf_event_import
BEGIN
    SELECT CASE WHEN json_type(NEW.payload, '$.event') IS NOT 'object'
        OR json_type(NEW.payload, '$.challenges') IS NOT 'array'
        OR json_type(NEW.payload, '$.announcements') IS NOT 'array'
        OR length(trim(NEW.payload->>'$.event.slug')) NOT BETWEEN 2 AND 80
        OR length(trim(NEW.payload->>'$.event.title')) NOT BETWEEN 3 AND 140
        OR length(trim(NEW.payload->>'$.event.summary')) NOT BETWEEN 3 AND 280
        OR length(trim(NEW.payload->>'$.event.description')) NOT BETWEEN 3 AND 8000
        OR length(trim(NEW.payload->>'$.event.starts_at')) NOT BETWEEN 4 AND 64
        OR length(trim(NEW.payload->>'$.event.ends_at')) NOT BETWEEN 4 AND 64
        OR json_type(NEW.payload, '$.event.max_team_size') IS NOT 'integer'
        OR (NEW.payload->>'$.event.max_team_size') NOT BETWEEN 1 AND 32
    THEN RAISE(ABORT, 'Invalid event import details') END;

    INSERT INTO ctf_event (slug, title, summary, description, starts_at, ends_at, max_team_size, status)
    SELECT CASE WHEN EXISTS (
            SELECT 1 FROM ctf_event WHERE slug = lower(trim(NEW.payload->>'$.event.slug'))
        ) THEN substr(lower(trim(NEW.payload->>'$.event.slug')), 1, 47) || '-' || NEW.import_key
        ELSE lower(trim(NEW.payload->>'$.event.slug')) END,
        trim(NEW.payload->>'$.event.title'), trim(NEW.payload->>'$.event.summary'),
        trim(NEW.payload->>'$.event.description'), trim(NEW.payload->>'$.event.starts_at'),
        trim(NEW.payload->>'$.event.ends_at'), NEW.payload->>'$.event.max_team_size', 'draft';

    UPDATE ctf_event_import SET event_id = last_insert_rowid() WHERE id = NEW.id;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM ctf_import_challenge_rows r WHERE r.import_id = NEW.id AND (
            length(trim(r.challenge->>'$.slug')) NOT BETWEEN 2 AND 100
            OR length(trim(r.challenge->>'$.title')) NOT BETWEEN 2 AND 140
            OR length(trim(r.challenge->>'$.prompt')) NOT BETWEEN 5 AND 12000
            OR length(trim(r.challenge->>'$.author_handle')) NOT BETWEEN 2 AND 64
            OR length(trim(r.challenge->>'$.connection_info')) > 500
            OR (r.challenge->>'$.category') NOT IN ('web', 'crypto', 'pwn', 'rev', 'forensics', 'osint', 'misc')
            OR (r.challenge->>'$.difficulty') NOT IN ('easy', 'medium', 'hard', 'insane')
            OR (r.challenge->>'$.status') NOT IN ('draft', 'published', 'archived')
            OR json_type(r.challenge, '$.points') IS NOT 'integer'
            OR (r.challenge->>'$.points') NOT BETWEEN 10 AND 5000
            OR json_type(r.challenge, '$.files') IS NOT 'array'
            OR json_type(r.challenge, '$.hints') IS NOT 'array'
            OR coalesce(json_type(r.challenge, '$.secret'), 'null') NOT IN ('null', 'object')
        )
    ) THEN RAISE(ABORT, 'Invalid challenge in event import') END;

    INSERT INTO ctf_challenge (
        event_id, slug, title, category, difficulty, points, status, prompt, connection_info, author_handle, solve_count
    )
    SELECT r.event_id, r.slug, trim(r.challenge->>'$.title'), r.challenge->>'$.category',
        r.challenge->>'$.difficulty', r.challenge->>'$.points', r.challenge->>'$.status',
        trim(r.challenge->>'$.prompt'), trim(r.challenge->>'$.connection_info'),
        trim(r.challenge->>'$.author_handle'), 0
    FROM ctf_import_challenge_rows r WHERE r.import_id = NEW.id;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM ctf_import_challenge_rows r, json_each(r.challenge, '$.hints') h
        WHERE r.import_id = NEW.id AND (
            length(trim(h.value->>'$.title')) NOT BETWEEN 2 AND 120
            OR length(trim(h.value->>'$.body')) NOT BETWEEN 2 AND 2000
            OR json_type(h.value, '$.sort_order') IS NOT 'integer'
            OR (h.value->>'$.sort_order') NOT BETWEEN 0 AND 50
        )
    ) THEN RAISE(ABORT, 'Invalid hint in event import') END;

    INSERT INTO ctf_challenge_hint (challenge_id, title, body, sort_order)
    SELECT c.id, trim(h.value->>'$.title'), trim(h.value->>'$.body'), h.value->>'$.sort_order'
    FROM ctf_import_challenge_rows r
    JOIN ctf_challenge c ON c.event_id = r.event_id AND c.slug = r.slug
    JOIN json_each(r.challenge, '$.hints') h
    WHERE r.import_id = NEW.id;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM ctf_import_challenge_rows r WHERE r.import_id = NEW.id
        AND json_type(r.challenge, '$.secret') = 'object'
        AND (
            length(trim(r.challenge->>'$.secret.flag_value')) NOT BETWEEN 4 AND 256
            OR length(trim(r.challenge->>'$.secret.solution_notes')) > 8000
        )
    ) THEN RAISE(ABORT, 'Invalid flag in event import') END;

    INSERT INTO ctf_challenge_secret (challenge_id, flag_value, solution_notes)
    SELECT c.id, trim(r.challenge->>'$.secret.flag_value'), trim(r.challenge->>'$.secret.solution_notes')
    FROM ctf_import_challenge_rows r
    JOIN ctf_challenge c ON c.event_id = r.event_id AND c.slug = r.slug
    WHERE r.import_id = NEW.id AND json_type(r.challenge, '$.secret') = 'object';

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM ctf_import_challenge_rows r, json_each(r.challenge, '$.files') f
        WHERE r.import_id = NEW.id AND (
            length(trim(f.value->>'$.file_name')) NOT BETWEEN 1 AND 180
            OR length(f.value->>'$.download_url') NOT BETWEEN 1 AND 500
            OR length(f.value->>'$.object_key') > 260
            OR length(f.value->>'$.content_type') > 140
            OR length(f.value->>'$.description') > 240
            OR json_type(f.value, '$.size_bytes') IS NOT 'integer'
            OR (f.value->>'$.size_bytes') NOT BETWEEN 0 AND 104857600
            OR (f.value->>'$.sha256') IS NOT NULL AND (
                length(f.value->>'$.sha256') <> 64 OR (f.value->>'$.sha256') GLOB '*[^0-9a-f]*'
            )
            OR (f.value->>'$.object_key') IS NOT NULL
                AND (f.value->>'$.download_url') <> '/challenge-files/' || (f.value->>'$.object_key')
            OR (f.value->>'$.object_key') IS NULL
                AND (f.value->>'$.download_url') NOT LIKE 'https://%'
                AND (f.value->>'$.download_url') NOT LIKE 'http://%'
                AND (f.value->>'$.download_url') NOT GLOB '/[^/\\]*'
        )
    ) THEN RAISE(ABORT, 'Invalid attachment in event import') END;

    INSERT INTO ctf_challenge_file (
        challenge_id, file_name, download_url, object_key, content_type, size_bytes, sha256, description
    )
    SELECT c.id, trim(f.value->>'$.file_name'), f.value->>'$.download_url', f.value->>'$.object_key',
        f.value->>'$.content_type', f.value->>'$.size_bytes', f.value->>'$.sha256', f.value->>'$.description'
    FROM ctf_import_challenge_rows r
    JOIN ctf_challenge c ON c.event_id = r.event_id AND c.slug = r.slug
    JOIN json_each(r.challenge, '$.files') f
    WHERE r.import_id = NEW.id;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM json_each(NEW.payload, '$.announcements') a WHERE
            length(trim(a.value->>'$.title')) NOT BETWEEN 3 AND 140
            OR length(trim(a.value->>'$.body')) NOT BETWEEN 3 AND 4000
            OR coalesce(json_type(a.value, '$.pinned'), '') NOT IN ('true', 'false')
    ) THEN RAISE(ABORT, 'Invalid announcement in event import') END;

    INSERT INTO ctf_announcement (event_id, title, body, pinned)
    SELECT i.event_id, trim(a.value->>'$.title'), trim(a.value->>'$.body'), a.value->>'$.pinned'
    FROM ctf_event_import i, json_each(NEW.payload, '$.announcements') a
    WHERE i.id = NEW.id;

    -- Keep only the receipt so a retry can resolve the result without storing another copy of the flags.
    UPDATE ctf_event_import SET payload = '{}' WHERE id = NEW.id;
END;

CREATE TRIGGER ctf_event_import_receipt_update BEFORE UPDATE ON ctf_event_import
WHEN OLD.payload = '{}'
BEGIN
    SELECT RAISE(ABORT, 'Event import receipts are immutable');
END;
