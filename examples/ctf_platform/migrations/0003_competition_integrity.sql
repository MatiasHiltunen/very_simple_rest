-- The same visibility decision protects lists, nested projections and stored files.
CREATE VIEW ctf_public_challenge AS
SELECT c.id, c.event_id FROM ctf_challenge c JOIN ctf_event e ON e.id = c.event_id
WHERE c.status = 'published' AND e.status IN ('upcoming', 'live', 'ended');

CREATE VIEW ctf_public_file_keys AS
SELECT f.object_key FROM ctf_challenge_file f JOIN ctf_public_challenge p ON p.id = f.challenge_id
WHERE f.object_key IS NOT NULL
UNION
SELECT substr(f.download_url, length('/challenge-files/') + 1)
FROM ctf_challenge_file f JOIN ctf_public_challenge p ON p.id = f.challenge_id
WHERE f.download_url LIKE '/challenge-files/%'
UNION
SELECT substr(c.attachment_url, length('/challenge-files/') + 1)
FROM ctf_challenge c JOIN ctf_public_challenge p ON p.id = c.id
WHERE c.attachment_url LIKE '/challenge-files/%';

-- Reconcile historical user-writable counters once, then let transactional
-- VSR lifecycle hooks maintain them. Check real membership for each capacity decision.
UPDATE ctf_team SET
    member_count = (SELECT count(*) FROM ctf_team_member m WHERE m.team_id = ctf_team.id),
    total_solves = (SELECT count(*) FROM ctf_solve s WHERE s.team_id = ctf_team.id);

CREATE INDEX idx_ctf_team_total_solves ON ctf_team (total_solves);
CREATE INDEX idx_ctf_team_member_count ON ctf_team (member_count);

CREATE TRIGGER ctf_team_initial_counts BEFORE INSERT ON ctf_team
WHEN NEW.member_count <> 0 OR NEW.total_solves <> 0
BEGIN SELECT RAISE(ABORT, 'Team counters start at zero'); END;

CREATE TRIGGER ctf_registration_capacity BEFORE INSERT ON ctf_event_registration
WHEN (SELECT count(*) FROM ctf_team_member WHERE team_id = NEW.team_id)
     > (SELECT max_team_size FROM ctf_event WHERE id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'Team exceeds event roster limit'); END;

CREATE TRIGGER ctf_join_capacity BEFORE INSERT ON ctf_team_member
WHEN EXISTS (
    SELECT 1 FROM ctf_event_registration r JOIN ctf_event e ON e.id = r.event_id
    WHERE r.team_id = NEW.team_id AND e.status IN ('upcoming', 'live')
      AND e.max_team_size <= (SELECT count(*) FROM ctf_team_member WHERE team_id = NEW.team_id)
)
BEGIN SELECT RAISE(ABORT, 'Event roster is full'); END;

CREATE TRIGGER ctf_event_capacity BEFORE UPDATE OF status, max_team_size ON ctf_event
WHEN NEW.status IN ('upcoming', 'live') AND EXISTS (
    SELECT 1 FROM ctf_event_registration r JOIN ctf_team_member m ON m.team_id = r.team_id
    WHERE r.event_id = NEW.id GROUP BY r.team_id HAVING count(*) > NEW.max_team_size
)
BEGIN SELECT RAISE(ABORT, 'A registered team exceeds the event roster limit'); END;
