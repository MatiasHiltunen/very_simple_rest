# FlagForge CTF — TypeScript-Configured CTF Platform Example

**FlagForge CTF** is a complete, usable Capture The Flag (CTF) platform built with **Very Simple REST (VSR)** using a TypeScript service configuration ([vsr.config.ts](./vsr.config.ts)) instead of hand-writing `.eon`, paired with a zero-build dark-mode web client ([public/](./public/)) powered by the generated browser TypeScript/JavaScript SDK.

## What It Demonstrates

- **TypeScript-first VSR configuration (`vsr.config.ts`)**: Uses `defineService(...)` from `@matiashiltunen/vsr` to materialize `api.eon`, pass `vsr check --strict` with zero warnings, and generate a browser-ready TypeScript + JS client (`public/gen/client`).
- **Server-enforced challenge access and scoring**
  - The API limits challenge secrets and the starter-pack record to organizers. The six practice answers are public in this repository. Use challenges with private answers for a scored event.
  - Players can see a challenge, its hints, and its attachments once the organizer publishes the challenge and makes its event visible. Withdrawing either also withdraws direct downloads.
  - Browser login uses a Secure, HttpOnly session cookie. The client sends a separate CSRF token for writes.
  - `POST /api/solves` enforces a 5-clause server-side SQL `EXISTS` policy (`policies.admin_bypass: false`):
    1. Caller is a member of `team_id` (`TeamMember`).
    2. Team is registered for `event_id` (`EventRegistration`).
    3. Event is currently `live` (`Event`).
    4. Challenge belongs to `event_id`, is `published`, and `awarded_points` matches `Challenge.points`.
    5. `submitted_flag` matches `ChallengeSecret.flag_value` in SQL.
  - `Solve` and `TeamMember` use `api.fields` projections so `submitted_flag` and `join_code` are accepted on `POST` but **never returned** in API responses.
  - `TeamInvite` is readable only by the team captain and team members; players join teams by supplying the secret invite code.
- **Transactional atomic counters (`on_create` / `on_delete`)**: Creating or revoking a `Solve` atomically increments/decrements both `Challenge.solve_count` and `Team.total_solves`; joining/leaving a team atomically maintains `Team.member_count`.
- **Zero-N+1 batched read augmentations (`aggregate`, `exists`, `embed`)**:
  - `Event`: batched `published_challenges`, `registered_teams`, `total_solves` counts + `detail` context embedded `announcements`.
  - `Challenge`: batched `viewer_solved` boolean + `detail` context embedded `hints`.
  - `Team`: batched `viewer_is_member` boolean + `detail` context embedded `members`.
- **Organizer Actions & Security Headers**: `POST /api/events/{id}/go-live`, `POST /api/events/{id}/end`, `POST /api/challenges/{id}/publish`, `POST /api/challenges/{id}/archive`, plus strict `Content-Security-Policy` and `Permissions-Policy` response headers.

## Quick Start

From `examples/ctf_platform/`:

```bash
# 1. Validate the TypeScript schema and materialize api.eon
npm run typecheck
npm run check

# 2. Initialize local .env, SQLite database, and an organizer/admin account
export JWT_SECRET="$(openssl rand -hex 32)"
export ADMIN_EMAIL="organizer@flagforge.local"
read -rs -p "Organizer password: " ADMIN_PASSWORD
echo
export ADMIN_PASSWORD
node ../../packages/vsr/bin/vsr.mjs setup --non-interactive
unset ADMIN_PASSWORD

# 3. Serve the API and browser SPA (default: http://127.0.0.1:8080)
npm run serve
```

Then open **`http://127.0.0.1:8080`** in your browser:

1. **As Organizer (`organizer@flagforge.local`):**
   - Click **Sign In**, open **Organizer Studio**, and click **Create Practice Event (6 Challenges)** (or create your own custom events, challenges, flags, hints, and announcements).
2. **As a Player:**
   - Sign out (or open a private window), click **Register** to create a player account.
   - Open **Teams** to create a team (automatically generating a private invite code) or join a friend's team using their invite code.
   - Open **Events**, click **Register [TAG]** on a live event, then open **Challenges** and submit flags!
   - Watch **Scoreboard** rank teams live with First Blood badges and atomic solve counters.

## Regenerating the Client After Editing `vsr.config.ts`

```bash
npm run typecheck
npm run check
npm run client
```

`npm run client` automatically re-renders `api.eon` from `vsr.config.ts` and regenerates `public/gen/client` (both `.ts` and browser-ready `.js` modules).
