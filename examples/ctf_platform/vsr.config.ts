import { defineService } from "../../packages/vsr/src/index.js";

const publishedChallenge = (rowField: string) => ({
  exists: { resource: "PublicChallenge", where: [{ field: "id", equals_field: rowField }] },
});
const visibleEvent = (rowField: string) => ({
  exists: { resource: "Event", where: [
    { field: "id", equals_field: rowField },
    { not: { field: "status", equals: "draft" } },
  ] },
});

/**
 * FlagForge CTF Platform — Declarative VSR Backend Contract (TypeScript Config)
 *
 * Demonstrates a complete, security-hardened Capture The Flag (CTF) platform:
 * - Admin/organizer management of Events, Challenges, Hints, Announcements, and
 *   admin-only ChallengeSecrets (flags are NEVER exposed to players).
 * - Team creation, private invite codes (TeamInvite), and server-verified joining
 *   via `policies.create.require` + `api.fields` projection hiding secrets.
 * - Server-enforced flag verification on `Solve` (`policies.admin_bypass: false`):
 *   validates team membership, event registration, live event status, published
 *   challenge + exact point value, and secret flag match in SQL — without custom
 *   backend code and without ever exposing flags to clients.
 * - Atomic transactional counter hooks (`on_create` / `on_delete`) maintaining
 *   `Challenge.solve_count`, `Team.member_count`, and `Team.total_solves`.
 * - Zero-N+1 batched read augmentations (`aggregate`, `exists`, `embed`) with
 *   response contexts (`card` vs `detail`).
 */
export default defineService({
  module: "flagforge_ctf",
  database: {
    engine: {
      kind: "Sqlx",
    },
  },
  logging: {
    filter_env: "RUST_LOG",
    default_filter: "info",
    timestamp: "Millis",
  },
  runtime: {
    compression: {
      enabled: true,
      static_precompressed: false,
    },
  },
  clients: {
    ts: {
      output_dir: {
        path: "public/gen/client",
      },
      package_name: "flagforge-ctf-client",
      server_url: "/api",
      emit_js: true,
      include_builtin_auth: true,
    },
  },
  static: {
    mounts: [
      {
        mount: "/",
        dir: "public",
        mode: "Spa",
        cache: "NoStore",
      },
    ],
  },
  storage: {
    backends: [
      {
        name: "challenge_files",
        kind: "Local",
        dir: "var/uploads",
      },
    ],
    public_mounts: [
      {
        mount: "/challenge-files",
        backend: "challenge_files",
        public_keys_view: "ctf_public_file_keys",
        cache: "NoStore",
      },
    ],
    uploads: [
      {
        name: "challenge_file_upload",
        path: "uploads/challenge-files",
        backend: "challenge_files",
        prefix: "artifacts",
        max_bytes: 26_214_400,
        require_auth: true,
        roles: ["admin"],
        object_references_view: "ctf_attached_file_keys",
      },
    ],
  },
  security: {
    trusted_proxies: { proxies: ["127.0.0.1"] },
    requests: {
      json_max_bytes: 1_048_576,
    },
    cors: {
      origins_env: "CORS_ALLOWED_ORIGINS",
      allow_credentials: true,
      allow_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
      allow_headers: ["authorization", "content-type", "accept", "x-csrf-token"],
      expose_headers: ["content-length", "content-type"],
      max_age_seconds: 86400,
    },
    rate_limits: {
      create: { solves: { requests: 12, window_seconds: 60 } },
      login: {
        requests: 20,
        window_seconds: 300,
      },
      register: {
        requests: 10,
        window_seconds: 3600,
      },
    },
    headers: {
      frame_options: "Deny",
      hsts: { max_age_seconds: 31_536_000, include_subdomains: false },
      content_type_options: true,
      referrer_policy: "StrictOriginWhenCrossOrigin",
      content_security_policy:
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css; script-src 'self' 'sha256-TFU7xJqRTE5/PB6AznDGAQF3R4s7XE9sOdB3Cs7JTIM=' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js; worker-src 'self'; font-src 'self' data:; connect-src 'self'",
      permissions_policy: "camera=(), microphone=(), geolocation=()",
    },
    auth: {
      issuer: "flagforge_ctf",
      audience: "flagforge_ctf_players",
      access_token_ttl_seconds: 7200,
      session_cookie: {
        cookie_only: true,
        name: "__Host-flagforge_session", csrf_cookie_name: "__Host-flagforge_csrf",
        path: "/", secure: true, same_site: "Strict",
      },
      require_email_verification: false,
      portal: {
        path: "/account",
        title: "FlagForge Account",
      },
      admin_dashboard: {
        path: "/account/admin",
        title: "FlagForge Auth Admin",
      },
    },
  },
  enums: {
    EventStatus: ["draft", "upcoming", "live", "ended"],
    ChallengeCategory: ["web", "crypto", "pwn", "rev", "forensics", "osint", "misc"],
    ChallengeDifficulty: ["easy", "medium", "hard", "insane"],
    ChallengeStatus: ["draft", "published", "archived"],
    TeamMemberRole: ["captain", "member"],
  },
  mixins: {
    Timestamps: {
      fields: {
        created_at: { type: "DateTime", generated: "CreatedAt" },
        updated_at: { type: "DateTime", generated: "UpdatedAt" },
      },
    },
  },
  resources: {
    StarterPack: {
      table: "ctf_starter_pack",
      api_name: "starter-packs",
      roles: { read: "admin", create: "admin", update: "admin", delete: "admin" },
      fields: { id: { type: "I64", id: true }, payload: { type: "String" } },
    },
    // Read-only SQLite view installed by the competition integrity migration.
    PublicChallenge: {
      table: "ctf_public_challenge",
      roles: { read: "admin", create: "admin", update: "admin", delete: "admin" },
      fields: { id: { type: "I64", id: true }, event_id: { type: "I64" } },
    },
    Event: {
      table: "ctf_event",
      api_name: "events",
      policies: { read: visibleEvent("id") },
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      list: {
        default_limit: 50,
        max_limit: 100,
      },
      api: {
        fields: {
          id: "id",
          slug: "slug",
          title: "title",
          summary: "summary",
          description: "description",
          status: "status",
          starts_at: "starts_at",
          ends_at: "ends_at",
          max_team_size: "max_team_size",
          created_at: "created_at",
          updated_at: "updated_at",
          published_challenges: {
            aggregate: {
              from: "Challenge",
              op: "Count",
              where: {
                event_id: "$id",
                status: "published",
              },
            },
          },
          registered_teams: {
            aggregate: {
              from: "EventRegistration",
              op: "Count",
              where: {
                event_id: "$id",
              },
            },
          },
          total_solves: {
            aggregate: {
              from: "Solve",
              op: "Count",
              where: {
                event_id: "$id",
              },
            },
          },
          announcements: {
            embed: {
              from: "Announcement",
              where: {
                event_id: "$id",
              },
              sort: {
                by: "id",
                order: "Desc",
              },
              limit: 20,
            },
          },
        },
        default_context: "card",
        contexts: {
          card: [
            "id",
            "slug",
            "title",
            "summary",
            "description",
            "status",
            "starts_at",
            "ends_at",
            "max_team_size",
            "published_challenges",
            "registered_teams",
            "total_solves",
            "created_at",
            "updated_at",
          ],
          detail: [
            "id",
            "slug",
            "title",
            "summary",
            "description",
            "status",
            "starts_at",
            "ends_at",
            "max_team_size",
            "published_challenges",
            "registered_teams",
            "total_solves",
            "announcements",
            "created_at",
            "updated_at",
          ],
        },
      },
      actions: [
        {
          name: "go_live",
          path: "go-live",
          target: "Item",
          method: "POST",
          behavior: {
            kind: "UpdateFields",
            set: {
              status: "live",
            },
          },
        },
        {
          name: "end_event",
          path: "end",
          target: "Item",
          method: "POST",
          behavior: {
            kind: "UpdateFields",
            set: {
              status: "ended",
            },
          },
        },
      ],
      indexes: [
        { fields: ["status"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        slug: {
          type: "String",
          unique: true,
          transforms: ["trim", "lowercase"],
          garde: { length: { min: 2, max: 80 } },
        },
        title: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 3, max: 140 } },
        },
        summary: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 3, max: 280 } },
        },
        description: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 3, max: 8000 } },
        },
        status: { type: "EventStatus" },
        starts_at: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 4, max: 64 } },
        },
        ends_at: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 4, max: 64 } },
        },
        max_team_size: {
          type: "I64",
          garde: { range: { min: 1, max: 32 } },
        },
      },
    },

    EventImport: {
      table: "ctf_event_import",
      api_name: "event-imports",
      roles: { read: "admin", create: "admin", update: "admin", delete: "admin" },
      api: {
        fields: { id: "id", import_key: "import_key", event_id: "event_id" },
      },
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        import_key: { type: "String", unique: true, garde: { length: { min: 32, max: 32 } } },
        event_id: {
          type: "I64",
          nullable: true,
          relation: { references: "ctf_event.id", on_delete: "Cascade", nested_route: false },
        },
        payload: { type: "JsonObject" },
      },
    },

    Challenge: {
      table: "ctf_challenge",
      api_name: "challenges",
      policies: { read: publishedChallenge("id") },
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      list: {
        default_limit: 100,
        max_limit: 200,
      },
      api: {
        fields: {
          id: "id",
          event_id: "event_id",
          slug: "slug",
          title: "title",
          category: "category",
          difficulty: "difficulty",
          points: "points",
          status: "status",
          prompt: "prompt",
          connection_info: "connection_info",
          attachment_url: "attachment_url",
          author_handle: "author_handle",
          solve_count: "solve_count",
          created_at: "created_at",
          updated_at: "updated_at",
          viewer_solved: {
            exists: {
              from: "Solve",
              where: {
                challenge_id: "$id",
                user_id: "$user.id",
              },
            },
          },
          hints: {
            embed: {
              from: "ChallengeHint",
              where: {
                challenge_id: "$id",
              },
              sort: {
                by: "sort_order",
                order: "Asc",
              },
              limit: 10,
            },
          },
          file_count: {
            aggregate: {
              from: "ChallengeFile",
              op: "Count",
              where: {
                challenge_id: "$id",
              },
            },
          },
          files: {
            embed: {
              from: "ChallengeFile",
              where: {
                challenge_id: "$id",
              },
              sort: {
                by: "id",
                order: "Asc",
              },
              limit: 25,
            },
          },
        },
        default_context: "card",
        contexts: {
          card: [
            "id",
            "event_id",
            "slug",
            "title",
            "category",
            "difficulty",
            "points",
            "status",
            "prompt",
            "connection_info",
            "attachment_url",
            "author_handle",
            "solve_count",
            "file_count",
            "viewer_solved",
            "created_at",
            "updated_at",
          ],
          detail: [
            "id",
            "event_id",
            "slug",
            "title",
            "category",
            "difficulty",
            "points",
            "status",
            "prompt",
            "connection_info",
            "attachment_url",
            "author_handle",
            "solve_count",
            "file_count",
            "viewer_solved",
            "hints",
            "files",
            "created_at",
            "updated_at",
          ],
        },
      },
      actions: [
        {
          name: "publish",
          path: "publish",
          target: "Item",
          method: "POST",
          behavior: {
            kind: "UpdateFields",
            set: {
              status: "published",
            },
          },
        },
        {
          name: "archive",
          path: "archive",
          target: "Item",
          method: "POST",
          behavior: {
            kind: "UpdateFields",
            set: {
              status: "archived",
            },
          },
        },
      ],
      indexes: [
        { fields: ["event_id", "status"], unique: false },
        { fields: ["event_id", "category"], unique: false },
        { fields: ["status"], unique: false },
        { fields: ["points"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        event_id: {
          type: "I64",
          relation: {
            references: "ctf_event.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        slug: {
          type: "String",
          unique: true,
          transforms: ["trim", "lowercase"],
          garde: { length: { min: 2, max: 100 } },
        },
        title: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 140 } },
        },
        category: { type: "ChallengeCategory" },
        difficulty: { type: "ChallengeDifficulty" },
        points: {
          type: "I64",
          garde: { range: { min: 10, max: 5000 } },
        },
        status: { type: "ChallengeStatus" },
        prompt: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 5, max: 12000 } },
        },
        connection_info: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 500 } },
        },
        attachment_url: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 500 } },
        },
        author_handle: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 64 } },
        },
        solve_count: {
          type: "I64",
          garde: { range: { min: 0 } },
        },
      },
    },

    ChallengeSecret: {
      table: "ctf_challenge_secret",
      api_name: "challenge-secrets",
      use: ["Timestamps"],
      roles: {
        read: "admin",
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      indexes: [
        { fields: ["flag_value"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        challenge_id: {
          type: "I64",
          unique: true,
          relation: {
            references: "ctf_challenge.id",
            on_delete: "Cascade",
            nested_route: false,
          },
        },
        flag_value: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 4, max: 256 } },
        },
        solution_notes: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 8000 } },
        },
      },
    },

    ChallengeFile: {
      table: "ctf_challenge_file",
      api_name: "challenge-files",
      policies: { read: publishedChallenge("challenge_id") },
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      list: {
        default_limit: 100,
        max_limit: 200,
      },
      indexes: [
        { fields: ["challenge_id"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        challenge_id: {
          type: "I64",
          relation: {
            references: "ctf_challenge.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        file_name: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 1, max: 180 } },
        },
        download_url: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 1, max: 500 } },
        },
        object_key: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 260 } },
        },
        content_type: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 140 } },
        },
        size_bytes: {
          type: "I64",
          garde: { range: { min: 0, max: 104_857_600 } },
        },
        sha256: {
          type: "String",
          nullable: true,
          transforms: ["trim", "lowercase"],
          garde: { length: { max: 64 } },
        },
        description: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 240 } },
        },
      },
    },

    ChallengeHint: {
      table: "ctf_challenge_hint",
      api_name: "challenge-hints",
      policies: { read: publishedChallenge("challenge_id") },
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      indexes: [
        { fields: ["challenge_id", "sort_order"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        challenge_id: {
          type: "I64",
          relation: {
            references: "ctf_challenge.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        title: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 120 } },
        },
        body: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 2000 } },
        },
        sort_order: {
          type: "I64",
          garde: { range: { min: 1, max: 50 } },
        },
      },
    },

    Team: {
      table: "ctf_team",
      api_name: "teams",
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "user",
        update: "user",
        delete: "user",
      },
      policies: {
        admin_bypass: true,
        create: {
          assign: ["captain_user_id=user.id"],
          require: { all_of: [
            { field: "member_count", equals: 0 },
            { field: "total_solves", equals: 0 },
          ] },
        },
        update: "captain_user_id=user.id",
        delete: "captain_user_id=user.id",
      },
      list: {
        default_limit: 50,
        max_limit: 200,
      },
      api: {
        fields: {
          id: "id",
          name: "name",
          tag: "tag",
          affiliation: "affiliation",
          bio: "bio",
          captain_user_id: "captain_user_id",
          member_count: "member_count",
          total_solves: "total_solves",
          created_at: "created_at",
          updated_at: "updated_at",
          viewer_is_member: {
            exists: {
              from: "TeamMember",
              where: {
                team_id: "$id",
                user_id: "$user.id",
              },
            },
          },
          members: {
            embed: {
              from: "TeamMember",
              where: {
                team_id: "$id",
              },
              sort: {
                by: "id",
                order: "Asc",
              },
              limit: 16,
            },
          },
        },
        default_context: "card",
        contexts: {
          card: [
            "id",
            "name",
            "tag",
            "affiliation",
            "bio",
            "captain_user_id",
            "member_count",
            "total_solves",
            "viewer_is_member",
            "created_at",
            "updated_at",
          ],
          detail: [
            "id",
            "name",
            "tag",
            "affiliation",
            "bio",
            "captain_user_id",
            "member_count",
            "total_solves",
            "viewer_is_member",
            "members",
            "created_at",
            "updated_at",
          ],
        },
      },
      indexes: [
        { fields: ["captain_user_id"], unique: false },
        { fields: ["total_solves"], unique: false },
        { fields: ["member_count"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        name: {
          type: "String",
          unique: true,
          transforms: ["trim"],
          garde: { length: { min: 2, max: 64 } },
        },
        tag: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 12 } },
        },
        affiliation: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 120 } },
        },
        bio: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 500 } },
        },
        captain_user_id: { type: "I64" },
        member_count: {
          type: "I64",
          garde: { range: { min: 0 } },
        },
        total_solves: {
          type: "I64",
          garde: { range: { min: 0 } },
        },
      },
    },

    TeamInvite: {
      table: "ctf_team_invite",
      api_name: "team-invites",
      use: ["Timestamps"],
      roles: {
        read: "user",
        create: "user",
        update: "user",
        delete: "user",
      },
      policies: {
        admin_bypass: true,
        read: {
          any_of: [
            "captain_user_id=user.id",
            {
              exists: {
                resource: "TeamMember",
                where: [
                  { field: "team_id", equals_field: "team_id" },
                  "user_id=user.id",
                ],
              },
            },
          ],
        },
        create: {
          assign: ["captain_user_id=user.id"],
          require: {
            exists: {
              resource: "Team",
              where: [
                { field: "id", equals: "input.team_id" },
                "captain_user_id=user.id",
              ],
            },
          },
        },
        update: "captain_user_id=user.id",
        delete: "captain_user_id=user.id",
      },
      indexes: [
        { fields: ["captain_user_id"], unique: false },
        { fields: ["code"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        team_id: {
          type: "I64",
          unique: true,
          relation: {
            references: "ctf_team.id",
            on_delete: "Cascade",
            nested_route: false,
          },
        },
        captain_user_id: { type: "I64" },
        code: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 6, max: 64 } },
        },
      },
    },

    TeamMember: {
      table: "ctf_team_member",
      api_name: "team-members",
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "user",
        update: "admin",
        delete: "user",
      },
      policies: {
        admin_bypass: true,
        create: {
          assign: ["user_id=user.id"],
          require: {
            any_of: [
              {
                exists: {
                  resource: "Team",
                  where: [
                    { field: "id", equals: "input.team_id" },
                    "captain_user_id=user.id",
                  ],
                },
              },
              {
                exists: {
                  resource: "TeamInvite",
                  where: [
                    { field: "team_id", equals: "input.team_id" },
                    { field: "code", equals: "input.join_code" },
                  ],
                },
              },
            ],
          },
        },
        delete: {
          any_of: [
            "user_id=user.id",
            {
              exists: {
                resource: "Team",
                where: [
                  { field: "id", equals_field: "team_id" },
                  "captain_user_id=user.id",
                ],
              },
            },
          ],
        },
      },
      on_create: [
        {
          target: "Team",
          target_id_field: "team_id",
          action: "Increment",
          field: "member_count",
        },
      ],
      on_delete: [
        {
          target: "Team",
          target_id_field: "team_id",
          action: "Decrement",
          field: "member_count",
        },
      ],
      api: {
        fields: {
          id: "id",
          team_id: "team_id",
          user_id: "user_id",
          handle: "handle",
          role: "role",
          created_at: "created_at",
        },
      },
      indexes: [
        { fields: ["team_id", "user_id"], unique: true },
        { fields: ["user_id"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        team_id: {
          type: "I64",
          relation: {
            references: "ctf_team.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        user_id: { type: "I64" },
        handle: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 48 } },
        },
        role: { type: "TeamMemberRole" },
        join_code: {
          type: "String",
          nullable: true,
          transforms: ["trim"],
          garde: { length: { max: 64 } },
        },
      },
    },

    EventRegistration: {
      table: "ctf_event_registration",
      api_name: "event-registrations",
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "user",
        update: "admin",
        delete: "user",
      },
      policies: {
        admin_bypass: true,
        create: {
          assign: ["registered_by_user_id=user.id"],
          require: {
            all_of: [
              {
                exists: {
                  resource: "TeamMember",
                  where: [
                    { field: "team_id", equals: "input.team_id" },
                    "user_id=user.id",
                  ],
                },
              },
              {
                exists: {
                  resource: "Event",
                  where: [
                    { field: "id", equals: "input.event_id" },
                    {
                      any_of: [
                        { field: "status", equals: "upcoming" },
                        { field: "status", equals: "live" },
                      ],
                    },
                  ],
                },
              },
            ],
          },
        },
        delete: {
          any_of: [
            "registered_by_user_id=user.id",
            {
              exists: {
                resource: "Team",
                where: [
                  { field: "id", equals_field: "team_id" },
                  "captain_user_id=user.id",
                ],
              },
            },
          ],
        },
      },
      indexes: [
        { fields: ["event_id", "team_id"], unique: true },
        { fields: ["team_id"], unique: false },
        { fields: ["registered_by_user_id"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        event_id: {
          type: "I64",
          relation: {
            references: "ctf_event.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        team_id: {
          type: "I64",
          relation: {
            references: "ctf_team.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        registered_by_user_id: { type: "I64" },
      },
    },

    Solve: {
      table: "ctf_solve",
      api_name: "solves",
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "user",
        update: "admin",
        delete: "admin",
      },
      policies: {
        // Keep admin_bypass=false so even admins get real server-side flag verification on POST /solves.
        // Admins can still revoke solves because roles.delete = "admin" has no row filter.
        admin_bypass: false,
        create: {
          assign: ["user_id=user.id"],
          require: {
            all_of: [
              {
                exists: {
                  resource: "TeamMember",
                  where: [
                    { field: "team_id", equals: "input.team_id" },
                    "user_id=user.id",
                  ],
                },
              },
              {
                exists: {
                  resource: "EventRegistration",
                  where: [
                    { field: "event_id", equals: "input.event_id" },
                    { field: "team_id", equals: "input.team_id" },
                  ],
                },
              },
              {
                exists: {
                  resource: "Event",
                  where: [
                    { field: "id", equals: "input.event_id" },
                    { field: "status", equals: "live" },
                  ],
                },
              },
              {
                exists: {
                  resource: "Challenge",
                  where: [
                    { field: "id", equals: "input.challenge_id" },
                    { field: "event_id", equals: "input.event_id" },
                    { field: "status", equals: "published" },
                    { field: "points", equals: "input.awarded_points" },
                  ],
                },
              },
              {
                exists: {
                  resource: "ChallengeSecret",
                  where: [
                    { field: "challenge_id", equals: "input.challenge_id" },
                    { field: "flag_value", equals: "input.submitted_flag" },
                  ],
                },
              },
            ],
          },
        },
      },
      on_create: [
        {
          target: "Challenge",
          target_id_field: "challenge_id",
          action: "Increment",
          field: "solve_count",
        },
        {
          target: "Team",
          target_id_field: "team_id",
          action: "Increment",
          field: "total_solves",
        },
      ],
      on_delete: [
        {
          target: "Challenge",
          target_id_field: "challenge_id",
          action: "Decrement",
          field: "solve_count",
        },
        {
          target: "Team",
          target_id_field: "team_id",
          action: "Decrement",
          field: "total_solves",
        },
      ],
      api: {
        fields: {
          id: "id",
          event_id: "event_id",
          challenge_id: "challenge_id",
          team_id: "team_id",
          user_id: "user_id",
          solver_handle: "solver_handle",
          awarded_points: "awarded_points",
          created_at: "created_at",
        },
      },
      indexes: [
        { fields: ["team_id", "challenge_id"], unique: true },
        { fields: ["event_id", "created_at"], unique: false },
        { fields: ["challenge_id"], unique: false },
        { fields: ["user_id"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        event_id: {
          type: "I64",
          relation: {
            references: "ctf_event.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        challenge_id: {
          type: "I64",
          relation: {
            references: "ctf_challenge.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        team_id: {
          type: "I64",
          relation: {
            references: "ctf_team.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        user_id: { type: "I64" },
        solver_handle: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 2, max: 48 } },
        },
        awarded_points: {
          type: "I64",
          garde: { range: { min: 10, max: 5000 } },
        },
        submitted_flag: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 4, max: 256 } },
        },
      },
    },

    Announcement: {
      table: "ctf_announcement",
      api_name: "announcements",
      policies: { read: visibleEvent("event_id") },
      use: ["Timestamps"],
      access: {
        read: "public",
      },
      roles: {
        create: "admin",
        update: "admin",
        delete: "admin",
      },
      indexes: [
        { fields: ["event_id"], unique: false },
      ],
      fields: {
        id: { type: "I64", id: true, generated: "AutoIncrement" },
        event_id: {
          type: "I64",
          relation: {
            references: "ctf_event.id",
            on_delete: "Cascade",
            nested_route: true,
          },
        },
        title: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 3, max: 140 } },
        },
        body: {
          type: "String",
          transforms: ["trim"],
          garde: { length: { min: 3, max: 4000 } },
        },
        pinned: { type: "Bool" },
      },
    },
  },
});
