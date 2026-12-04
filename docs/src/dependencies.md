# Dependencies

The September 2026 upgrade used the versions available from crates.io and npm on September 6. The December 4 security update is recorded below.

## September 2026 upgrade

That upgrade brought 60 direct external Rust crates to their then-current stable releases. Use `--locked` to reproduce the versions selected in `Cargo.lock`.

Notable upgrades are SQLx 0.9.0, Turso 0.7.2, jsonwebtoken 11.0.0, Syn 3.0.5,
prettyplease 0.3.0, garde 0.23.0, object_store 0.14.1, actix-files 0.7.0,
actix-multipart 0.8.1, SHA-2 0.11.0, base64 0.23.1, and Brotli 9.0.0.
The vendored SQLx 0.8.6 MySQL driver is removed. The `mysql` feature enables
upstream `sqlx/mysql-rsa`, retaining non-TLS RSA authentication support.

SQLx 0.9 requires Rust 1.94.0 and the optional AWS S3 backup crates require
1.94.1. The workspace declares `rust-version = "1.94.1"` across all publishable
crates and is verified on stable Rust 1.99.1. `crypto-bigint` 0.7.x is updated
to `0.7.11` (`ctutils 0.4.8`) so `Cargo.lock` contains no yanked crates. See the
[SQLx changelog](https://github.com/launchbadge/sqlx/blob/main/CHANGELOG.md).
Dynamic SQL remains inside the existing database wrapper, with values bound
separately. `AssertSqlSafe` marks this trust boundary; it does not sanitize SQL.

The CMS uses MUI 9.4.0, Vite 8.2.2, React 19.2.8, React Router 7.18.3,
ESLint 10.10.0, and Playwright 1.63.0. Deprecated MUI system props and slots
were migrated using the [official migration tools](https://mui.com/material-ui/migration/upgrade-to-v9/).
The npm workspace uses TypeScript 7.0.2.

## Compatibility Exceptions

| Package | Selected | Latest checked | Reason and removal condition |
| --- | --- | --- | --- |
| CMS TypeScript | `~6.0.3` | 7.0.2 | typescript-eslint 8.69.0 declares support for TypeScript `>=4.8.4 <6.1.0`. Remove the pin after its peer range supports 7 and build/lint pass. |
| npm wrapper tsx | `4.21.0` | 4.23.13 | Every release from 4.21.1 through 4.23.13 failed the existing file-URL config-import tests. 4.21.0 passed on Node 22.23.2 and 25.9.0. Remove the pin when both runtimes pass `packages/vsr/test/config.test.mjs` with the candidate release. |
| tsx transitive esbuild | root override `^0.28.1`, locked 0.28.2 | 0.28.2 | tsx 4.21.0 otherwise selects the vulnerable 0.27 line. Both config-loader test runs pass with the override. Remove it when the selected tsx release accepts patched esbuild itself. |

The esbuild override is a **workspace installation policy**, not a property of
the published npm package: npm consumers must apply an equivalent root override
until tsx can be upgraded. Do not describe a separately installed package as
audit-clean based on this workspace audit. The advisory concerns esbuild's
Windows development server; VSR uses its transformation API, not that server.
[esbuild advisory](https://github.com/advisories/GHSA-g7r4-m6w7-qqqr).

## Security verification

On 2026-12-04 the workspace Cargo lockfile passed `cargo audit` with zero vulnerability-class findings. Both npm lockfiles passed `npm audit --include=dev`.

Actix Web 4.21 and Actix HTTP 3.22.3 handle the application HTTP connection. VSR disables Actix's optional HTTP/2 implementation because it depends on h2 0.3.27. The FlagForge deployment terminates public HTTP/2 at Ferron. VSR uses cookie 0.18 and the AWS-LC provider for jsonwebtoken. The optional MySQL driver resolves RSA 0.10.0. SQLite uses libsqlite3-sys 0.40.0.

RustSec still flags possible unsoundness in heapless 0.7.17 through garde's phone-number validator and in lru 0.16.4 through optional Turso/Tantivy. The workspace also has maintenance warnings for atomic-polyfill, chrono, humantime and pin-utils. Check the current advisory output when changing these dependencies or deployment features.

## Verification

```sh
cargo +stable test --workspace --all-features --no-fail-fast
cargo +stable check --workspace
cargo +stable check --workspace --no-default-features
npm ci
npm run check:vsr-package
npm run check:vsr-schema
npm ci --prefix examples/cms/web
npm run lint --prefix examples/cms/web
cd examples/cms/web
npx playwright install chromium
npm run test:smoke
```

Browser smoke tests use mocked API responses, temporary preview servers, and
screenshots in the system temporary directory. They validate UI compatibility,
not backend authorization or real content persistence. Rebuild the CMS before
serving `web/dist`; generated build output is not part of this source upgrade.
