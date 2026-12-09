# Aster patch ledger: ferriskey

This repository is Aster's fork of [ferriskey/ferriskey](https://github.com/ferriskey/ferriskey). Aster carries the patches listed below on top of upstream releases. Upstream maintainers are welcome to incorporate any of them, in whole or in part, at their discretion.

Aster runs FerrisKey as the engine of `aster-idp`, Aster's identity provider. The fork supplies both the standalone server and an embeddable API library. Container builds retain image tags; aster-idp pins the API crate to an exact Git revision.

## Branch and tag model

- `main` is upstream `main` plus the Aster README preamble, this ledger, the removal of `.github/dependabot.yml` (Dependabot would open PRs on the mirror and spend our GitHub allowance; GitHub Actions remain off; Forgejo Actions ran the dependency workflow from 2026-11-08 until 2026-12-08 and are now off for this repository), the Crow CI dependency workflows in `.crow/` (see "CI on Crow" below) and targeted dependency maintenance, and the rust-dev house-rule build changes (dev/test debug info capped at zero; one integration-test binary per crate, so upstream's new `api/tests/*.rs` files are moved into `api/tests/it/` when merged). Nothing is built from `main`. It is refreshed with `git merge upstream/main` and is never reset or force-pushed. Ledger edits are commits on `main`, never on `upgrade/*`.
- The current patched line is `upgrade/ferriskey-v0.10.3`: the upstream release tag `v0.10.3` plus the patches in this ledger (cut on 2026-12-03; release 19 candidate, see below). `upgrade/ferriskey-v0.10.2` carried releases 1–18 and stays deployed until release 19 passes its host gate; it is left unchanged. The line follows upstream release tags only: for each new release `upgrade/ferriskey-v<upstream version>` is cut from the tag and the patches are cherry-picked onto it. Aster-only fixes append to the current branch. Published `upgrade/*` branches and tags are never rewritten.
- `upgrade/ferriskey-main-9a7d5d8c` was the line before it: upstream `main` at the pinned commit `9a7d5d8c`, chosen by owner decision (2026-10-25) because the changes this fork needs (sealed realm keys, signing-key cache, aws-lc-rs signing) had landed after `v0.9.0`. It was superseded on 2026-11-05 by the `v0.10.2` line, is left unchanged and was never tagged. Its topic branches (`feat/eddsa-signing-main`, `feat/confirmation-claim`, `feat/asserted-actor`, `feat/signing-key-rotation`, `feat/realm-org-root`) are kept as they are.
- `upgrade/ferriskey-v0.9.0` was published on Forge before that decision. It is superseded, left unchanged and carries no patches.
- Topic branches carry one change each, are named for the change (for example `feat/eddsa-signing`), are based on the release tag the upgrade branch is cut from, or on a prerequisite patch's commit, which its row names, and are cherry-picked with `git cherry-pick -x` onto the upgrade branch, so every upgrade-branch commit names its source. Re-cutting a topic onto a new upstream release takes a versioned name, `<topic>-v<upstream version>`.
- Tags: `aster-ferriskey-v<upstream version>-<n>`, where `n` counts Aster builds on that upstream release (`aster-ferriskey-v0.10.2-1`, `-2`, …). The container image built from a tag carries the same tag, and `aster-idp` pins the image by digest. A tag is created only after `aster-idp`'s tests pass against that exact commit, because tags cannot be moved.
- Forge (`forge.emrul.dev/Aster/ferriskey`) is canonical and push-mirrors to `github.com/getaster/ferriskey`. Never push to GitHub or upstream directly.
- Aster does not submit patches upstream; upstream maintainers are welcome to take any patch here.

## Current release

Deployed: `aster-ferriskey-v0.11.0-5` at `92ca6ad17e7357e4459e999b157fe516d1be8759` on `upgrade/ferriskey-v0.11.0`, live since 2026-12-09 01:15 UTC. It separates email sign-in acknowledgement from delivery and strengthens email verification secrets. See "Release 24 live".

Previous: `aster-ferriskey-v0.10.2-18` at `f7043b73ffd32ec0620ed2e4f45f4ac5f0e1c951` (rows 32–34). It was affected by upstream advisories GHSA-6rrv-6jqc-x2px, GHSA-8pcj-7r68-hcpr and GHSA-6764-7226-gjxj and failed `cargo deny`; release 19 replaced it.

Previous: `aster-ferriskey-v0.11.0-3` at `e7e47bbf67d061857f4ceb548b612be3d15d4f0c` on `upgrade/ferriskey-v0.11.0`, the two audit gaps on top of release 21. Deployed on 2026-12-04 01:24 UTC. See "Release 22 live".

Previous: `aster-ferriskey-v0.11.0-4` at `e0e0a74b2b7b26cd6b17d3f6ec4a1773c7222f3a` on `upgrade/ferriskey-v0.11.0`, the `serde_json` advisory bump. See "Release 23 published".

Previous: `aster-ferriskey-v0.11.0-2` at `463eb475807894d3c78d69deb97d93bd7b908e70` on `upgrade/ferriskey-v0.11.0`, review fixes on upstream `v0.11.0`, live from 2026-12-03 until 2026-12-04 01:24 UTC. See "Release 21 live".

Previous: `aster-ferriskey-v0.11.0-1` at `1c76e466c56e6bb9e827733904e11c596cc4e203` on `upgrade/ferriskey-v0.11.0`, rows 1–34 on upstream `v0.11.0`, live from 2026-12-03 about 14:05 UTC. See "Release 20 live".

Previous: `aster-ferriskey-v0.10.3-1` at `b0b5a04982a486072ef2499bf0ba9e21f6681cd5` on `upgrade/ferriskey-v0.10.3`, rows 1–34 on upstream `v0.10.3`, live since 2026-12-03 09:46 UTC. See "Upstream v0.10.3 and v0.11.0 — 2026-12-03".

The paragraphs below are the history of earlier releases on the `v0.10.2` line.

Previous deployed release: `aster-ferriskey-v0.10.2-13` at `19f1ffe7b1b1e937467fc70cb7254da032ed7fc0` (2026-11-08), rows 24–26 below. Exact-pin host verification passed before tagging: 169 tests including PostgreSQL smoke tests, and all-target/all-feature Clippy clean. The host agent reports it live with aster-idp `481bc1f` and portal_infra `cce6413`; browser handoff, replay rejection and documentation removal passed live. See the release-13 verification record below for remaining findings and limits.

Current deployed release: `aster-ferriskey-v0.10.2-14` at `89e169f4ee09e381a16ca1f4cc4a0cc076728d7d`, row 27 below. Defers ordinary passwordless email registration until browser-bound email proof. Exact-pin aster-idp validation passed before tagging: 169 tests and clean all-target/all-feature Clippy. The host agent confirms deployment with aster-idp `b30f2d4` and portal_infra `b011b23`. Live checks confirmed no user before email redemption and one verified account after the original-browser journey. Successful request timing medians were 241 ms for an existing account and 222 ms for an unregistered address; see the sample and rate-limit caveats below.

Earlier candidate: `aster-ferriskey-v0.10.2-12` at `122850250ddc6b4b1624cfa827b21fbcd36b4ba2` (2026-11-08), row 23 below. This immutable tag was published before its exact-pin host gate, an exception to the required ordering above, and was superseded by release 13. Its documentation switch and vendored Swagger mitigation were removed by row 26.

`aster-ferriskey-v0.10.2-11` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `9b6d633706828f5ad4777d6bf03d056f5ca3b869`. Preserves the saved authorization transaction during provider login (row 22), including all earlier authentication changes. Exact-pin host validation: 166 passed, zero failed, two ignored; fork validation: 57 broker unit tests and two actual-router PostgreSQL regressions passed, with independent review. The deployment agent confirmed real Microsoft email-confirmed linking, Google automatic linking, and real Apple Hide My Email sign-in. See the dated verification records below. Apple server-to-server notifications remain log-only.

Previous release: `aster-ferriskey-v0.10.2-10` at `f6b857789b2d8f7be4c102927c66e921694bc1d1`: authentication evidence, requirements and provider connection confirmation; exact-pin host validation 163 passed, zero failed, two ignored. Release 11 fixes its cookie-resumed broker transaction regression.

Earlier release: `aster-ferriskey-v0.10.2-9` at `9ae1243dafcb8ab43951c5491366e71c88e287d9`: Apple broker and shared email limits; exact-pin host validation 162 passed, zero failed, two ignored.

Earlier release: `aster-ferriskey-v0.10.2-8` at `a53a5e0438474bd6591f149d469f1707714e3f52`: Microsoft tenant-independent broker validation; exact-pin host validation 162 passed, zero failed, two ignored.

Previous release: `aster-ferriskey-v0.10.2-7` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `54e4f20d7b98a650ea407e3dbaea96d2ae4eacd8`. This release adds host administrative admission and portal continuation repairs (rows 14–15). Before tagging, aster-idp with the host admission hook wired passed 155 tests against this exact revision across 17 binaries (zero failed, two ignored, exit 0), including database-backed suites. The final host-source rerun also passed 155 tests (zero failed, two ignored) and Clippy was clean. The disposable integration database was removed after the rerun. The deployment agent reports this release live with rebuilt console in aster-idp `1e46dba`, image `sha256:761b4c2953d7cfcfac7c4b7e46521150b8969c000f1f21f635e1e94aab2f75ca`. Readiness returned 200. Live checks confirmed a realm-aster service-account token receives 403 `admin_admission_denied` on user administration (and 403 on clients), while a master administrator lists aster users successfully through the API and console. The temporary test client was deleted. Public passkey/error journeys passed; email/device portal continuation was not exercised live because realm aster's console client is disabled. Static console HTML can still load at direct URLs; the hook enforces administrative API admission.

Previous release: `aster-ferriskey-v0.10.2-6` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `9631073846ea24cc2b1f107abc9d49a239778b02`. This release adds the console loading-screen repair (row 13) and includes all release -5 fixes. Before tagging, aster-idp passed 154 tests against this exact revision (zero failed, two ignored, exit 0), including database-backed suites. The deployment agent reports it live with rebuilt console in aster-idp `3e63259`, image `sha256:30738da4369f137b00949abc449b9cabcd19fde1a8dd336be6fe34217a52cf56`. Readiness returned 200, root serves the host landing page, and the passkey journey passed. The host reports the owner-approved disabling of realm aster's console client: new aster console authorization is refused, while a master administrator can sign in and list aster users. This does not revoke previously issued tokens or prevent static console HTML loading.

Earlier release: `aster-ferriskey-v0.10.2-5` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `0f79b498cfe187db9ed6177e4037d2a00b890212`. This release repairs passkey error reporting and cross-tab console login (row 12). Before tagging, aster-idp passed 154 tests against this exact revision across 17 binaries (zero failed, two ignored, exit 0), including database-backed suites. The deployment agent reports it live with rebuilt console in aster-idp `4c4694c`, image `sha256:b4d249c51d23afa6881373d7300f2c77c45371d4d7be104a8dbdda3b4c306086`. Live checks confirmed the host landing page, foreign credential error, stale foreign session recovery and named passkey login reaching callback. Full new-tab application login verification is still pending.

Earlier release: `aster-ferriskey-v0.10.2-4` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `01aa97d11c24b67cc05db994a76e2433a6637e16`. This release adds the optional passkey offer and browser ceremony repairs (row 11). Before tagging, aster-idp passed 154 tests against this exact revision (2 real-binary smoke tests ignored). The deployment agent reports it live at `https://auth.getaster.now` inside aster-idp `67cd793`, image digest `sha256:b5f04c543241bff992cad437d150e75eb574f8e1abd0724ff11f16fc85b4f9a0`. Persistent-Chrome/CDP browser verification with an emulated authenticator passed the optional offer, skip/re-offer, enrollment, SSO, discoverable/named sign-in, same-browser reauthentication and mandatory-action refusal journeys.

Earlier release: `aster-ferriskey-v0.10.2-3` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `b6b51c55af2f5e37a5e457474427775e0c108c03`. This release adds opt-in passwordless realm policy and human browser login continuation (row 10). Before tagging, aster-idp's full suite passed 154 tests against this exact revision (2 real-binary smoke tests remained ignored). Deployed at `https://auth.getaster.now` inside aster-idp `a9e77e3`, image digest `sha256:6279c7c66fa85b6688dc8fd9fc0507c809a0ccb9d2fe1c03c717c83cf594fd39`. The public API confirms passwordless mode on realm `aster` and off on `master`; the console was rebuilt from this tag.

Earlier release: `aster-ferriskey-v0.10.2-2` on `upgrade/ferriskey-v0.10.2`, published on 2026-11-07 at `4e3781da9f311b7352b735f7df82bdb8af6e7808`. This release adds the embedded application builder, trusted issuance, atomic service-account provisioning and public host API exports. Before tagging, aster-idp `d737911` passed 151 tests and both explicit PostgreSQL smoke tests against this exact revision; default and no-default builds passed. The embedded host consumes the pinned Rust crate. The embedded revision was subsequently deployed inside aster-idp `54c8cf0` at the development instance on 2026-11-07. This is not a standalone FerrisKey API image release.

The previous `-1` tag was created on 2026-11-05 by owner decision before aster-idp tests existed; its unpublished local image IDs are retained below.
| Tag | Commit | Image digest |
| --- | --- | --- |
| `aster-ferriskey-v0.10.2-12` | `12285025` | Published candidate; host validation and deployment pending. |
| `aster-ferriskey-v0.10.2-11` | `9b6d6337` | Deployed in aster-idp; image digest not recorded here. Live provider journeys verified below. |
| `aster-ferriskey-v0.10.2-10` | `f6b85778` | Deployed in aster-idp `7284907`; image digest not recorded here. |
| `aster-ferriskey-v0.10.2-9` | `9ae1243d` | Included in deployed release 10. |
| `aster-ferriskey-v0.10.2-8` | `a53a5e04` | Included in deployed releases 10 and 11. |
| `aster-ferriskey-v0.10.2-7` | `54e4f20d` | aster-idp `1e46dba`: `sha256:761b4c2953d7cfcfac7c4b7e46521150b8969c000f1f21f635e1e94aab2f75ca`. |
| `aster-ferriskey-v0.10.2-6` | `96310738` | aster-idp `3e63259`: `sha256:30738da4369f137b00949abc449b9cabcd19fde1a8dd336be6fe34217a52cf56`. |
| `aster-ferriskey-v0.10.2-5` | `0f79b498` | aster-idp `4c4694c`: `sha256:b4d249c51d23afa6881373d7300f2c77c45371d4d7be104a8dbdda3b4c306086`. |
| `aster-ferriskey-v0.10.2-4` | `01aa97d1` | aster-idp `67cd793`: `sha256:b5f04c543241bff992cad437d150e75eb574f8e1abd0724ff11f16fc85b4f9a0`. |
| `aster-ferriskey-v0.10.2-3` | `b6b51c55` | aster-idp `a9e77e3`: `sha256:6279c7c66fa85b6688dc8fd9fc0507c809a0ccb9d2fe1c03c717c83cf594fd39`. |
| `aster-ferriskey-v0.10.2-2` | `4e3781da` | Embedded in deployed aster-idp `54c8cf0`; see the aster-idp deployment record for its image digest. |
| `aster-ferriskey-v0.10.2-1` | `2508c406` | Not published. Image IDs: api `sha256:66ea5e2ea364e8fe7ab03e61c06a4c64c94e7dded46eb66c726a51d61441e7c5`, webapp `sha256:25d43e942ccb8b6becfcfcc326da79f9aeb92fa4414c9176b13d0bcfe2521b89` |

## Patches

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 1 | `feat/eddsa-signing-v0.10.2` | Per-key signing algorithm on the `jwt_keys` row (`kty`, `alg`); EdDSA (Ed25519) realm keys, OKP JWKS (RFC 8037), discovery lists the realm's algorithms; `default_signing_algorithm` accepts `RS256`/`EdDSA` and chooses the type of newly generated keys; SAML refused in EdDSA realms. Re-cut for `v0.10.2`: upstream's offloaded signer becomes per-algorithm and its cached JWK is built for the key's type; the migration is `20261025000050` (upstream took `20261025000000`). | Not submitted. |
| 2 | `feat/confirmation-claim-v0.10.2` | Token-exchange request parameter `cnf_jkt` (RFC 7638 thumbprint) emits `cnf: {"jkt": …}`, gated by the new policy flag `allow_requested_cnf`; a `cnf`-bound subject token is exchanged only with the flag and a new `cnf_jkt`; mapper-produced `cnf`/`act` are dropped; thumbprint recorded in the security event. | Not submitted. |
| 3 | `feat/asserted-actor-v0.10.2` | Token-exchange request parameter `actor_assertion`: a name the requesting client vouches for, in place of an `actor_token`. Gated by the new policy flag `allow_asserted_actor` plus `allow_delegation`; exclusive with `actor_token`; 1-256 bytes without control or invisible characters. Emits `act: {sub, client_id, asserted: true}`, wrapping any recorded chain as an actor token does; recorded in the security event. Cherry-picks onto row 2 with trivial conflicts (policy fields, tests, locales). | Not submitted. |
| 4 | `feat/signing-key-rotation-v0.10.2` | Several signing keys per realm with a state (`next`, `active`, `retired`); tokens verify by the `kid` in their header with that key's own algorithm; the JWKS publishes active, next and unexpired retired keys; `POST /realms/{name}/keys/next` and `/keys/rotate` stage and promote keys (new keys follow `default_signing_algorithm`, so a realm moves from RS256 to EdDSA by rotating). Based on row 1 (`feat/eddsa-signing-v0.10.2`). | Not submitted. |
| 5 | `feat/realm-org-root-v0.10.2` | Nullable `realms.org_root_pubkey`: the organisation root's Ed25519 public key as 64 lowercase hex characters (public material), validated in the API and the repository and checked by the database; `PUT /realms/{name}/org-root` sets or replaces it (needs the right to update the realm); returned with the realm. Based on the patched line at row 4 (`19d1baf9`). Re-cut for `v0.10.2`: upstream's `InvalidatingRealmRepository` forwards the setter and announces the change. | Not submitted. |

| 6 | `feat/embeddable-builder-v0.10.2` | Host-owned embedding builder returns router, application service and controlled shutdown. Host supplies metrics and owns tracing, crypto and listeners; explicit schema-migration policy; standalone uses the same builder. Background workers and delivery children are cancelled and joined before pools close. Based on patched line `2508c406`; topic `0a0884a5`, integrated `240a9e65`. | Not submitted. |
| 7 | `feat/issuance-api-v0.10.2` | Trusted in-process sessionless access-token issuance reuses realm signing and target mappers; rechecks subject/client/realm eligibility, exact scope and lifetime limits. Typed confirmation and generic extra claims cannot override security claims or mapper output. Caller owns proof and authority checks. Based on row 6 topic `0a0884a5`; topic `127d4690`, integrated `bc83b76e`. | Not submitted. |

| 8 | `feat/embedded-service-account-v0.10.2` | Trusted atomic service-account provisioning, idempotent by realm/client id. Creates a secretless confidential client and linked user, optional existing scopes and immutable attributes in one transaction. Existing incompatible/disabled/locked accounts and removed permissions are refused, never repaired; concurrent creation yields one account. Based on row 7 topic `127d4690`; topic `660941c7`, integrated `48ec9de8`. | Not submitted. |

| 9 | `feat/host-api-exports-v0.10.2` | Re-export the existing AuthService trait and CoreError from ferriskey-api so embedded hosts can fetch realm keys and handle errors without a direct core dependency. No behavior changes. Based on row 8 topic `660941c7`; topic `2a511e1d`, integrated `4e3781da`. | Not submitted. |

The published patched line contains rows 6–9 at `4e3781da9f311b7352b735f7df82bdb8af6e7808`. These commits are included in release tag `aster-ferriskey-v0.10.2-2` and in the subsequent aster-idp development deployment. Validation: real PostgreSQL builder and issuance tests, lifecycle cancellation tests, and token-exchange regressions; the aster-idp Salvo integration proof is recorded in the internal embedding plan.

| 10 | `feat/passwordless-realms-v0.10.2` | Opt-in realm prohibition on local passwords, verified contact before human access, email-link signup without bootstrap credentials, cookie-bound recent authentication for passkey management, and required-action continuation for magic links/passkeys/social login. Email proof tokens bind the exact delivery address and consume atomically; portal requirements follow realm settings, browser contract documented, theme font stylesheet loaded. Based on row 9 integrated `4e3781da`; topic `fe8f6760`, integrated `b6b51c55`. | Not submitted. |

Row 10 is published on the patched branch at `b6b51c55af2f5e37a5e457474427775e0c108c03`, released as `aster-ferriskey-v0.10.2-3` after aster-idp passed 154 tests against this exact revision. Validation: core 1,142 passed (173 database tests ignored by the ordinary unit run); mail 22; portal 22; explicit PostgreSQL policy/concurrency 2, email continuation/address-binding 2, passwordless signup 1, root-path compatibility 2 and legacy registration 6. Frontend TypeScript build and changed-file formatting passed. Independent review findings were fixed before publication.

Migration is opt-in: drain login traffic, establish replacement access, explicitly remove obsolete password hashes/password-update actions, enable the policy, then restart/resume. Existing master access is unchanged. Old email links without delivery-address snapshots require resend; no migration invents verified contact or deletes passwords. See `docs/human-login-browser-contract.md` on the patched branch.

| 11 | `feat/optional-passkey-v0.10.2` | Optional passkey offer after verified email/social login, protected transaction-only skip, discoverable enrollment and account-bound named assertions, atomic one-use WebAuthn challenges with session/age checks, partial profile-update preservation, and template-derived email subjects. Based on row 10 integrated `b6b51c55`; topic `3726af25`, integrated `01aa97d1`. | Not submitted. |

Row 11 is published on the patched branch at `01aa97d11c24b67cc05db994a76e2433a6637e16`, released as `aster-ferriskey-v0.10.2-4` after exact-revision aster-idp validation: 154 passed, zero failed, two real-binary smoke tests ignored across 17 test binaries (exit 0). Validation: core 1,152 passed (174 ignored), mail 55, policy 31, explicit PostgreSQL concurrent challenge consumption 1, and API regressions 7 (optional offer/skip/replay, partial admin update, signup, email continuation/address binding, root-path compatibility). Independent review blockers were fixed and re-reviewed. No schema migration or configuration key is added; `POST /login-actions/skip` is the sole new route. The offer is computed after mandatory actions and never stored on the account; mandatory passkey actions cannot be skipped. Old non-discoverable credentials still work with named sign-in. Reimport existing MJML templates to recover titles that the former importer discarded. The deployment agent subsequently verified these browser journeys on release -4; the previously unexplained same-browser request-options refusal did not recur.

| 12 | `fix/human-login-v0.10.2` | Distinct passkey error reasons without weakening realm/proof checks, server-error preservation for lookup failures, quiet optional-action cleanup, cross-tab console PKCE with ten-minute expiry and exact callback binding, and full-document navigation into human login screens. Based on row 11 integrated `01aa97d1`; topic `86bb6e2b`, integrated `0f79b498`. | Not submitted. |

Row 12 is published at `0f79b498cfe187db9ed6177e4037d2a00b890212`, released as `aster-ferriskey-v0.10.2-5` after exact-revision aster-idp validation: 154 passed, zero failed, two ignored across 17 binaries (exit 0). Validation: core 1,155 passed (174 ignored), API-core 130, domain 211, frontend 26 and TypeScript build passed. Independent backend and frontend review findings were addressed. No new route, schema or configuration key. HTTP 401 reasons distinguish `unknown_user`, `unknown_credential`, `credential_counter_regression`, and `webauthn_invalid_assertion`; existing challenge and transaction reasons remain. The console must be rebuilt with this release. In-flight old session-storage PKCE flows require a fresh login; new records are state-scoped, expire after ten minutes and are removed on read. Cross-tab browser storage consumption is not atomic; server code consumption remains authoritative. Full new-tab email-link completion into the console is pending deployment verification.

| 13 | `fix/console-login-loading-v0.10.2` | Redirect known empty protected console sessions before React mounts the dark loading screen; preserve public authentication, callbacks, stored sessions and pending hydration. Theme preferences tolerate unavailable storage. Based on row 12 integrated `0f79b498`; topic `727dc132`, integrated `96310738`. | Not submitted. |

Row 13 is published at `9631073846ea24cc2b1f107abc9d49a239778b02`, released as `aster-ferriskey-v0.10.2-6` after exact-revision aster-idp validation: 154 passed, zero failed, two ignored (exit 0). Validation: 19 targeted frontend tests, TypeScript build and independent review passed. No Rust, schema, endpoint or configuration changes. The initial decision reuses the existing auth store and full-document login helper; it runs before React mounts, not before the browser's initial HTML paint. Deployed visual verification remains pending.

| 14 | `fix/email-continuation-v0.10.2` | Resume email verification through the existing action-cookie-bound login continuation, preserving the original OAuth transaction across tabs; original-tab Continue and visible retry handling. Device cookie requests no longer trigger console refresh or require console token state. Based on row 13 integrated `96310738`; topic `148bac4d`, integrated `a8c964b2`. | Not submitted. |
| 15 | `feat/host-admin-admission` | Optional embedding-host admission predicate receives verified caller Identity on classified administrative routes before unchanged permission checks; denial is structured 403 `admin_admission_denied`. Account/self-service and public auth remain outside the hook. Adds trusted startup realm-ID resolver. Based on row 13 integrated `96310738`; topic `9e49ae62`, integrated `54e4f20d` after row 14. | Not submitted. |

Rows 14–15 are released as `aster-ferriskey-v0.10.2-7` at `54e4f20d7b98a650ea407e3dbaea96d2ae4eacd8` after exact-revision aster-idp validation with the host hook wired: 155 passed, zero failed, two ignored across 17 binaries (exit 0). Validation: API compile check, five explicit PostgreSQL actual-router tests covering 16 administrative paths, verification-before-admission, unchanged permissions/default behavior, public/self-service exclusions and a master caller managing another realm; 19 frontend tests and TypeScript passed. Independent frontend/backend reviews passed. No schema migration, persisted realm setting, client or HTTP endpoint is added. `HostOptions.admin_admission` is an optional host API field; absent preserves normal multirealm administration. Host captures a resolved master RealmId and denies until initialized before serving. See `docs/host-admin-admission.md` on the patched branch.

This admission controls API access, not delivery of static console HTML. Aster owns its device journey; the generic Ferriskey device page retains existing explicit login recovery, which still defaults to its console client. Email continuation uses the existing action cookie instead of reconstructing a console-client login. Missing action context offers return to the original application; explicit server errors remain retryable. The pre-existing login-action middleware can map internal authorization failures to 401, so browser code cannot distinguish every server failure from missing context; that mapping remains a follow-up.

| 16 | `fix/microsoft-tenant-validation` | Microsoft public-cloud tenant-independent issuer validation binds signed canonical `tid`, exact token issuer and selected signing JWK issuer; provider links use tenant plus encoded subject. No userinfo fallback without verified tenant evidence. Other providers retain exact issuer checks and their existing link keys. Based on row 15 integrated `54e4f20d`; topic `5d23ec85`, integrated `a53a5e04`. | Not submitted. |

Row 16 is published on the patched branch at `a53a5e0438474bd6591f149d469f1707714e3f52`, released as `aster-ferriskey-v0.10.2-8` after the exact-revision aster-idp all-features suite passed: 162 passed, zero failed, two ignored, including six embedded-provider database tests. All 52 broker tests passed, including six new tests for organizational/personal tenants, malformed tenants, token/key issuer mismatch, signature/audience/nonce/expiry, tenant-separated identity and refusal to fall back to userinfo. Independent implementation review passed. No schema, endpoint or configuration key is added; set the existing issuer to `https://login.microsoftonline.com/{tenantid}/v2.0`. Existing fixed-issuer provider links are not automatically migrated when switching modes. The existing three-condition email-linking rule is unchanged; no `xms_edov` inference is added.

| 17 | `feat/email-send-limits` | Shared bounded process-local email budgets: normalized hashed recipient 1/minute and 5/rolling hour, client IP 10/hour (IPv6 /64), realm cap configurable by `EMAIL_REALM_SENDS_PER_HOUR` (default 1000). Magic links/resends suppress recipient denials; registration rolls back on denied verification; security events contain recipient hashes. Covers password reset and automatic verification too. Topic `4b7f801`, integrated `d606d2b2`. | Not submitted. |
| 18 | `feat/apple-broker` | Apple form POST on the existing callback, fixed Apple endpoints, per-exchange five-minute ES256 client assertion from a host-mounted key, always-present upstream transaction nonce, verified token email parsing, bounded first-consent display names. Generic missing-secret validation retained. Topic `befa0846`, integrated `9ae1243d`. | Not submitted. |

Rows 17–18 are released as `aster-ferriskey-v0.10.2-9` at `9ae1243dafcb8ab43951c5491366e71c88e287d9` after the exact-pin host all-features suite passed: 162 passed, zero failed, two ignored, including embedded-provider database tests. Deployment/live checks remain with the host agent. Combined broker regression: 55 passed. Integrated actual-router Apple callback and email-limit PostgreSQL tests both passed. Email topic validation: 102 targeted unit tests and seven real PostgreSQL tests including no residual registration after throttle, silent recipient denial, IPv6 grouping and security-event privacy. Apple topic validation: 49 broker tests, eight provider repository tests, 23 Abyss tests and one actual-router PostgreSQL test accepting Apple's cross-site form POST without request cookies while rejecting unknown state. Independent reviews passed after fixing generic missing-secret configuration handling. Apple adds no endpoint path or migration; POST is added on the existing callback. Apple config gains `apple: {team_id, key_id, key_file}`; private key bytes never enter the database. Aster retains `trust_email=false` for Apple. Confirm-to-link is not yet included in this candidate.

| 19 | `feat/confirm-provider-link` | Explicit email confirmation for a provider identity colliding with an existing address when automatic linking is not allowed. Purpose-bound one-use proof, atomic same-browser linking and account binding, preservation of original OAuth request, and cookie-bound decline. Topic `beaef188`, integrated `d8c24300`; shared IP limit integration `18355552`. | Not submitted. |
| 20 | `feat/authentication-step-up-ui`, `feat/provider-link-confirmation-ui` | Preserve the original browser transaction for passkey step-up or fresh authentication, never refresh/replay one-use login actions, and provide a connection-confirmation/decline screen. Topics `688679f`, `2b7513fc`, `8205dd83`; integrated `cb5aaa52`, `b9863be2`, `58e9b680`. | Not submitted. |

Rows 19–20 are released as `aster-ferriskey-v0.10.2-10` at `f6b857789b2d8f7be4c102927c66e921694bc1d1`. Five integrated PostgreSQL connection tests and 17 frontend tests passed; TypeScript build passed. Independent connection backend and step-up frontend reviews passed; connection UI was reviewed by the integrating agent. Connection confirmation adds one nullable magic-link JSONB column and one decline endpoint; it reuses existing mail delivery and browser continuation. No new client or realm setting. The new connection screen has not yet been verified in a live browser.

| 21 | `feat/authentication-evidence` | Persist server-observed proof and immutable refresh/UserInfo snapshots; enforce essential ACR and freshness through every continuation; reserve authentication claims against mapper fabrication; record only verified upstream identity/time and require local proof when freshness is unknown. Legacy passkey proof additionally verifies credential ownership. Topics `1f45337d`, `2b5d59b`; integrated `4cbe59a1`, `f6b85778`, with broker merge correction `9ffac408`. | Not submitted. |

Row 21 is released as `aster-ferriskey-v0.10.2-10` at `f6b857789b2d8f7be4c102927c66e921694bc1d1` after exact-pin aster-idp all-features validation: 163 passed, zero failed, two ignored, including embedded-provider database tests. Topic validation: core 1,155 passed plus the added signed-assertion ownership regression; domain 219 passed; 28 actual-router PostgreSQL SSO tests and two evidence-persistence tests passed. Independent review found and verified fixes for mapper injection, unknown federation freshness, and legacy passkey credential ownership. Broker integration review verified Apple nonce/profile handling, Microsoft tenant-key handling and request-requirement preservation. Integrated core validation: 1,167 passed (176 database tests ignored), followed by the final signed-assertion ownership regression passing. All 35 integrated actual-router PostgreSQL tests passed: 28 SSO/evidence/requirements, five connection confirmation, one Apple callback and one email-limit test. Deployment and live browser journeys remain with the host agent; release is not evidence that those checks are complete. Nullable evidence columns are added to auth sessions, SSO sessions and refresh tokens, plus nullable requirements on auth sessions. Existing sessions gain no invented proof. No new endpoint or configuration setting. The normal Clippy run is separate from strict warning checks: five pre-existing warnings prevent claiming `-D warnings` clean.

| 22 | `fix/broker-resumed-transaction` | Preserve original nonce, PKCE, scope, response type and state when a provider login resumes the saved browser authorization transaction. Send the saved nonce upstream; retain strict callback comparisons and log field-only mismatch reasons plus verified claim-presence/branch diagnostics. Topic `3d01a017`, integrated `9b6d6337`. | Not submitted. |

Row 22 is released as `aster-ferriskey-v0.10.2-11` at `9b6d633706828f5ad4777d6bf03d056f5ca3b869` after exact-pin host all-features validation: 166 passed, zero failed, two ignored, including database tests. Deployment and the owner’s real Microsoft retry succeeded; see the release-11 live verification below. The owner's Microsoft sign-in exposed a release-10 failure: minimal provider-link query parameters discarded original nonce/PKCE in the broker record, so account-connection confirmation returned `401 invalid_session`. Validation: 57 broker unit tests and two actual-router PostgreSQL tests passed. Both regression tests fail against release 10 on the lost nonce; a baseline probe also reproduced the exact callback error. Tests cover a trusted provider omitting `email_verified` entering pending confirmation, and verified automatic linking preserving nonce and enforcing PKCE at code exchange. Independent implementation and diagnostic-privacy review passed. No schema, endpoint or configuration changes. Browser-friendly callback errors are handled separately by aster-idp, preserving a terminal error when transaction context is lost.

Planned patches are not listed here until they land.

## Development browser verification for release -3

The deployment agent verified returning-user magic-link login, new-person signup
with zero password credentials and verified contact, and SSO reuse in a real
browser. Mail travelled through Stalwart to test mailboxes read over IMAP, and
the authorization endpoint returned code, state and issuer to the relying party.
AgentMail accepted SMTP delivery but did not surface the messages in its inbox;
that provider path is not verified. Browser passkey enrollment/authentication and
the email-verification continuation screen remain unverified by the available
browser tools; their server paths have automated regression coverage. The new
human screens still need an optional passkey-enrollment entry point; enrollment
must not silently become mandatory for new users.

## Development browser verification for release -4

The deployment agent reported successful optional enrollment and decline/re-offer,
SSO reuse, username-free and named passkey sign-in, same-browser `prompt=login`,
and mandatory passkey refusal (`403 action_required`) followed by successful
second enrollment. New credentials were discoverable. Reimported templates
produced the subject "Your Aster sign-in link". Evidence is recorded in
`_internal/docs/agentIdentity/261107_human-screens-evidence.md`, third pass.
These checks used persistent Google Chrome over CDP with an emulated authenticator;
real-device acceptance remains the owner's check. Synthetic authorization requests
reached the callback with code, original state and issuer; the owner-login callback
then returned 400 because there was no matching application transaction. These
runs therefore prove IdP completion, not a complete owner-login application journey.

Two non-blocking diagnostic follow-ups were subsequently fixed in release -5: distinguish authenticator counter
regression from a bad-challenge error in the browser, and avoid warning when an
optional enrollment has no stored ConfigurePasskey action to remove. Counter
regressions in the test harness were corrected by saving its state after each
assertion; the server correctly refused the older counter. The separate email
verification/continue browser path and AgentMail inbox delivery remain unverified.

## Deferred production follow-up: provider-secret encryption

**Superseded by upstream (2026-12-03).** Upstream v0.11.0 seals client, identity-provider, LDAP and webhook secrets in the database, including a start-up sweep (#1891, `9b9ff510`). Aster takes it with the `v0.11.0` line instead of building its own. The original plan follows for the record.

Owner approved planning this for production, not enabling it in the current dev release. Reuse the existing `SecretCipher`, configured key ring and startup backfill. Seal `identity_providers.config.client_secret` at the repository boundary with a distinct purpose and provider-row ID as associated data; decrypt only for trusted service use and retain masked API output. Extend the existing batched backfill to update that JSON member with compare-and-swap, preserving other configuration and avoiding concurrent secret-rotation overwrites. Test plaintext migration, old-key reads/new-key resealing, wrong-row rejection, missing-key failure, masked responses and concurrent updates. No new crypto scheme, key-management service or HTTP endpoint is needed. Apple signing keys remain mounted files and its short-lived client assertions are not persisted.

## Development deployment and live checks for release 10

The deployment agent reported `aster-ferriskey-v0.10.2-10` live on
`auth.getaster.now` with aster-idp commit `7284907`. Live checks confirmed:

- Microsoft authorization reaches the `/common` endpoint with the configured client, redirect and S256 PKCE. Real Microsoft sign-in remains an owner check.
- Apple configuration reads back with the Services ID, mounted signing-key path, no static secret and `trust_email=false`. Authorization reaches Apple with form POST, name/email scopes and nonce. Real Apple sign-in remains an owner check; the host screen does not yet show an Apple tile.
- Two magic-link requests for the same address three seconds apart produce one email and identical responses.
- A passkey ID token carries `amr=[pop,user,mfa]`, `acr=phr` and the expected `aster_auth` proof.
- An email-link SSO session requesting essential `acr=phr` reaches passkey step-up and completes with `acr=phr`.
- The connection-confirmation screen routes and renders; the full email-confirmation linking journey remains unverified.

These are deployment-agent observations, distinct from the automated regression
coverage above. Host totals are 162 passed, zero failed, two ignored for releases
8 and 9, and 163 passed, zero failed, two ignored for release 10.

## Live verification for release 11

The deployment agent confirmed the owner's real personal Microsoft sign-in on
release 11. Diagnostics reported `email_verified_present=false` and
`branch=pending_connection`. The purpose-bound email arrived, and opening it
connected Microsoft to the existing account at 23:12 UTC on 2026-11-07. The agent
also confirmed Google had automatically linked the same account at 20:34 UTC.
This closes the previously pending real Microsoft and end-to-end connection
confirmation checks. Apple sign-in was still unverified at this point; see the subsequent verification below.

A separate `client_not_found` was traced to the host login screen opening without
an authorization transaction and fixed in aster-idp `f5a352a`; it was not a further
Ferriskey broker defect.

## Real Apple sign-in verification — 2026-11-08

The deployment agent confirmed the owner's real Apple ID sign-in with Hide My
Email on release 11 at 08:56 UTC. Diagnostics reported
`email_verified_present=true` and `branch=new_user`. The relay address matched
no existing account, so a separate account was created; this does not establish
linking between accounts with different addresses. Evidence is recorded in
`portal_infra/FERRISKEY.md` at `172f0cd` and internal decision AID-047 at
`271e7ab`. Apple server-to-server notifications still only log and acknowledge
events; verification and processing remain a host follow-up.

## Production documentation switch and dependency checks — 2026-11-08

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 23 | `feat/security-controls` | One `SERVER_API_DOCS_ENABLED` boolean (default true; embedded `args.server.api_docs_enabled`) removes OpenAPI JSON and all four documentation viewers when false. OAuth/OIDC discovery is unchanged. Forgejo push/weekly dependency policy, checksum-verified vendored Swagger archive, targeted Hyper update removing unmaintained pin-utils. Topic `9e84ff41`, integrated `12285025`. | Not submitted. |

Released as candidate `aster-ferriskey-v0.10.2-12`. Validation: two route/configuration tests (enabled/disabled at empty and `/api` roots), 131 API-core tests, formatting and independent review passed. `cargo deny --locked check` passes advisories, licenses, bans and sources. Actual Forgejo push run [8](https://forge.emrul.dev/Aster/ferriskey/actions/runs/8) succeeded on the topic commit. Host validation and live ADMIN-03 verification remain pending; no claim of production disablement is made here.

Repository Actions are now enabled. `.forgejo/workflows/security.yml` is also on `main` so its Monday 06:17 UTC schedule checks both `main` and the maintained upgrade branch. The first main run correctly failed on unmaintained `pin-utils`; the same targeted Hyper 1.12.0 / want 0.3.2 lock update removes it. Verified Forgejo successes: [main run 12](https://forge.emrul.dev/Aster/ferriskey/actions/runs/12) at `e4c90a96`, [upgrade run 10](https://forge.emrul.dev/Aster/ferriskey/actions/runs/10) and [release tag run 11](https://forge.emrul.dev/Aster/ferriskey/actions/runs/11) at `12285025`. No automatic update or deploy step is introduced.

Release-11 dependency review found `rsa` (Marvin) and `rkyv` only in inactive optional lockfile entries, `crypto-bigint 0.5.5` only in test keys, and `zip 3` only in the Swagger build. The ZIP exception now uses the vendored crate checksum and inspection of all 1,097 archive entries; no privileged bits or symlinks. RustSec 0429 uses extraction functions Swagger does not call. Test-only crypto-bigint remains an explicit exception; its migration to P-256 0.14 is deferred. Details and reproduction commands are in `docs/security-controls.md` on the patched branch. Host-only zstd findings were handed to the host agent; the fork scan cannot cover the embedding host's independent lockfile.

Surface change: one configuration field/CLI/environment option and one workflow; no endpoint, schema migration, service or credential. A host must set false explicitly and verify its own fallback does not serve documentation. The host must update its own Hyper lock entry because Git crate dependencies do not inherit this repository's lockfile.

## Confirm new provider registrations and support email browser handoff — 2026-11-08

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 24 | `fix/email-browser-handoff` | Preserve the existing browser-cookie proof check, expose HTTP 400 `magic_link_browser_mismatch`, and render a selectable original sign-in URL with a copy button/manual fallback. No session authority is restored from the URL. Topics `fd7a9e97`, `52699e7d`; integrated `3d51d04b`, `898dcecf`. | Not submitted. |
| 25 | `fix/provider-registration-confirmation` | New social identities with untrusted email create only a pending email proof. Correct-browser confirmation atomically creates the verified account/provider link, binds the session and consumes the proof. Case-insensitive email/username and provider-link conflicts roll back without merging. Topic `5f242651`, integrated `5519f951`. | Not submitted. |

Candidate `898dcecff62800dc2925c401c6639557eebb37d9` is published without a tag pending host validation. Independent reviews found no blocker. The full callback regression fails on immutable release 12 with **one account created instead of zero**, and passes with this change. The existing confirm-to-link browser binding was already correct; row 24 improves its failure UX rather than repairing a bypass.

Validation: 1,169 core and 131 API-core unit tests passed; 176 database-dependent core tests were ignored by the unit command. All 224 domain tests passed after updating the error-variant inventory for the new reason. Topic PostgreSQL coverage passed eight confirmation tests and four actual-router broker tests: no user/link/token authority before proof, original-browser redemption, replay, concurrent redemption, expiry/decline, conflict rollback, trusted registration and preserved nonce/PKCE. The final integrated PostgreSQL rerun also passed all 12 tests, including the HTTP 400 browser-mismatch reason and proof non-consumption assertion. Frontend TypeScript and 23 translation tests passed. Persistent Chrome preview verified the copy success state and clipboard-denied/manual-selection fallback. Forgejo dependency policy passed on the final candidate in [run 18](https://forge.emrul.dev/Aster/ferriskey/actions/runs/18).

Migration `20261108200000_pending_provider_registration` makes the existing `magic_links.user_id` foreign key nullable. Pending intents contain a prospective UUID and profile, not a user account or upstream token. Old proof JSON remains compatible. Reverting the migration discards only null-user pending-registration proofs. Realm email-link configuration, template and SMTP are prerequisites; absent delivery cannot fall back to trusting the provider email. Correct-browser email proof remains email authentication, not invented federated/passkey evidence.

The host owns its branded copy-link screen, email wording, exact-pin tests and live verification. Wrong-browser requests do not consume proofs or change account state. Expired/used links remain subject to normal validation when presented in the original browser. Existing accounts created under the old behavior require a separate exposure assessment; this patch does not unlink them. Recovery, mandatory passkeys after enrollment and phishing-report actions remain deferred. See `docs/provider-link-confirmation.md` on the patched branch for the complete contract.

Surface changes: one existing column becomes nullable; one error reason. No new endpoint, configuration setting, service or credential type.

## Remove public documentation surfaces — 2026-11-08

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 26 | `fix/remove-api-documentation-surfaces` | Remove Swagger UI, Scalar, Redoc, RapiDoc and runtime OpenAPI JSON routes, their four viewer dependencies and ZIP transitive dependency. Remove the temporary documentation switch and ZIP advisory exceptions. Retain offline OpenAPI export and OAuth/OIDC discovery/JWKS. Topic `93890c90`; integrated `19f1ffe7`. | Not submitted. |

Candidate `19f1ffe7b1b1e937467fc70cb7254da032ed7fc0` supersedes `898dcecf` and retains both registration confirmation and browser-handoff changes. Published without a new tag pending exact-pin host validation. This supersedes row 23's documentation switch and vendored-ZIP mitigation; the existing immutable release-12 tag is unchanged.

Validation: all-target API compile check and `cargo deny --locked check` passed. The actual embedded-router PostgreSQL test passed with 404 assertions for all removed documentation paths and successful OIDC discovery. The offline token-exchange OpenAPI schema test and actual `gen-api --output` export passed. Independent review and whitespace checks passed. The disposable test database was removed.

Hosts must remove `args.server.api_docs_enabled` assignments and obsolete `SERVER_API_DOCS_ENABLED`/CLI configuration, regenerate their own lockfile, and verify their fallback does not serve documentation. Upstream `main` retains upstream code; this removal is on the maintained patched upgrade branch.

Surface changes: removed five documentation routes, four direct dependencies and one configuration field/CLI/environment option. No new endpoint, migration, service or credential.

### Host verification update

The host agent reported a passing gate for the preceding exact fork revision `898dcecff62800dc2925c401c6639557eebb37d9` in pushed aster-idp commit `8349902`: all-target/all-feature Clippy clean and 169 tests passed with ignored tests included, including both PostgreSQL embedding/startup smoke tests and the pending-registration migration. Host browser-handoff screens were previewed at desktop and mobile widths with clipboard success and denial. This is host-agent evidence, not live deployment verification.

Release 13 is to include `19f1ffe7b1b1e937467fc70cb7254da032ed7fc0`, including documentation removal. The host agent has been asked to rerun the gate at that exact revision before tagging; the older successful gate does not cover the removal. Live sign-in journeys remain pending deployment. A real unverified-email provider journey remains constrained by the Microsoft tenant rejection; automated PostgreSQL coverage is not represented as a live-provider result.

### Release 13 published after host verification

The host agent reported the exact `19f1ffe7b1b1e937467fc70cb7254da032ed7fc0` gate passed in pushed aster-idp commit `481bc1f`: all-target/all-feature Clippy clean and 169 tests passed, including both fresh-PostgreSQL smoke tests. The host lockfile contains neither ZIP nor the viewer crates; the ZIP audit findings are gone. Neither host nor deployment configuration used the removed documentation switch. The real-binary fallback probe passed for documentation URLs at empty, `/api` and `/host` roots while discovery remained available. That probe has no old-pin negative control; live ADMIN-03 remains pending.

Published annotated immutable tag `aster-ferriskey-v0.10.2-13` at `19f1ffe7b1b1e937467fc70cb7254da032ed7fc0`. Remote tag object `7b923d8f17eb9376cf32c132fedcf278a0c5556d` and peeled commit were verified after pushing. This closes the candidate host gate above. Deployment, live browser-handoff/sign-in journeys and ADMIN-03 are handed to the host agent and are not yet recorded as passed.

### Release 13 live verification

The host agent reported deployment at about 22:10 UTC on 2026-11-08 with aster-idp `481bc1f`, the release-13 webapp and portal_infra `cce6413`. Evidence: aster-idp `docs/security/runs/261108-run-1.md`, retest section at `1a0d568`.

Wrong-browser confirmation was refused without consuming the link or signing in the initiating attacker; copying the link into its legitimate initiating browser signed in the correct subject. Reusing a redeemed link was refused. All documentation URLs under `/api` and `/api/realms/aster` returned 404; outside `/api`, the webapp fallback returned HTML without documentation markers. Discovery returned 200. ADMIN-03 passed and F-18 was closed.

The broader live regression remained 66 passed and 17 failed, with no result changed from the previous run; failures are existing findings. The unverified-provider registration fix has automated PostgreSQL coverage, but live reproduction remains blocked by Microsoft's `AADSTS500208`. This report does not claim remediation of pre-existing accounts or closure of the remaining security findings.

## Defer ordinary email registration until proof — 2026-11-08

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 27 | `fix/deferred-email-registration` | An unknown address in a passwordless registration-enabled realm receives a pending magic link with no user record. Correct-browser redemption creates the verified account, binds the session and consumes the proof atomically. Existing sending limits remain; known and unknown recipients use the same template and SMTP path. Topic `f6791b53`; integrated `89e169f4`. | Not submitted. |

Released as `aster-ferriskey-v0.10.2-14` at `89e169f4ee09e381a16ca1f4cc4a0cc076728d7d` after the exact-pin host gate passed. Controlled live timing verification is pending; the previous comparison mixed a deliverable existing address with randomly generated recipients, so SMTP behavior can confound the result.

Prior art is row 25's nullable `magic_links.user_id` and transactional provider registration. This change reuses them with no provider intent for ordinary email registration. No endpoint, configuration key, schema migration, queue or service is added.

Account-creation audit: ordinary password registration still creates an unverified user before email proof in non-passwordless realms, but is refused in passwordless realms. This separate legacy flow is not redesigned here. Resending verification loads an existing user through validated login-action identity and creates only a verification token. New provider identities require trusted verified upstream email or release-13 email proof. Administrative user creation, managed directory imports, configured startup bootstrap and trusted host service-account provisioning have explicit provisioning authority.

Validation: 1,170 core unit tests passed (176 database-dependent tests ignored by that command). The new PostgreSQL authority/race test and the actual HTTP passwordless registration test passed, as did the unchanged email-limit PostgreSQL regression. The HTTP test run against immutable release 13 fails at the intended assertion: requesting a link creates one account instead of zero. Independent review found no blocking issue; formatting and whitespace checks passed. All eight provider-confirmation PostgreSQL tests also passed: 11 actual PostgreSQL tests total. The disposable database and baseline worktree were removed. The integrated candidate has the same source tree as the tested topic commit.

### Release 14 published after host verification

The host agent reported the exact `89e169f4ee09e381a16ca1f4cc4a0cc076728d7d` gate passed in pushed aster-idp `b30f2d4`: 169 tests passed, zero failed, including both fresh-PostgreSQL smoke tests, and all-target/all-feature Clippy clean. The targeted host lock update changed only fork revisions. The configured magic-link template has neutral sign-in wording for every recipient and no name fields.

Published annotated immutable tag `aster-ferriskey-v0.10.2-14`; remote tag object `26c8ba838cc813a4db32932f253b62f7bf865d73` and peeled commit were verified after pushing. Deployment and live checks are handed to the host agent: controlled deliverable inbox timing, no user before redemption, and verified creation in the initiating browser. No live result or timing-equivalence claim is made yet.

### Release 14 live verification

The host agent confirmed release 14 deployed at `auth.getaster.now` with aster-idp `b30f2d4` and portal_infra `b011b23`. The `tools/security/deferred-signup.mjs` journey and host admin API checks found no user before or after a never-registered address requested a link. Redeeming in the requesting browser reached the optional passkey offer; choosing “Maybe later” returned an authorization code. The subsequent account check found exactly one user, with verified email and no required actions. These observations verify the journey; the account is created at proof redemption, not at passkey-offer dismissal.

The timing comparison used an existing account and an unregistered plus-address on the same deliverable mailbox, with five rounds and 61-second spacing. Responses matched in status and body: three HTTP 200 responses followed by two HTTP 429 responses for each address; the responding rate-limit layer was not identified. Successful request times, including SMTP, were 225/241/242 ms for the existing address and 242/219/222 ms for the unregistered address (medians 241 and 222 ms). Only the three successful pairs support that comparison. No large difference was observed in those samples; this is not proof of timing indistinguishability. The earlier ~240 ms versus ~5.2 s comparison used undeliverable unknown addresses and is not a controlled before/after comparison. The unknown address still had no user after the timing test.

The host recorded F-02 fixed in release 14 in `docs/security/runs/261108-run-1.md`, retaining the legacy password-registration exception and the note that existing accounts are not remediated.

## Passkey-only sign-in for accounts with a passkey — 2026-11-24

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 28 | `feat/account-passkey-required` | In a realm with passwordless and passkeys enabled, an account with a WebAuthn credential signs in only with a passkey unless its `passkey_required` user attribute is `"false"` (the default is on). An email-link request sends no link: the account receives a plain-text refusal naming time, client address and browser; the response, cleanup and token hashing match an ordinary request and a `passkey_required_refusal` security event is stored. An earlier link, a social callback and SSO resume step up through the existing `PasskeyAuthenticationRequired` error. A passkey created during the current authentication session does not bind it. Topic `68485c9e`; integrated `e1851166`. | Not submitted. |

Prior art: the step-up check `enforce_authentication_requirements`, `AuthenticationEvidence::phishing_resistant()` and the user attribute table. No endpoint, configuration key, schema migration or service is added; `LoginAdmissionPort` gains `account_requires_passkey` and `MagicLinkInput` gains `client_address`. Realms without passwordless sign-in (master administrators with passwords) are unaffected. Social sign-in on such an account gets the passkey step, not a refusal email.

Validation: 1,173 core unit tests passed, including the refusal wording and browser naming. The new PostgreSQL test covers four cases (no link and the refusal event; an earlier link refused at redemption with `passkey_authentication_required`; the attribute set to `"false"` restoring the link; a passkey younger than the session not binding it). Disabling the request check failed case 1 and disabling only the redemption check failed case 2. The existing passkey-offer test, which failed on release 14 because it assumed the account exists before redemption, now inserts its verified users and runs serially with the new test. The deferred registration, passwordless login, SSO session (28), provider confirmation (8), email continuation, login completion gate, email limits and broker resume PostgreSQL suites passed. The integrated candidate has the same source tree as the tested topic commit.

### Release 15 published and live

The host gate passed at the exact `e1851166c2bff995bdf7114501b154130df70968` in aster-idp `d4be8b2`: 170 tests, zero failed, including both fresh-PostgreSQL smoke tests; all-target/all-feature Clippy clean. The lock update changed only fork revisions. Published annotated tag `aster-ferriskey-v0.10.2-15` (tag object `6e357915`, peeled commit verified on the remote).

Deployed to `auth.getaster.now` with aster-idp `d4be8b2` and portal_infra `4583af2`. Live check: a link request for a test account that holds passkeys, from a Ladybird User-Agent, answered 200 with the ordinary message; the account's mailbox received "Sign-in attempt refused" naming the time, client address and "Ladybird on macOS", with no link in it.

## Browser recognition and refresh-token evidence on insert — 2026-11-24

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 29 | `feat/email-link-browser-recognition` | Redeeming an email link sets an HttpOnly, SameSite=Lax `FERRISKEY_BROWSER` cookie (43 random alphanumeric characters, 400 days); a value the server could not have issued is replaced. The account keeps only its SHA-256 in the new `email_link_browsers` table (unique per user, cascade on realm and user deletion, newest 20 kept). When the browser is new to an account that has a passkey and `passkey_required` set to `"false"`, the account receives a plain-text "New sign-in to your account" email naming time, client address and browser and recommending the passkey requirement, with no link; a `passkey_recommendation` security event is stored. Recording the browser or sending the email never fails the sign-in. `account_requires_passkey` becomes `account_passkey_rule` returning `NotApplicable`, `Required` or `Waived`. Topic `690c2d0c`; integrated `5943dccd`. | Not submitted. |
| 30 | `fix/refresh-token-evidence-on-insert` | Sign-in evidence is written in the refresh-token INSERT instead of a following UPDATE, so a password grant runs 8 statements (budget 8) instead of 9. The write-once `set_authentication_evidence` port method, which had no other caller, is removed. Topic `9f889e47`; integrated `85ae7fd6`. | Not submitted. |

Validation (row 29): 1,176 core unit tests passed, including three for the recommendation (sent for a new browser under a waived rule; not sent for a known browser, a required rule or an account without a passkey; wording names time, address and browser without a link). Sending regardless of the rule failed the not-waived test. The new PostgreSQL test redeems through the HTTP endpoint: a new browser gets one email, the same browser none, a forged cookie is replaced and an account without a passkey is recorded but never emailed. The passkey-offer, deferred registration and provider confirmation suites passed.

Validation (row 30): the refresh-token repository and retention PostgreSQL tests (20) passed, and the opaque refresh (18) and SSO session (28) suites passed. Passing `None` instead of the evidence failed `authentication_evidence_survives_sso_code_exchange_userinfo_and_refresh`.

Known remaining failure: `login_statement_budget_test` still fails at its authenticate step (9 statements, budget 8). Row 30 removed the password-grant overrun, which had hidden this one. Both come from `4cbe59a1`: a password sign-in writes its evidence to `auth_sessions` with a guarded UPDATE and then writes the row again to issue the code. The test also fails on releases 14 and 15.

### Release 16 published and live

The host gate passed at the exact `85ae7fd6f913070623d249ac358ebbe78fb60e46` in aster-idp `f0522cf`: 170 tests, zero failed, including both fresh-PostgreSQL smoke tests; all-target/all-feature Clippy clean. The lock update changed only fork revisions. Published annotated tag `aster-ferriskey-v0.10.2-16` (tag object `b05a9540`, peeled commit verified on the remote).

Deployed to `auth.getaster.now` with aster-idp `f0522cf` and portal_infra `6868016`; the `email_link_browsers` migration applied. Live check, with `passkey_required` set to `"false"` on a test account holding passkeys and removed afterwards: a first email-link sign-in from a fresh Chrome profile reached the launcher, set `FERRISKEY_BROWSER` (Path `/api`, HttpOnly, SameSite=Lax, 43 characters) and produced "New sign-in to your account" naming time, client address and "Chrome on macOS", with no link. A second sign-in from the same profile kept the cookie value, updated the one stored row's `last_seen` and sent no recommendation.

## Passkey sign-in on a client's own web origin — 2026-11-29

| # | Topic branch | Summary | Upstream status |
| --- | --- | --- | --- |
| 31 | `feat/portal-passkey-sign-in` | `PASSKEY_SIGN_IN_CLIENTS` (`realm/client_id=https://origin`, comma-separated, validated at startup) lets a listed client run the passkey ceremony on its own origin through a WebAuthn related origin request. `POST {issuer}/passkey-sign-in/start` takes the authorization request as a JSON object (string values read as `/authorize` reads its query), requires `Origin` to be that client's origin and answers `{transaction, publicKey}`: a discoverable, user-verification-required challenge with no mediation. `POST …/finish` takes `{transaction, credential}` and answers `{next:"redirect", url}` with the code, or `{next:"browser"}` when consent or a required action is due. The challenge is stored as `DiscoverableAuthenticationForOrigin`, and only it accepts an assertion made on that origin; every other challenge still accepts only the relying party's own origin. CORS opens the two routes only, to the listed origin only. Neither route reads or sets a cookie. `GET /.well-known/webauthn` lists the origins. Topic `4a71c617`; integrated `24f8668f`. | Not submitted. |

Validation (row 31): 1,180 unit tests across core, api-core, api-authentication and api-trident passed. Four new core tests use signed P-256 assertions: a challenge issued for a related origin accepts an assertion made there; an ordinary challenge refuses one; a related-origin challenge refuses another origin; an ordinary challenge still accepts the server's own origin. Building verifiers without the related origin, or giving every verifier it, each failed one of them. The new PostgreSQL test in `passkey_offer_test` runs the whole flow over HTTP: the well-known list, preflights on six paths, start refused for another origin, no origin and another client, `prompt=none` refused, an assertion from another origin refused, the trusted origin's assertion redeemed for a code with S256 PKCE, replay refused, and an id_token with `acr=phr`, `aster_auth.uv=true`, nonce and `auth_time`. Issuing an ordinary challenge from start, opening the origin on every realm route, or dropping the client check at start each failed it. Passkey offer (5), SSO session (28), consent (11), login completion gate (2) and embedding (1) passed.

Known failures, both also on release 16: `login_statement_budget_test` at the authenticate step (9 statements, budget 8), and `trident_cross_realm_test::planting_an_enrolment_challenge_on_another_realms_session_is_refused` when the whole file runs (403 "passkey enrollment was not requested for this user"; it passes alone).

### Release 17 published and live

The host gate passed at the exact `24f8668fe3e0b2401f7f38f0bb587e4b9b3f647b` in aster-idp `b043ded`: 170 tests, zero failed; all-target/all-feature Clippy clean. The lock update changed fork revisions and added `serde_urlencoded` and `url` to the fork's authentication crate. Published annotated tag `aster-ferriskey-v0.10.2-17` (tag object `b8da7cd8`, peeled commit verified on the remote).

Deployed to `auth.getaster.now` with aster-idp `b043ded` and portal_infra `2b308e7`, with `PASSKEY_SIGN_IN_CLIENTS=aster/portal-desktop-edge=https://desktop.getaster.now`. Live check: `/.well-known/webauthn` answers `{"origins":["https://desktop.getaster.now"]}`; a preflight on `start` from that origin is allowed and one on the token endpoint is not; `start` from another origin answers 403 `origin_not_allowed`; `start` from the trusted origin with string values answers `{transaction, publicKey}` with `rpId` `auth.getaster.now`, user verification required and no cookie. A real assertion against production has not been run here.

| 32 | `fix/authenticate-statement-budget` | A password sign-in that completes in one request writes its evidence with the authorization code: `complete_login` takes `Option<AuthenticationEvidence>` and, when given, sets `auth_evidence` under `record_authentication`'s conditions (unexpired, no code, not authenticated, no other user) in the same UPDATE. The same conditions are checked first on the loaded request, so a stale or finished request is refused before anything is written. Logins that stop for OTP, a required action or consent still record first. The authenticate step runs 8 statements (budget 8) instead of 9. A request that loses the race to complete removes the SSO session it opened. | 989881fe |
| 33 | `feat/sign-in-abuse-controls` | Throwaway email domains (vendored CC0 disposable-email-domains list, `tools/refresh-disposable-domains.sh`; subdomains included; `BLOCKED_EMAIL_DOMAINS` adds more) are refused with 400 `disposable_email_domain` for sign-in links (before any lookup), password registration and new provider accounts. Audit events written while serving a request carry its client address and browser (`request_origin`, filled by the audit store before PII settings). Refused passkey answers and email links are `login_failure` rows with `details.method`/`reason`, at most 30 a minute per address. `VerifyMagicLinkInput` gains `realm_name`. | d6e4d42e |
| 34 | `feat/certificate-bound-access-tokens` | `CERTIFICATE_BOUND_CLIENTS` (`realm/client_id`, validated at startup) lists clients whose authorization requests must carry `resource` and `cnf_x5t_s256` (base64url SHA-256 certificate thumbprint), stored in `auth_sessions.certificate_thumbprint` (migration `20261201120000`). Their code exchange issues an `at+jwt` access token with `cnf.x5t#S256` and the exact resource audience, at most 300 s, no refresh token issued or stored; other grants are refused (`unauthorized_client`). Other clients are refused `cnf_x5t_s256`. A code keeps a binding promised at authorize; a listed client's code without one is refused. | 2c58c304 |

Validation (rows 32 to 34), on the integration branch built in its own target directory: 3,523 tests passed with `--include-ignored` against PostgreSQL. Eight failed: seven also fail on release 17 (`oidc_findings_test` sso_08 and sso_11, three `portal_themes_listing_test` cases, `realm_scope_ratchet_test` naming `issuance.rs` and `service_account.rs`, and `trident_cross_realm_test::planting_an_enrolment_challenge_on_another_realms_session_is_refused`), and `token_subject_cache_test::spec_rtp_19_warm_userinfo...` failed once under full-suite load (one extra realm read) and passed 8 of 8 reruns on both trees. New tests: the statement budget (9 to 8), a repository test for the guarded write, simultaneous password submissions (release 17 leaves four SSO sessions for one login; now one), throwaway-domain refusals with the address recorded, refused passkey and email-link records, the 30-a-minute record budget, a provider sign-up refusal, and a certificate-bound end-to-end test. Each protection was disabled in turn and its test failed (9 for row 33, 2 for row 32, 8 for row 34). No Clippy warnings on changed lines.

Shared target caution: worktrees sharing one Cargo target can link another branch's crates (relative-path fingerprints judged older files fresh). Release evidence above comes from a worktree with its own `CARGO_TARGET_DIR`.

### Release 18 published and live

The host gate passed at `f7043b73ffd32ec0620ed2e4f45f4ac5f0e1c951` in aster-idp `01a4214`: 170 tests, zero failed; all-target/all-feature Clippy clean. The lock update changed fork revisions and added `tokio` to `ferriskey-domain`. Published annotated tag `aster-ferriskey-v0.10.2-18` (tag object `4f8b1d48`, peeled commit verified on the remote).

Deployed to `auth.getaster.now` with aster-idp `01a4214` and portal_infra `068e6d0`; `CERTIFICATE_BOUND_CLIENTS` and `BLOCKED_EMAIL_DOMAINS` unset. Live check: a sign-in link for a `mailinator.com` address answers 400 `disposable_email_domain` and leaves an `email_not_sent` row with the domain, client address and browser; a guessed sign-in link leaves a `login_failure` row (`email_link`, `invalid_magic_link`) with the address; `cnf_x5t_s256` from an unlisted client answers 400. The auth proxy log is written without query strings, and the Netdata sign-in abuse check runs clean (its login cannot read `security_events`).

## Upstream v0.10.3 and v0.11.0 — 2026-12-03

Upstream published `v0.10.3` (a security and fix release on the 0.10 line) and `v0.11.0` (69 commits after `v0.10.2`, 495 files). `v0.10.2` is not an ancestor of `v0.11.0`; the two lines share `6adc9fda`.

### What upstream fixed that affects Aster

| Advisory | Severity | Affected | Fixed in | Issue |
| --- | --- | --- | --- | --- |
| GHSA-6rrv-6jqc-x2px | high | 0.10.1–0.10.2 | 0.10.3 | A lock written by wrong OTP codes stayed invisible to the OTP login step until the token-state cache expired |
| GHSA-8pcj-7r68-hcpr | medium | 0.10.1–0.10.2 | 0.10.3 | The same on `POST /users/me/reauthenticate` |
| GHSA-6764-7226-gjxj | medium | ≤ 0.10.2 | 0.10.3 | Portal theme CSS injection; the token endpoint and response time disclosed disabled or locked accounts; auth forms without `method` |
| GHSA-4m86-567m-mw9v | high | upstream `main` after #1890 only | 0.11.0 | `manage_clients` could register its own key on a service-account client; never in an Aster line |

`v0.10.3` also takes lettre 0.11.24 (RUSTSEC-2026-0560 to 0565, including SMTP command and STARTTLS reply injection), url 2.5.9, ammonia 4.2.5 and cookie 0.18.3 (RUSTSEC-2026-0594). It answers 400 on a wrong TOTP code, resolves GitHub's verified email from `/user/emails`, serves portal page requirements without a token, and keeps the application's sign-in query across auth pages. It adds no migration.

`v0.11.0` adds: an account chooser over device sessions (`prompt=select_account`, `login_hint`, `prompt=create`), pushed authorization requests (RFC 9126), `private_key_jwt` and `client_secret_jwt` client authentication, client-secret rotation with a grace period, realm signing-key rotation and revocation, sealed client/provider/LDAP/webhook secrets, `acr`/`amr` with `acr_values`, self-service session listing and revocation, sealed realm export and import, opaque refresh tokens and in-memory session/token caches, and signature verification before user lookup.

### Release 19 candidate: rows 1–34 on `v0.10.3`

`upgrade/ferriskey-v0.10.3` was cut from the `v0.10.3` tag and the 44 commits of rows 1–34 were cherry-picked with `-x`. Six conflicts were resolved:

- Row 14 (`a8c964b2`), email-verified page: kept Aster's page, which never starts a sign-in and tells the user to return to the original sign-in page; dropped upstream's client-aware sign-in button, which the original-tab continuation makes unnecessary.
- Row 15 (`54e4f20d`), portal theme router: kept upstream's move of `/portal/page-requirements` to the public routes and applied `auth_admin` to the remaining administrative routes.
- Row 18 (`9ae1243d`), row 19 (`d8c24300`) and row 22 (`9b6d6337`), broker: kept upstream's linked-user email reconciliation alongside the Apple helpers, the new three-part return value and the branch diagnostics.
- Row 23 (`12285025`), `deny.toml`: kept Aster's exceptions and upstream's new ones; dropped the `pin-utils` exception, which the Hyper update removes.
- Row 26 (`19f1ffe7`), portal theme test: kept upstream's public page-requirements check and Aster's offline OpenAPI check.

Four follow-up commits: `pin-project-lite` 0.2.17 → 0.2.19 (0.2.17 was yanked, which is why every Forgejo run since run 34 fails, including the release-18 tag and `main`); removal of the two zip exceptions v0.10.3 added (zip is gone since row 26); the row-16 Microsoft test double gains v0.10.3's `fetch_userinfo` provider argument; the domain error-variant count goes from 140 to 141 for `PortalTreeUnsafeStyle`.

Validation at `b0b5a049`, in a worktree with its own `CARGO_TARGET_DIR` against a disposable PostgreSQL 16:

- All-target/all-feature Clippy: no warnings in the files the merge touched.
- `cargo deny --locked check` passes, and so does Forgejo [run 58](https://forge.emrul.dev/Aster/ferriskey/actions/runs/58).
- `sh/rust-tests.sh`: 155 of 161 binaries passed (2,155 tests).
  - `login_statement_budget_test` (5) and `token_resource_direct_grants_test` (3) failed only under parallel load and passed alone; upstream also runs the budget test alone.
  - Core: 1,373 of 1,373 passed with the database. The CI script gives core no `DATABASE_URL`, so its database tests need one set by hand.
  - The remaining failures are those recorded for release 18: three `portal_themes_listing_test` cases, `realm_scope_ratchet_test` (naming `issuance.rs` and `service_account.rs`) and `trident_cross_realm_test::planting_an_enrolment_challenge_on_another_realms_session_is_refused`.
- Frontend: TypeScript build and 262 tests passed; ESLint is clean on every file the patches touch (the 42 errors elsewhere are upstream's).

Host-visible changes from `v0.10.3`:

- Portal theme pages and layouts with unsafe node ids or style values are refused on save or import (`portal_tree_unsafe_style`) and left out of the stylesheet.
- A locked or disabled account gets the generic credentials error.
- Auth forms post.
- With `trust_email`, a linked user's matching unverified email becomes verified and a missing one is backfilled.
- Several unused dependencies are dropped from the fork's crates.

Sent to the aster-idp agent for the exact-pin gate on 2026-12-03.

### Release 19 published

The host gate passed at the exact `b0b5a04982a486072ef2499bf0ba9e21f6681cd5` in aster-idp `main` `01a4214`. Clippy with `--all-targets --all-features -D warnings` was clean, and 170 tests passed with zero failed against a fresh PostgreSQL 16, including the real builder smoke test and the embedded-provider database tests.

A targeted `cargo update -p ferriskey-api -p ferriskey-core` does not move third-party crates, because the host lockfile wins. The host therefore pinned with `--precise`: lettre 0.11.24, url 2.5.9, ammonia 4.2.5, cookie 0.18.3 and pin-project-lite 0.2.19, plus email-encoding 0.4.3 and form_urlencoded 1.2.3. The 170 passes use those versions. **Any other host of the fork needs the same bumps, or it keeps the advisories.** The dependencies v0.10.3 dropped are unused by aster-idp. Its provisioned portal theme contains no value that `portal_tree_unsafe_style` refuses; the re-import on deploy will confirm it.

Published annotated tag `aster-ferriskey-v0.10.3-1` (tag object `4098553a`, peeled commit verified on the remote).

### Release 19 live

Deployed to `auth.getaster.now` between 09:41 and 09:46 UTC on 2026-12-03, with aster-idp `4820ab2` (fork `b0b5a049`), console image `aster-ferriskey-v0.10.3-1-nginx1.31.9` and portal_infra `0a08f98`. Live checks:

- The provisioned portal theme re-imported without a `portal_tree_unsafe_style` refusal.
- A fresh account signed in by email link, accepted the passkey offer and enrolled a passkey. A fresh browser then signed in with that passkey from the bare host and reached the launcher. The test account was deleted afterwards.
- The window's security events were `email_sent`, then `login_success` and `session_created` for each sign-in. Deploy provisioning added its own `login_success`, `session_created` and six `client_secret_viewed`. Seven chain heads were present.

Two audit gaps the host found are older than this release and are open follow-ups, not regressions:

1. An account created by email-link redemption (row 27) records no `user_created` event. The last one is from 2026-11-07, although eight accounts have been created since.
2. Passkey enrolment records no credential event.

### Plan for the `v0.11.0` line (owner decisions, 2026-12-03)

Against `v0.11.0`, 40 of the 44 commits conflict (about 200 files). Three overlaps are design decisions, settled with the owner and checked with the aster-idp agent against aster-idp `01a4214`, portal_infra and read-only production queries:

1. **Signing keys (rows 1 and 4) vs upstream rotation (#1889).** Upstream keeps one active key per realm (`rotated_at`, `retire_at`, `revoked_at`, `jwt_keys_revoked`; `POST /keys/rotate`, `POST /keys/{kid}/revoke`). Decision: rebuild rows 1 and 4 on upstream's schema, adding the staged next key and per-key algorithm (EdDSA), with a data migration for existing keys. Constraints from aster-idp:
   - Keep stage-then-promote. The fleet key publisher discovers keys by OIDC, so a key must be published before anything signs with it.
   - Existing production `kid`s must survive unchanged. Production has one RS256 `active` key in each of 7 realms; none is `next` or `retired`.
   - A retired key may leave the JWKS only after the longest token lifetime (including refresh, token exchange and the ax agent token) plus the publisher's refresh lag.
   - No host code calls `/keys/next` or `/keys/rotate`.
2. **Authentication evidence (row 21) vs upstream `acr`/`amr` (#1892).** Decision: take upstream's factor tracking (`verified_factors`, `authentication_factors`, `acr_loa_map`) as the base and keep `phr` and `aster_auth` on top. Constraints from aster-idp (INTEGRATING.md §7, security tests PROTO-14 and ACCT-11):
   - `phr` is satisfied only by a passkey, never by another factor at the same level.
   - A passkey keeps emitting `phr`, not `2`.
   - An email link never emits `2`.
   - `acr` `1` for email-link and federated sign-ins is acceptable.
   - The `amr` and `aster_auth` shapes per method stay as published.
3. **Migrations.** Upstream's `20261118100000` and `20261121100000` (and others) sort between versions production has applied (`20261108200000`, `20261124120000`, `20261201120000`). sqlx 0.8.6 `Migrator::run` applies earlier-dated unapplied migrations. It fails on an applied version missing from source or on a changed checksum. So every migration already applied in production must stay byte-identical, and schema changes for decisions 1 and 2 go in new migrations. aster-idp runs fork migrations at start-up (`SchemaMigrations::Run`) and will dry-run the candidate against a copy of the production database on linbox.

Rows 22 and the deferred provider-secret plan need no re-cut decision: upstream's #1897 (provider-login PKCE resume) has been in `v0.10.2` since `c2a5a51c`, and #1891 supersedes the secret plan. `main` still needs a `git merge upstream/main` (49 commits; 7 conflicted files; 10 new `api/tests/*.rs` files to move into `api/tests/it/`); it also fails `cargo deny` until then.

### Release 20 candidate: rows 1–34 on `v0.11.0`

`upgrade/ferriskey-v0.11.0` was cut from the `v0.11.0` tag. The 44 commits of rows 1–34 were cherry-picked with `-x`. Upstream's committed `front/src/api/api.client.ts` was kept at each pick and regenerated once at the end. Each re-cut commit carries a `Re-cut onto v0.11.0:` note above its trailer. The three owner decisions were applied as follows:

1. **Signing keys.** Rows 1 and 4 run on upstream's rotation schema.
   - `c45d371a` replaces "several signing keys per realm" (`19d1baf9`) and its clippy follow-up (`0e3b1749`). It adds a staged `next` key (`POST /keys/stage`, a `signing_key_staged` audit event, the `SIGNING_KEY_STAGE` permission), which upstream's `POST /keys/rotate` promotes.
   - Each key carries its own algorithm, so EdDSA stays (`6dbd81df`).
   - The new migration `20261203120000_signing_keys_on_upstream_rotation` maps existing keys onto upstream's columns. Existing `kid`s are unchanged.
   - Two partial unique indexes enforce the rules: `jwt_keys_one_active_per_realm` (not staged) and `jwt_keys_one_next_per_realm` (staged).
   - The console lists the `next` status.
2. **Authentication evidence** (`5a9f9133`; follow-ups `7bcdf784`, `8af29627`, `8d70d761`, `9bb223c8`, `53ac4088`). Upstream's `verified_factors`, `authentication_factors` and `acr_loa_map` are the base. Aster's evidence travels beside them.
   - `phr` is a built-in value that the realm map cannot remap.
   - A passkey emits `acr` `phr`. Otherwise the context's `acr` is capped by what the evidence proves, so an email-link lineage never emits `2`, including on refresh. `amr` and `aster_auth` come from the evidence.
   - An email link is not a first factor, so email link plus OTP stays at level 1.
   - An essential request naming only `phr` is refused without a passkey. Upstream's essential check covers every other value.
   - Our login-time variant is renamed `UnmetAuthenticationRequirementsDuringLogin`, beside upstream's `UnmetAuthenticationRequirements`.
   - Discovery lists `phr` in `acr_values_supported`.
3. **Migrations.** All 148 release-19 migrations are byte-identical. A replay of release 19's migrations followed by the 11 new ones (10 from upstream, plus `20261203120000`) applied cleanly on PostgreSQL, and every checksum matched.

Other resolutions:

- Embedding builder (`a8819c44`): the managed webhook repository takes upstream's cipher. Upstream's JTI, PAR and client-secret expiry tasks run under the host-controlled workers.
- Admin admission (`0ed2dd60`): upstream's realm export/import and signing-key routes sit behind `auth_admin`.
- Email pages (`4037bac1`, `ec052cac`, `e93df666`): they use upstream's `AuthShell`. Upstream removed `page-login.css` (#1971), which had broken the provider connection page's build.
- utoipa and Swagger UI stay at upstream's 6.0 and 10 (`429d4a97`, `dc634871`).
- Pick `898dcecf` (error-variant inventory) was empty and was skipped: the count lives in `c75e391e` and `ec052cac`.
- Certificate binding (`53ac4088`):
  - The checks moved into upstream's `validate_authorization_request`.
  - A pushed request (PAR) carries no `cnf_x5t_s256`, so a listed client cannot use PAR.

Additions on the branch:

- `c0b4189a`: upstream's realm export must classify every table, and `email_link_browsers` is left out on purpose.
- `b98c3c6c`: regenerated API client; the console shows staged keys and the `signing_key_staged` event.
- `db5dd3be`: `pin-project-lite` moves from 0.2.17 (yanked, which `cargo deny` refuses; upstream's lockfile pins it) to 0.2.19.
- `179f5fd3` clears the failures carried since release 16:
  - The realm-scope ratchet: trusted issuance uses `Unscoped::in_realm`, and the service-account check joins the frozen list with its reason.
  - Portal-theme `activatable=true`: the filter now applies the realm's settings, as activation does.
  - The trident enrolment test: the enroller now owes `configure_passkey`.
- `1c76e466`: Clippy clean.

Validation at `1c76e466`, against PostgreSQL:

- `sh/rust-tests.sh` with `--include-ignored`: 171 binaries passed, 2,486 tests, none failed. Skipped as before: sso_08, sso_11 and `creates_client_with_realm_default_scopes_assigned`.
- The core library binary passed alone: 1,546 tests, none failed, with `creates_client_with_realm_default_scopes_assigned` skipped as before. Run concurrently with the other binaries, its database fixtures timed out on the connection pool through the tunnel to the test database.
- All-target, all-feature Clippy is clean, and `cargo deny` is clean.
- Frontend: lint has 0 errors, the type check and build pass, and all 294 tests pass.

### Release 20 published

`aster-ferriskey-v0.11.0-1` at `1c76e466c56e6bb9e827733904e11c596cc4e203`, tagged after aster-idp reported both checks passed (2026-12-03):

- **Exact-pin gate.** aster-idp `main` `4820ab2`, with `ferriskey-api` and `ferriskey-core` pinned to the revision.
  - All-features tests passed against PostgreSQL 16 on linbox: 170 passed, none failed.
  - Clippy with `-D warnings` is clean.
  - `cargo audit` reports the same advisories as the deployed lock.
  - The lock update also moved `sha2` to 0.11.3, `mrml` 4→6, `password-hash` 0.5→0.6.1 and `utoipa` 5→6.
  - aster-idp matches on no `UnmetAuthenticationRequirements` variant and makes no PAR requests, so the rename and the PAR limit do not affect it.
- **Production-copy dry run.** The production database was copied into a disposable PostgreSQL 16 container. The fork's `build()` ran its migrations with production settings.
  - The 148 applied migration rows are unchanged, and the 11 new ones applied.
  - The 7 signing keys are identical, including their key material: still active, none staged.
  - Every realm's JWKS serves its existing `kid`. Discovery lists `acr_values_supported` `["1","2","phr"]`.
  - A password grant was signed with the existing master `kid`, so the encrypted private key still decrypts after the migration.

Deployment and the live checks are with aster-idp:

- a passkey sign-in still gives `acr` `phr` and `amr` `[pop,user,mfa]`;
- the `acr` an email-link sign-in now carries;
- INTEGRATING.md §7 to be updated for `acr` `1`.

Forge now refuses anonymous Git, so a host gate outside Docker needs a credential helper.

### Release 20 live

Live since 2026-12-03 about 14:05 UTC, deployed with:

- aster-idp `5455c13`, pinned to `aster-ferriskey-v0.11.0-1`;
- console image `aster-ferriskey-v0.11.0-1-nginx1.31.9`;
- portal_infra `80f0e55`.

Readiness and discovery return 200.

**Deployment issue.** The first deployment failed at theme activation: `POST /realms/aster/portal/themes/{id}/activate` returned 422, because `AccountChooser` was missing `account_list`.

- The `aster` realm has `account_chooser_enabled = false`. However, `required_blocks_for_settings` has no case for `AccountChooser`, so a disabled chooser still blocks activation. A disabled registration or email-link page does not.
- Any realm whose theme predates the page (`page_account_chooser` defaults to `[]`) hits this on its next activation.
- The theme already active stayed live, so sign-in was never affected.
- aster-idp added an account-chooser page to its theme and redeployed cleanly.
- Fork follow-up: treat the page as disabled when the chooser is off, and add a regression test. Planned for release 21.

**Live checks**, using the public test client with PKCE and decoded ID tokens. The test account was deleted afterwards.

| Sign-in | `acr` | `amr` | `aster_auth` | After refresh |
|---|---|---|---|---|
| Email link (new account) | `1` | `["otp"]` | method `email_link` | `1` |
| Passkey | `phr` | `["pop","user","mfa"]` | uv `true` | `phr` |
| Passkey with essential `acr=phr` | `phr` | `["pop","user","mfa"]` | uv `true` | `phr` |

- Tokens are signed by the existing `aster` kid (RS256).
- aster-idp's step-up checks (`tools/security/stepup.mjs`):
  - ACCT-11: an email-link session with essential `phr` gets no code.
  - ACCT-11: an email link completed inside the step-up transaction gets `error=unmet_authentication_requirements`.
  - ACCT-12: an SSO cookie replayed after sign-out gets `login_required`.
- The first ACCT-11 check may have started from an incomplete session; the second is the strong check.
- An email link for an account that already has a passkey is refused.
- The launcher journey passes.
- Federated `acr` `1` was not checked live, because there was no test provider account.
- aster-idp INTEGRATING.md §7 was updated in `7adf98c`.

The two audit gaps remain open: no `user_created` event when an email link creates an account, and no credential event on passkey enrolment.

## Release 21 candidate: review fixes on `v0.11.0` — 2026-12-03

ferriskey-codex reviewed release 20 (`v0.11.0..1c76e466`) over ax and found four defects. Each fix was then reviewed again, twice, and this round's own findings fixed. aster-idp agreed the `acr` rule before the work started. The branch is `upgrade/ferriskey-v0.11.0` at `463eb475`, pushed to Forge. Release 21 changes no up migration, no frontend code and no lockfile, so production applies no migration and the console image stays.

**aster-idp's `acr` rule** (agreed 2026-12-03):

1. An essential request listing `phr`, in any position, gets `phr` from a passkey.
2. An essential request not listing `phr` gets, from a passkey, the requested value it meets (for example `2`). `amr` and `aster_auth` still show the passkey.
3. Unknown values are ignored. With no known value left the request is unmet, so `[phr, unknown]` needs a passkey, as in release 19.
4. The same rule applies on SSO continuation, and a refresh keeps the code's `acr` and never raises it.
5. Voluntary `acr_values`, or no request: unchanged (passkey `phr`, email link `1`, federated `1`).
6. Only a passkey ever gives `phr`, and an email link never gives `2`.

aster-idp will update INTEGRATING.md §7 when release 21 ships: a passkey yields `2` only for an essential request for `2` that does not list `phr`. aster-idp's owner approved only the release 20 deploy, so aster-idp asks again before deploying release 21.

**Commits:**

- `e88e592c`: a realm with the account chooser off no longer needs its page to activate a theme (the release 20 deployment issue).
- `a9abbc2c`, `9b666624`, `6a845852`, `463eb475`: the `acr` rule.
  - `essential_acr_answer` picks the answer. A passkey always answers `phr` when listed; otherwise the most preferred requested value the proof reaches.
  - `AuthenticationRequirements::satisfied` keeps only the `phr` gate: an essential request listing `phr` beside no other known value needs a phishing-resistant proof. Every other value stays with upstream's factor check (`AcrRequest::is_satisfied_by`), and authorization refuses a request with no known value. (`a9abbc2c` had judged every value from the evidence, which refused an essential `1` after registration; `9b666624` narrowed it.)
  - The code exchange records the `acr` its tokens assert in the evidence (`asserted_acr`), for every method. The refresh row keeps it, and `EmittedAuthentication` prefers it, still capped by the proof. Release 20 refreshed a password-and-OTP code answered `1` to `2`.
  - A passkey without user verification counts as level 1. Both passkey sign-in paths require user verification, so this only guards stored or supplied evidence.
  - A session opened before release 20 recorded factors carries only its proof. The SSO and code-exchange level checks fall back to that proof's level, and the tokens assert it. Release 20 sent such a passkey session asked for `[phr, 2]` to sign in again.
- `385e3188`, `368bbc09`, `463eb475`: rollback. Only down files changed; sqlx checksums up migrations.
  - `20261203120000`'s down no longer fails when a realm has a live staged key beside its active key, or a revoked staged key.
  - Upstream's `20261031181100` down rebuilt one key per realm, which an active plus a staged key violates, and moved retired keys out of `jwt_keys`, although release 19 verifies their tokens until `verify_until`. It now deletes revoked keys, keeps retired ones and rebuilds release 19's indexes. It no longer creates `jwt_keys_revoked`, which no up migration removes.
  - Checked on PostgreSQL: all eleven v0.11 down migrations with an active, a retired, a live staged and a revoked staged key. Every key keeps its release 19 state, the revoked one is deleted, and `jwt_keys` matches a fresh release 19 schema. Applying the eleven again restores the keys' states and leaves no extra table. The previous files fail.
- `59e6328a`: a certificate-bound client's pushed authorization request is refused with `unauthorized_client`, after client authentication, and nothing is stored. Release 20 accepted it and issued unbound tokens.

**Regression tests** (each fails on the commit before its fix):

- `sso_session_test`: `phr_beside_an_unknown_value_is_not_met_by_a_password_session`, `a_passkey_answers_an_essential_level_two_with_two_and_refresh_keeps_it`, `a_passkey_answers_phr_when_the_essential_request_lists_it_second`, `an_email_link_session_gets_no_code_for_an_essential_level_two`, `without_an_essential_request_a_passkey_still_asserts_phr`, `a_refresh_keeps_a_password_and_otp_codes_acr`, `a_passkey_session_from_before_factors_were_recorded_answers_phr_and_two`, `a_password_session_from_before_factors_were_recorded_asserts_its_level`. The first two fail on release 20; the email-link and no-request tests pin unchanged behaviour.
- `token_resource_direct_grants_test`: `a_listed_client_cannot_push_an_authorization_request`.
- Unit tests in `evidence.rs` and `validation.rs` for the rule, the cap and the disabled chooser.

**Known, not changed** (inherited from upstream; Aster requests only `phr` and defines no realm `acr` names):

- `AcrRequest::required_level` takes the first known value as a minimum, so `[2, 1]` sends a one-factor session to step up although `1` is acceptable. The same rule chooses the step-up at sign-in.
- If a realm-defined `acr` name is removed after authorization, an unknown-only request can be exchanged.
- A registration records no proof evidence, so its refresh asserts the built-in name rather than a realm-defined one.
- The email-link cap checks the literal `2` and `phr`. Factors never take an email link to level 2, so a level-2 realm name is never chosen for it.
- The PAR refusal tells a public client's caller that the client is certificate-bound. Browser authorization already shows this.

**Validation at `463eb475`**, against PostgreSQL 16:

- `sh/rust-tests.sh` with `--include-ignored`: 161 binaries passed. A PostgreSQL server process segfaulted during a `CREATE TABLE` in an existing migration while test schemas were built in parallel, the only crash in the container's life. The ten API binaries running then failed to connect, and passed when rerun alone. Together: 171 binaries, 2,503 tests, none failed. Skipped as before: sso_08, sso_11 and `creates_client_with_realm_default_scopes_assigned`.
- The core library binary passed alone: 1,546 tests, none failed.
- All-target, all-feature Clippy is clean, and formatting is clean.

### Release 21 published

`aster-ferriskey-v0.11.0-2` at `463eb475807894d3c78d69deb97d93bd7b908e70`, tagged after aster-idp's gate passed (2026-12-03):

- **Exact-pin gate.** aster-idp `main` `7adf98c`, with `ferriskey-api` and `ferriskey-core` pinned to the revision. A targeted `cargo update` moved only the fork crates.
  - All-features tests passed against a fresh PostgreSQL 16 on linbox: 170 passed, none failed.
  - Clippy with `-D warnings` is clean.
- **Dry run not repeated.** The 159 up migrations are byte-identical between `1c76e466` and `463eb475`; only two down files changed. Production's `_sqlx_migrations` holds exactly those 159 rows, all successful, latest `20261203120000`. Startup applies nothing, and sqlx validates the checksums release 20 passed.

Deployment waits for aster-idp's owner. Live checks aster-idp will run and report:

- a passkey with essential `acr` `[2]` gives `2`, and `2` after refresh;
- a passkey with essential `[phr]`, and a voluntary passkey sign-in, still give `phr`;
- an email link with essential `[2]` gets no code;
- theme activation with the chooser off (provision-realm activates the theme on every deploy).

aster-idp updates INTEGRATING.md §7 once it is live.

### Release 21 live

Live since 2026-12-03, after aster-idp's owner approved, deployed with:

- aster-idp `7ad7ae0`, pinned to `aster-ferriskey-v0.11.0-2`;
- console image `aster-ferriskey-v0.11.0-2-nginx1.31.9`, rebuilt from the tag;
- portal_infra `ffa0e43`.

The deploy was clean and applied no migration. provision-realm activated the Aster theme on realm `aster`, whose account chooser is off, without error: the release 20 deployment issue is fixed. Readiness returns 200.

**Live checks**, using the public client `sec-public` and decoded ID tokens, all signed by the existing `aster` kid (RS256). The test accounts were deleted afterwards.

| Sign-in | Request | `acr` | After refresh |
|---|---|---|---|
| Email link (new account) | none | `1` (`amr` `["otp"]`, method `email_link`) | `1` |
| Passkey | essential `[2]` | `2` (`amr` `["pop","user","mfa"]`, method `passkey`, uv `true`) | `2` |
| Passkey | essential `[phr]` | `phr` | `phr` |
| Passkey | essential `[2, phr]` | `phr` | `phr` |
| Passkey | essential `[phr, urn:example:unknown]` | `phr` | `phr` |
| Passkey | none | `phr` | `phr` |
| Email link, no passkey | essential `[2]` | no code: stopped at the passkey required-action screen | — |
| Email link, no passkey | essential `[phr, urn:example:unknown]` | `error=unmet_authentication_requirements`, no code | — |

- The last row is release 20's defect (a), fixed live.
- The launcher journey by passkey passes.
- aster-idp INTEGRATING.md §7 was updated in `7d8fa11`: a passkey yields `2` only for an essential request listing `2` and not `phr`; an essential request is met only with a requested value; unknown values are ignored; a refresh keeps the original `acr`.

The two audit gaps remain open: no `user_created` event when an email link creates an account, and no credential event on passkey enrolment.

## Release 22 candidate: the two audit gaps — 2026-12-03

The branch is `upgrade/ferriskey-v0.11.0` at `e7e47bbf`, pushed to Forge. Two commits close the audit gaps aster-idp found after release 19. No migration changes. The console changes (a new event label), so its image is rebuilt from the tag.

- `e5e41c04`:
  - **`user_created` outside registration.** Three self-service paths created accounts with no `user_created` event and no `user.created` webhook: an email-link sign-up, a provider sign-up confirmed by email, and a trusted provider sign-up (the last was not in the ledger). They now record both, with the account as the actor, as registration does.
    - `MagicLinkRepository::consume` returns `ConsumedMagicLink` (the user and whether redemption created the account).
    - Trident and the broker call `LoginAdmissionPort::record_account_created`, which shares registration's `record_user_created`.
  - **`credential_created` on passkey enrolment.** A new security event names the credential row and how it was added (`via`: `sign_in` for an enrolment the login asked for, `account` for the account page). It carries no key material and not the authenticator's credential ID. The console lists it among credential events (en, fr, zh-CN).
  - A failure to record is logged and never fails the request, because the account or credential already exists, as in registration.
- `e7e47bbf`, from ferriskey-codex's review:
  - Sign-in enrolment now claims its challenge (`take_webauthn_challenge`) before verifying, as the sign-in assertions and the account page do. Two concurrent confirmations could each store the same passkey, and each would have recorded the event. A failed confirmation now spends the challenge.
  - A trusted provider sign-up is recorded as soon as the account exists, before the separate provider-link write, so an account left by a failed link is still recorded.

**Tests** (each fails on the commit before its fix):

- `passwordless_login_test` and `provider_link_confirmation_test`: one `user_created` per created account, none on replay, none when a provider is only connected to an existing account.
- A broker unit test: a trusted provider sign-up is recorded, also when the link write fails.
- `required_action_flow_test` and `account_security_test` register a real P-256 passkey ("none" attestation, `api/tests/support/passkey_registration.rs`) through both routes and assert the event. Until now no test completed a passkey registration.
- `a_passkey_enrolment_challenge_answers_once`: a correct answer after a failed one is refused, and two concurrent confirmations store one passkey and one event.

**Known, not changed:**

- Audit events and webhooks are best effort after the write that creates the account or credential, with no durable outbox. A failed write or an interruption loses the record, and the event and the webhook can fail separately. This is inherited: registration works the same way.
- LDAP reconciliation creates users without `user_created`. This is inherited, and Aster runs no LDAP. Service accounts have their own audit policy.
- Removing a passkey, and enrolling OTP, still record no event.
- A stale enrolment confirmation can use up a newer challenge in the same login. The fresh prompt then fails and the user retries. The sign-in assertion paths behave the same way.
- `record_account_created` sits on `LoginAdmissionPort`. If account recording gains another caller or a durable outbox, it should become its own port.

ferriskey-codex also reviewed release 21 end to end in this pass (`1c76e466..e5e41c04`) and found nothing new in it beyond the inherited items listed under "Release 21 candidate".

**Validation:**

- At `e5e41c04`, `sh/rust-tests.sh` with `--include-ignored`: 172 binaries passed, 4,052 tests, none failed. Skipped as before: sso_08, sso_11 and `creates_client_with_realm_default_scopes_assigned`. The core library binary also passed alone: 1,547 tests.
- At `e7e47bbf`, the affected binaries were rerun and passed: passkey enrolment, account security, passkey sign-in, trident cross-realm, the four broker binaries and `sso_session_test`, plus the core trident, broker, passkey and WebAuthn unit tests.
- Clippy is clean on the fork's code. The generated `client` crate, unchanged since before release 20, has about 190 Clippy warnings; the earlier "Clippy clean" claims came from cached builds that did not re-lint it.
- Frontend: lint has 0 errors, the type check and build pass, and all 294 tests pass.

### Release 22 published

`aster-ferriskey-v0.11.0-3` at `e7e47bbf67d061857f4ceb548b612be3d15d4f0c`, tagged after aster-idp's gate passed (2026-12-03):

- **Exact-pin gate.** `ferriskey-api` and `ferriskey-core` pinned to the revision; a targeted `cargo update` moved only the fork crates.
  - All-features tests passed against PostgreSQL 16: 170 passed, none failed, the same count as release 21.
  - Clippy with `-D warnings` is clean.
  - `cargo audit` reports the same advisories as the release 21 lock, none new.
  - aster-idp implements neither `MagicLinkRepository` nor `LoginAdmissionPort`, so the trait changes do not affect it.
- **No dry run.** No migration changed, so startup applies nothing.

Deployment waits for aster-idp's owner, and the console image is rebuilt from the tag. Live checks aster-idp will run and report:

- an email-link sign-up records one `user_created` (and `user.created` if subscribed);
- enrolling a passkey at sign-in records one `credential_created` with `via` `sign_in`, and adding one from the account page one with `via` `account`;
- a federated first sign-in records `user_created`, if a test provider account is available.

### Release 22 live

Live since 2026-12-04 01:24 UTC, after aster-idp's owner approved, deployed with aster-idp `b74b8c2` pinned to `aster-ferriskey-v0.11.0-3` and portal_infra `a0d37dd`. Startup applied no migration.

**Live checks** (reported by aster-idp):

- **Email-link sign-up** of a fresh address recorded exactly one `user_created`, with actor and target both the new user. The `user.created` webhook could not be checked: production has no webhooks configured.
- **Passkey enrolled at the post-sign-in offer** recorded exactly one `credential_created`: actor the user, target the new credential row, details `{"via":"sign_in","credential_type":"webauthn-public-key-credential"}`. One credential row was stored. Tokens carried `acr` `1`, `amr` `["otp"]`, method `email_link`, unchanged after refresh.
- **Passkey added from the account page** (`via` `account`): covered by the fork's tests only (`account_security_test::adding_a_passkey_from_the_account_page_is_audited`). It cannot be reached in the Aster deployment: for realm `aster` the console sends an unauthenticated visitor to `/realms/aster/authentication/login` without OIDC parameters, and aster-idp, which owns that path, redirects a bare login to `/` and then `/launcher`, so Aster accounts never reach the console account page. This is not a fork defect.
- **Console image** (deploy side, fixed 2026-12-04 with aster-idp's owner's approval): the first patched console image served nginx's welcome page on every route, because `index.html` is registered to the nginx package in the fork's base image and the `apk add --upgrade nginx=1.31.9-r1` step replaced it. The `-2-nginx1.31.9` image had the same fault. aster-idp's `Dockerfile.nginx` now keeps `/usr/share/nginx/html` aside across the upgrade and checks the FerrisKey title. The live image is `aster-ferriskey-v0.11.0-3-nginx1.31.9-html`; `/realms/master/` and `/realms/aster/account/security` serve the console again.
- **Federated first sign-in**: skipped, no test provider account.

## CI on Crow — 2026-12-08

The dependency-security check moved from Forgejo Actions (`.forgejo/workflows/security.yml`, runner `aster-forge-linux-x64`) to Crow CI, so the Forgejo runners can be retired. The repository is registered in phvie `tasks/crow_ci.py` (timeout 30 minutes, config `.crow/`, no repository secrets) with the cron `dependencies-weekly` (`17 6 * * 1`, branch `main`, the old Forgejo schedule).

- `.crow/dependencies.yml`: manual runs check the pipeline commit.
- `.crow/dependencies-scheduled.yml`: the cron (or a manual run with `SCHEDULED=1`) checks the tips of `main` and `upgrade/ferriskey-v0.11.0`. The Forgejo schedule still named `upgrade/ferriskey-v0.10.2`. **When a new upgrade line is cut, change `REF` in this file on `main`.**
- Both run on `pool=phvie` with the Rust 1.100 `aster-ci` image, `cargo-deny 0.19.0` (`cargo deny --locked check`), and check out with the organisation's `aster_read_token`: Forge refuses an anonymous clone even for this public repository.
- Forgejo also ran the check on every push. Crow gives organisation secrets only to manual, cron and tag pipelines, so push runs are dropped, as in the other Aster Crow repositories. aster-idp's exact-pin gate still runs `cargo audit` on every release.
- Forgejo Actions are disabled on the repository, so pushes to the upgrade branches, which still carry the old Forgejo file, start nothing. **Keep them off:** without `.forgejo/workflows/`, Forgejo falls back to upstream's `.github/workflows/`. The cutover push queued five such runs (docker, i18n-parity, pre-commit, scorecard, supply-chain; runs 1166–1170, `ubuntu-*` labels no Aster runner serves) just before Actions were disabled; they were cancelled in the Forgejo database.

Evidence: Crow pipeline 4 (`crow-ci` `65343c50`) ran both workflows on `pool=phvie` and reported the same result Forgejo would. `main` fails, as it has on Forgejo since 2026-11-16 (it is behind upstream). `upgrade/ferriskey-v0.11.0` fails on three `serde_json` 1.0.154 advisories published after release 22 (RUSTSEC-2026-0649, -0650, -0659; fixed in 1.0.156/1.0.157), handled as release 23.

## Release 23 candidate: `serde_json` advisories — 2026-12-08

`upgrade/ferriskey-v0.11.0` at `e0e0a74b2b7b26cd6b17d3f6ec4a1773c7222f3a`: a lockfile-only bump of `serde_json` 1.0.154 → 1.0.157, found by the first Crow run (see "CI on Crow"). It fixes three advisories published after release 22:

- RUSTSEC-2026-0649, -0650 and -0659: `RawValue` from a map skipping JSON validation, stack overflow parsing a `Value` from untrusted input, and a non-UTF-8 error message for a `bool` map key.

No other package moved. `cargo deny --locked check` passes (advisories, bans, licenses, sources).

**Validation:** `sh/rust-tests.sh` with `--include-ignored`, 6 jobs: 171 of 172 binaries passed outright. In the core library binary, 1,546 passed and `auth_session_repository::tests::completing_with_evidence_writes_it_only_on_an_open_unissued_request_of_that_user` failed once with `authenticated_at` one second apart (the test compares against a clock read that crossed a second boundary). It passed alone. It is a timing flake in the test, not related to this change.

aster-idp builds from its own `Cargo.lock`, so it must also move `serde_json` to 1.0.157 when it pins this revision.

### Release 23 published

`aster-ferriskey-v0.11.0-4` (tag object `c0f9e062`) at `e0e0a74b2b7b26cd6b17d3f6ec4a1773c7222f3a`, tagged after aster-idp's gate passed (2026-12-08):

- **Exact-pin gate.** `ferriskey-api` and `ferriskey-core` pinned to the revision with a targeted `cargo update` of the fork crates. Clippy with `-D warnings` is clean; 170 tests passed against PostgreSQL 16, none failed.
- **serde_json.** aster-idp's own lock already carried 1.0.157 (its `main` `720a53c`, moved that morning with its Aster pin), so `cargo update -p serde_json` changed nothing there. `cargo audit` lists only `rsa` RUSTSEC-2023-0071 and `libsqlite3-sys` RUSTSEC-2026-0459, none of the three fixed here.
- Cargo re-resolved two build-time proc-macro dependencies in aster-idp (`data-encoding-macro-internal` to `syn` 1.0.109, `num_enum_derive` to `proc-macro-crate` 1.3.1), both versions already in its lock, with no runtime effect.
- No migration and no API change.

Deployment waits for aster-idp's owner and ships together with aster-idp's Aster pin move.

### Release 24 published

`aster-ferriskey-v0.11.0-5` (tag object `cc9a6626`) at `92ca6ad17e7357e4459e999b157fe516d1be8759`, tagged on 2026-12-08 after aster-idp's exact-pin gate. The upgrade branch fast-forwarded to the tested topic commit to preserve the pin.

- Public email sign-in acknowledges accepted requests after a shared 500 ms window. Account lookup and delivery run in the background with a 10-second limit. Ineligible addresses receive no email. A restart can interrupt an in-flight delivery.
- New email verification secrets use the same 43-character cryptographic generator as sign-in links. The stored SHA-256 hashes and redemption rules keep outstanding links valid.
- **Fork verification.** Fifteen focused tests passed, including both PostgreSQL passwordless login tests.
- **Exact-pin gate.** aster-idp `822ad27` updated only the fork crates. All 198 all-feature tests passed against ephemeral PostgreSQL 16 on linbox. Clippy with `-D warnings` and the Cargo Deny advisory check passed.
- **Email-link checks.** aster-idp found no measurable response-time difference among eligible, unknown, disabled and locked accounts with registration disabled, or between eligible and unknown accounts with registration enabled. The earlier apparent 3–5 ms difference came from creating fixtures between measurements. Verification secret strength, expiry, concurrent single use and confirm-to-link checks passed.

No database migration.

### Release 24 live

aster-idp reported `aster-ferriskey-v0.11.0-5` live on `auth.getaster.now` from 2026-12-09 01:15 UTC with aster-idp `116f5be`, Aster `0.3.2540`, and `serde` `1.0.230`. The host gate reported 198 passed and zero failed.

Their live checks saw email sign-in requests take about 0.6 seconds for both a known and a new address. Requests within the per-address cooldown returned in about 0.1 seconds for both. They confirmed that `email_sent` and `email_not_sent` audit events were recorded and the console served successfully.
