# Changelog

All notable changes to `cboxdk/laravel-risk` are documented here. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning:
[SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Opt-in `VpnDetectionSignal`: scores requests through a VPN or a proxy, on your own
  key (cached, short-timeout, fail-open).

## [1.1.1]

### Fixed

- CI: the SBOM freshness gate compared exact resolved versions against a committed
  `sbom.json`. Because this is a library, `composer.lock` is intentionally not
  committed and CI resolves fresh, so any upstream patch release broke the build on
  commits that changed nothing — an unwinnable gate. It now compares the dependency
  **set** on release tags (still catching a dependency added or removed without
  regenerating the SBOM) and reports version drift as a notice on other builds. The
  uploaded artifact remains the authoritative record of what a build resolved.
- `bin/generate-sbom.php` identified itself as `laravel-id-sbom` and derived the BOM
  serial number from a `cboxdk/laravel-id` namespace, both carried over when the
  script was copied from that package. Both now derive from `composer.json`.
- Refreshed `sbom.json` against current dependencies: identical package set, 21
  version bumps, including `guzzlehttp/guzzle` 7.14.0 → 7.15.2, which clears six
  advisories the previous SBOM recorded as present.
- Repaired two documentation paths left stale by the 1.0.2 docs restructure
  (`docs/security.md` → `docs/security/`).

## [1.1.0]

### Added

- `SignalRegistry` — a package hook for contributing signals, so other packages can
  register `Signal` implementations into the pipeline without the host editing
  config.

## [1.0.2]

### Changed

- Documentation restructured into the topic-folder layout, with `_index.md` section
  landings so the docs site grades the package `complete`.
- Added a `dev-main` branch alias for monorepo path-repository consumers.

### Fixed

- `SECURITY.md` no longer advertises a security contact address or response
  commitments that were not backed by a real mailbox or process.
- Installation docs corrected from "Laravel 12" to "Laravel 12 or 13".

## [1.0.1]

### Fixed

- Dependency constraints supported Laravel 12 only; widened to Laravel 12 and 13 so
  the package installs on current applications.

## [1.0.0]

Initial release.

### Added

- Explainable weighted-additive scoring pipeline: `RiskContext` → `Signal`s →
  `WeightedScorer` → `Outcome` (allow / flag / challenge / step-up / reject), with
  a full per-signal reasons breakdown on every assessment.
- Free-core signals (no paid API, clean licenses): `HoneypotSignal` (field +
  submit timing), `UserAgentSignal` (automated clients, missing headers),
  `DisposableEmailSignal` (bundled list), `MxRecordSignal` (undeliverable email),
  `VelocitySignal` (per-IP request rate, HMAC-stored), `IpReputationSignal`
  (stamparm/ipsum, banded by list count), and `TorExitSignal`.
- Opt-in `StopForumSpamSignal` (cached, short-timeout, fail-open; CC BY-NC data).
- `risk:refresh-ipsum` and `risk:refresh-tor` commands to cache the feeds for O(1)
  per-request lookups.
- Configurable per-signal bands (ipsum levels/points, honeypot timing, velocity
  window/threshold) in addition to the weights and outcome thresholds.
- `risk:<action>` middleware and a `RiskAssessed` event as the primary extension
  hook; `Risk` facade for manual scoring.
- Contract-based providers (`IpReputation`, `DisposableDomains`) and cache so hosts
  bring their own data/stores; custom `Signal`s add to the pipeline via config.
- Config-driven weights, thresholds, allowlists, and per-signal enablement.
- Monitor mode by default — scores without acting, so thresholds are calibrated
  before enforcement.

### Security & privacy

- Explainable by design (GDPR Art. 22), monitor-first, friction over hard reject,
  and documented data-minimization/retention guidance. See `docs/security/`.
- Fails open: a throwing signal is skipped, never blocking a request on its own;
  allowlists always win.

[1.1.1]: https://github.com/cboxdk/laravel-risk/releases/tag/v1.1.1
[1.1.0]: https://github.com/cboxdk/laravel-risk/releases/tag/v1.1.0
[1.0.2]: https://github.com/cboxdk/laravel-risk/releases/tag/v1.0.2
[1.0.1]: https://github.com/cboxdk/laravel-risk/releases/tag/v1.0.1
[1.0.0]: https://github.com/cboxdk/laravel-risk/releases/tag/v1.0.0
