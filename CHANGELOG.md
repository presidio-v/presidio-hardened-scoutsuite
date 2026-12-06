# Changelog

Notable changes to presidio-hardened-scoutsuite. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Earlier releases are summarised in
the roadmap tables in `README.md` and `PRESIDIO-REQ.md`.

## [Unreleased]

### Fixed

- **Waived findings no longer produce signed "clean" evidence (#120).** With
  `--waivers` and `--evidence-out`, the evidence envelope was built from the
  post-waiver report, so a rule that flagged but was waived counted as clean and its
  T5/O5 claim was signed with no waiver marker. Evidence is now built from the
  findings before waivers; waivers still apply to the gate, SARIF and ASFF.
  Envelopes emitted with `--waivers` by 0.28.0 to 0.31.0 may hold such claims;
  re-emit them.

## [0.31.0] - 2026-11-20

Breaking: the `[scoutsuite]` extra is gone, so no PyPI install path pulls stock
ScoutSuite and its vulnerable provider SDKs. Install ScoutSuite 5.14.0 yourself or
the audited AWS-only runtime from `requirements.lock`. The exception register moves
to the shared PRESIDIO format. Wrapper release (PyPI); the image is rebuilt from the
unchanged lock.

### Removed

- **The `[scoutsuite]` extra.** It installed stock ScoutSuite 5.14.0 with its full provider
  tree, including azure-identity 1.5.0 (CVE-2024-35255) and protobuf 3.20.3 (CVE-2025-4565,
  CVE-2026-0994), which ScoutSuite pins. The pin moved to the `scoutsuite` dependency group,
  which is not published, so no PyPI install path pulls that tree. Install ScoutSuite
  yourself (`pip install 'ScoutSuite==5.14.0'`) or the audited AWS-only runtime
  (`pip install --no-deps --require-hashes -r requirements.lock`). The run-time integrity
  gate now takes the pinned version from `PINNED_SCOUTSUITE_VERSION`, which the coherence
  gate keeps equal to the group and the lock.

### Changed

- `requirements.lock.audit-exceptions` became `audit-exceptions.txt` with the shared PRESIDIO
  register format (scope, pinned version and a SECURITY.md reason per entry, plus
  `@artefact requirements.lock`). CI, the release gate and the PRESIDIO nightly scan read it.

### Fixed

- The SBOM workflow installs `requirements.lock` with `--no-deps`, like the
  image, CI and the release gate. Since the AWS-only lock (ADR-0002) it failed
  on every push to `main`: pip tried to resolve ScoutSuite's non-AWS
  dependencies, which the lock leaves out, under `--require-hashes`.

## [0.30.1] - 2026-10-25

Security patch: a trust-store fix (GHSA-35xw-588h-qfwh, low), the `sqlite`
result format closed, and an AWS-only runtime (ADR-0002) that clears the
runtime-track advisories. `presidio-scout` now refuses `azure`, `gcp`, `aliyun`
and `oci`. Wrapper release (PyPI); the container image stays on its separate
runtime track.

### Security

- Trust store: a `public_key` entry without `alg` defaulted to `hmac-sha256` and
  used the public key as the HMAC secret, so anyone holding the published public
  key could forge evidence that `verify` accepted. `public_key` is now Ed25519
  material only: without `alg` it means Ed25519, and under `hmac-sha256` it is
  rejected. HMAC secrets come only from `key`. Found by the presidio-evidence
  pre-publication audit, which fixed the same code there.
- Container image: `setuptools` 84.0.0 → 84.2.1 in `requirements.lock`
  (GHSA-xmj3-9gf7-h52w). It is pulled in by ScoutSuite through `zc-lockfile`;
  only that pin changed.
- Container image: `certifi` 2026.7.22 → 2026.10.19 in `requirements.lock`. The new
  bundle drops emSign ECC Root CA - G3, the root behind the eight eMudhra
  intermediates whose private keys were trivially recoverable (Mozilla bug
  2083449). The scanner's cloud API clients trust certifi and do not check
  revocation, so browser-side blocks did not cover them.
- `--result-format` now accepts only `json`. ScoutSuite's `sqlite` format opens
  its results with `sqlitedict`, which unpickles the database (CVE-2024-35515 /
  PYSEC-2026-1939, no fixed release). With `--serve` already off the
  allowlist, that path is now unreachable through the wrapper. The advisory is
  an accepted exception that expires on 2027-04-22.
- New blocking `lock-audit` CI job runs `pip-audit -r requirements.lock` on every
  pull request and push to `main`, not only on release tags. It ignores exactly
  the IDs in `requirements.lock.audit-exceptions`; the release gate ignores only
  the accepted exceptions.
- **AWS-only runtime** ([ADR-0002](docs/adr/0002-aws-only-runtime.md)).
  `requirements.lock` is now generated with `uv pip compile --override
  requirements-aws.overrides`, which drops the Azure, GCP, Aliyun, OCI,
  Kubernetes and DigitalOcean SDKs: 132 → 37 pinned packages. That removes
  azure-identity 1.5.0 (PYSEC-2026-1209) and protobuf 3.20.3
  (PYSEC-2026-1805/1806), the two runtime-track blockers, so the image release
  gate passes with only the accepted sqlitedict exception. The lock is installed
  with `--no-deps`, and the new `scripts/runtime_smoke.py` runs in CI
  (`runtime-smoke`), in the release gate and in the image build.

### Changed

- **Breaking for `--result-format sqlite` users:** the wrapper rejects it with
  exit code 2. Use the default `json`.
- **Breaking: `presidio-scout` runs AWS only.** `azure`, `gcp`, `aliyun` and
  `oci` (on the command line, in `.presidio-scout.toml`, or as
  `presidio-scout-orchestrate` targets) are refused with exit code 2 and the
  reason. The bundled runtime no longer contains their SDKs; audit those clouds
  with upstream ScoutSuite. Offline report tools still accept reports from any
  provider.
- The release `verify-rulesets` gate installs the runtime from the hash-pinned
  lock (as the image does) instead of resolving the `[scoutsuite]` extra.

## [0.30.0] - 2026-10-18

### Fixed

- Evidence signatures now conform to the family evidence contract: each
  `evidence-ref@2` ref is signed over the canonical JSON of
  `{"content_hash", "signer"}` only, the message ikigov-assess and the family
  verifier check. Refs emitted by v0.29.x and earlier were signed over every
  field except `signature` and never verified outside this repo (#79).
- The canonical JSON encoder rejects floats (and so NaN/Infinity) anywhere in a
  payload and encodes with `allow_nan=False`, matching the contract's strict
  profile.
- Conformance tests now run against vendored copies of the family evidence
  contract test vectors (`tests/vectors/`) instead of a self-generated vector,
  and the interop envelope in `tests/interop/` is regenerated with the contract
  message and checked by an independent re-implementation of the family
  verifier.

### Added

- `presidio-scout-evidence resign` re-signs legacy refs over the contract
  message. It re-signs only refs that already verify against the trust store,
  checks every new signature against the signer's trust entry, and never prints
  or logs key material.
- `verify_ref_detailed()` returns a `VerifyResult` with `ok` and
  `legacy_signature`; `verify_ref()` keeps returning a bool.

### Deprecated

- Acceptance of legacy (pre-0.30.0) full-document signatures. `verify` tries the
  contract message first and falls back to the legacy message; a legacy match
  succeeds with `legacy_signature=True`, is marked `[legacy signature]` and logs
  a WARNING. Support will be removed in v0.32.0 or 90 days after the v0.30.0
  release, whichever is later. Run `presidio-scout-evidence resign` before then.
