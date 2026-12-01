# `suture`

`suture` is a single-binary, zero-CGo Go CLI that brings `dnf updateinfo` and `dnf upgrade --security/--cve/--advisory` workflows to APT-based Linux hosts (Debian, Ubuntu, and APT derivatives).

Instead of replacing `apt` or relying on fragile `-security` origin filters, `suture` maps installed `.deb` binaries to their originating source packages, evaluates them against authoritative upstream security feeds using native `dpkg` version comparison math, previews the exact APT dependency blast radius, and delegates installation to `apt-get`.

## Features

- **Native Debian & Ubuntu Feeds (Tier 1):** Evaluates Debian Security Tracker JSON (preserving `no-dsa` / `postponed` triage states and enriching CVEs with official `DSA-*` / `DLA-*` advisory IDs) and Canonical Ubuntu OSV feeds (supporting `.zip`, `.tar.xz`, `.tar.gz`, and JSON mirrors, OSV `1.9.2` Ubuntu priorities, `CVE` ↔ `USN` resolution, edition-track isolation for FIPS/realtime, and Ubuntu Pro `esm-infra`/`esm-apps` pocket awareness).
- **APT Derivative Support (Tier 2):** Resolves upstream bases for derivatives (e.g., Proxmox VE, Linux Mint, Pop!_OS, Raspberry Pi OS) via `/etc/os-release` and explicitly marks third-party or custom derivative packages as `untracked`.
- **Explicit Security Posture:** Classifies every finding as `fixable`, `blocked` (`apt-hold`, `apt-pin`, `phased-update`, `requires-ubuntu-pro`, `candidate-below-fix`, `reboot-required`), `unfixed`, or `untracked`. Distinguishes the running kernel (`uname -r`) from co-installed kernel images already patched on disk.
- **Minimum-Change Planning & Safe Apply:** Resolves the **minimum installable version** satisfying selected security fixes (binding exact `pkg:arch=version` targets unless `--latest` is set), simulates with `apt-get -s --no-install-recommends`, separates **Direct Security Targets** from **Required Dependencies** and **Skipped/Blocked** items, and enforces pre-apply drift detection, `--no-remove`, and post-apply `dpkg` verification.
- **Automation-Ready:** Strict `--json` output on `stdout` (warnings/logs go to `stderr`) and predictable exit codes (`0`, `1`, `100`).

## Installation

### From GitHub Releases

Download the static Linux binary for your architecture (`amd64` or `arm64`) from [Releases](https://github.com/git-johnson/suture/releases):

```bash
curl -fLO https://github.com/git-johnson/suture/releases/latest/download/suture-linux-amd64
chmod +x suture-linux-amd64
sudo mv suture-linux-amd64 /usr/local/bin/suture
suture --version
```

### From Source (Go 1.26+)

```bash
CGO_ENABLED=0 go install github.com/git-johnson/suture/cmd/suture@latest
```

Or build locally from a checkout:

```bash
make build        # native binary -> dist/suture
make release      # static linux/amd64 and linux/arm64 -> dist/
```

## Usage

### 1. Refresh APT metadata and upstream security feed

```bash
sudo suture sync
```

Skip `apt-get update` or force bypassing HTTP `ETag`/`If-Modified-Since`:

```bash
sudo suture sync --no-apt-update --force
```

### 2. Inspect host security posture

```bash
suture status
suture status --json
```

### 3. List findings by state, severity, CVE, or advisory

```bash
# Default: show fixable security updates
suture list

# Show blocked advisories (held, pinned, phased, reboot-required, or Ubuntu Pro/ESM-gated)
suture list --blocked

# Show everything (fixable, blocked, unfixed, untracked) at severity >= high
suture list --all --severity high

# Filter by CVE or USN
suture list --all --cve CVE-2026-39113
suture list --all --advisory USN-8775-1 --json
```

### 4. Inspect a single CVE, DSA, or USN

```bash
suture info CVE-2026-39113
suture info USN-8775-1 --json
```

### 5. Preview and apply targeted security upgrades

```bash
# Preview blast radius (direct vs transitive packages) without modifying the host
suture upgrade --dry-run
suture upgrade --severity high --dry-run --json

# Interactive upgrade for specific CVE(s) or advisory (minimum fixed version by default)
sudo suture upgrade --cve CVE-2026-39113
sudo suture upgrade --advisory USN-8775-1

# Non-interactive upgrade for Ansible / CI / systemd timers
sudo suture upgrade --severity critical -y --json

# Opt in to latest APT candidate instead of minimum fixed version
sudo suture upgrade --cve CVE-2026-39113 --latest -y

# Explicitly authorize applying a plan if the APT solver proposes package removals
sudo suture upgrade --severity high --allow-removals -y
```

## Safety Model

- **Minimum-change version pinning:** By default (`version_policy: "minimum"`), `suture` selects the lowest installable non-phased version satisfying all targeted fixes (e.g., a `noble-security` build instead of a newer `noble-updates` build) and binds **both** direct targets and reviewed transitive dependencies to exact `name(:arch)=version` specs.
- **Confirmation-time drift detection:** In interactive mode, after `[y/N]` confirmation, `suture` re-evaluates the host and re-simulates the plan before mutating anything. If repository indexes, holds, or resolved dependency versions changed while the prompt was open, `suture` aborts with exit `1` and makes zero `dpkg` changes.
- **No unexpected removals or recommends:** `--no-install-recommends` is passed to both simulation and apply, and `--no-remove` is enforced at the `apt-get` execution layer unless `--allow-removals` is explicitly set.
- **Post-apply verification:** After `apt-get install` completes, `suture` re-reads `dpkg-query` and rescans targeted advisories to confirm the installed versions match the reviewed plan (`"verified": true` in `--json`).

## Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success; no fixable security updates remain (or upgrade completed and verified cleanly). |
| `1` | Runtime/operational error (invalid flags, network failure, unsupported OS, drift/removal refusal, or APT failure). |
| `100` | Fixable security updates are available (`suture status`, `suture list`, and `suture upgrade --dry-run`). |

## Configuration (`/etc/suture/config.yaml`)

All keys can also be overridden with `SUTURE_*` environment variables (e.g., `SUTURE_CACHE_DIR`, `SUTURE_CACHE_TTL`, `SUTURE_MIRRORS_DEBIAN`, `SUTURE_MIRRORS_UBUNTU`).

```yaml
cache_dir: /var/cache/suture
cache_ttl: 24h
default_severity: low
mirrors:
  debian: ""          # Optional override for https://security-tracker.debian.org/tracker/data/json
  debian_dsa: ""      # Optional override for Debian DSA/list (enabled by default with upstream debian feed)
  debian_dla: ""      # Optional override for Debian DLA/list (enabled by default with upstream debian feed)
  ubuntu: ""          # Optional override for Canonical Ubuntu OSV archive (zip/tar.xz/tar.gz/json)
trusted_origins: []   # Optional additional APT repository origins treated as official
```

## Known Limitations & v1 Non-Goals

- **Third-party repositories are reported as `untracked`:** Packages from Docker, PGDG, Kubernetes, PPAs, or custom derivative repos are surfaced explicitly rather than guessed against Debian/Ubuntu feeds.
- **Corporate/internal APT mirrors:** Hosts using private APT mirrors (e.g., Artifactory, Nexus, `apt-cacher-ng`) should add their mirror hostname to `trusted_origins` in `/etc/suture/config.yaml`.
- **Debian vendor severity (`unknown`):** Debian's Security Team intentionally leaves `urgency` as `not yet assigned` on most modern CVEs, triaging instead via DSAs (`bookworm-security`) vs. `no-dsa`/`postponed`. `suture` keeps those severities honestly as `unknown` rather than inventing NVD CVSS ratings, and emits a `stderr` warning (plus `excluded_unknown_severity` in `--json`) whenever `--severity` filters out `unknown`-severity findings.
- **No process/library restart scanning (`needrestart`):** Post-patch audit reports `/var/run/reboot-required` and `/var/run/reboot-required.pkgs`, plus booted-kernel (`uname -r`) vs. installed kernel image tracking.
- **Stateless local CLI:** No daemon, central server, or CGo/`libapt-pkg` dependency.

## Development & Testing

```bash
# Run static analysis and offline unit tests with race detection
make vet
make test

# Build static zero-CGo binaries for linux/amd64 and linux/arm64
make release

# Run Debian 12 and Ubuntu 24.04 Docker container integration tests
make test-integration
```

## License

[MIT](LICENSE)
