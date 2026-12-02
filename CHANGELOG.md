# Changelog

## Unreleased

- When the `--prefer` vendor has nothing to offer for a stage (no image for that family, left out by `--only`, or none readable), a note under the headline says so, instead of the pick from another vendor looking like the flag was ignored. JSON gains a stage-level `notes` list.

## 1.1.0 (2026-12-02)

- Recommendations prefer hardened images: Docker Hardened Images, Chainguard, distroless and your `--with` images. An official image wins only when it's clearly safer than every hardened image that fits: fewer critical and high advisories, and at most three quarters of the risk. A hardened image that would change the runtime version loses its preference. When the hardened images would break the stage, the best of them is offered as worth the changes.
- `--prefer auto|dhi|chainguard|distroless|none` picks a vendor to favour, or `none` for the previous risk-only ranking. Also a `prefer` input on the GitHub Action.
- New source `distroless` (Google's `gcr.io/distroless` images, `nonroot` tags, runtime stages). `--only` accepts `dhi` for `hardened`.
- New families: Ruby, PHP (keeping the `fpm`, `apache` and `zts` variants), Rust, ASP.NET Core, .NET, nginx, httpd, Caddy, Redis, PostgreSQL, MySQL, MariaDB, MongoDB, BusyBox, and the static and glibc minimal bases. Runtime versions are read from package names too, so Chainguard's `latest` images show which version they'd move you to.
- Images Basely can't fully check are never recommended. A current image with no package database (such as `busybox`) now gets the best checked candidate instead of no advice, though that doesn't trip `--fail-on better`. When Basely only partly read it (an rpm distro like `mysql`'s Oracle Linux, or zstd layers on Python < 3.14), its counts show as a floor such as `12+`, and a candidate must beat them. JSON gains `partial`, and `risk` is `null` for such images.
- Fixed: newer Docker Hardened Images that identify as `ID=dhi` had their OS packages skipped. They're now looked up under the Debian or Alpine release they're built from.

## 1.0.0 (2026-11-17)

First release. Basely follows semantic versioning: the CLI flags, the `--fail-on` categories, the exit codes, the JSON output and the GitHub Action inputs and outputs only change in a backwards-incompatible way in a new major version.

- `basely advise [DOCKERFILE]` compares each stage's base image with official `-slim`/`-alpine` variants, Docker Hardened Images, Chainguard images and the newest release of the same runtime, for Python, Node.js, Go, Java, Debian, Ubuntu and Alpine.
- `basely advise --image REF` and `basely compare IMAGE...` work without a Dockerfile.
- Reads manifests and package databases (dpkg, distroless `status.d`, apk) straight from the registry, using `docker login` credentials. No image is pulled.
- Looks up every package in OSV under its distro's ecosystem, and classifies each advisory as fixable, unfixed or under investigation. Distro-ignored, Chainguard false-positive and kernel advisories are left out.
- Language packages: Python, npm, Go (modules and the standard library, from binaries' build info), Maven JARs including nested ones, and RubyGems. Packages the distro installed are skipped so nothing is counted twice. `--os-only` turns this off.
- VEX: applies the OpenVEX attestations images publish through the OCI referrers API (Docker Hardened Images do), and your own documents with `--vex`. `--no-vex` ignores images' VEX.
- Severity from CVSS 3.x, then CVSS 4.0 (a port of FIRST's reference calculator, checked against GitHub's scores), then the distro's or GitHub's label.
- Checks each candidate's fit with its stage: shell and package manager for `RUN` steps, glibc versus musl, runtime version, user, platforms and age.
- Output: terminal, Markdown for PR comments, JSON with every advisory, and a self-contained offline HTML report.
- `--fail-on fixable,critical,better,root` for CI, and a composite GitHub Action.
