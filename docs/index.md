---
title: Overview
description: What Basely compares, what it recommends, and where to start.
---

# Basely

Point Basely at a Dockerfile and it compares each `FROM` with the alternatives: official `-slim` and `-alpine` variants, [Docker Hardened Images](https://dhi.io), [Chainguard](https://images.chainguard.dev) images, and newer releases of the same runtime. Then it recommends the best image that won't break the stage, as a `FROM` line to change.

![The Basely HTML report for a two-stage Python Dockerfile](screenshots/report.png)

## What it compares

- **Vulnerabilities**, by severity, from [OSV](https://osv.dev): the distro's own advisory feed for OS packages, so backported fixes count as fixed, plus the language packages the image ships. Where an image publishes VEX, advisories its vendor rules out are left out.
- **Size**, as the compressed download.
- **Fit with your Dockerfile:** a stage with `RUN apt-get` needs a shell and apt, so a distroless or Alpine image would break it. Basely also checks glibc versus musl, the runtime version, the user, platforms and image age.

## What it never does

Basely never pulls an image. It reads manifests and package databases straight from the registry, using your existing `docker login`, and streams layers without writing them to disk.

## Where to start

- New to Basely: [Getting started](getting-started.md).
- How the recommendation is chosen: [How Basely decides](reference/how-it-decides.md).
- Which images it knows: [Images and sources](reference/images.md).
- On every pull request: [GitHub Action](guides/github-action.md).

Basely has no runtime dependencies and needs Python 3.10 or later, or 3.14 to read the zstd-compressed layers Docker Hardened Images use.
