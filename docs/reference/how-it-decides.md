---
title: How Basely decides
description: Stage roles, verdicts, ranking, what's counted and what's left out.
---

# How Basely decides

## Stage roles

The final stage, when it has no `RUN` steps, has the **runtime** role: it's the image you ship, and there having no shell and no package manager is a strength. Every other stage has the **build** role: it needs a shell, and the package manager its `RUN` steps use. Exec-form `RUN ["bin", …]` doesn't count as needing a shell.

Basely suggests `-dev` variants for build stages and minimal variants for runtime ones. When it recommends a hardened or Chainguard final image, it reminds you to pair it with the same vendor's `-dev` image in the build stage, so copied files land in the same paths with the same runtime.

Stages built `FROM` an earlier stage, and `FROM scratch`, are skipped. `ARG`s declared before the first `FROM` are substituted, so `FROM python:${PY}` is read as the image it resolves to.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `drop-in` | nothing in the stage should break |
| `minor changes` | works, but something differs: musl instead of glibc, a newer runtime, a non-root user, a missing platform, an old build |
| `needs changes` | would break the stage: no shell under `RUN`, or a different package manager |
| `unavailable` | couldn't be read: not found, or needs a login |

## Ranking

Candidates are ranked by severity-weighted advisories, then size:

| Severity | Weight |
| --- | --- |
| critical | 10 |
| high | 5 |
| medium | 2 |
| low and unscored | 1 |

The **recommendation** is the best `drop-in`, or failing that the best with `minor changes`, and only if it beats the current image. A candidate that breaks the stage is never the recommendation.

A candidate that needs more work is offered as **worth the changes** when it at least halves the risk of the recommendation.

## What's counted

- **OS packages** from the image's package database (dpkg, including distroless's `status.d`, and apk), looked up in OSV under the distro's own ecosystem: Debian, Ubuntu, Alpine, Wolfi and Chainguard. Backported fixes therefore count as fixed.
- **Language packages:** Python `site-packages` (dist-info and egg-info), `node_modules`, the build info embedded in Go binaries (modules and the Go standard library), `pom.properties` in JARs (nested Spring Boot and WAR JARs too) and RubyGems specifications. Anything the distro's package manager installed is skipped, because its advisories already cover it. `--os-only` turns this off.

Each advisory is **fixable** (a fixed version exists that the image doesn't have), **unfixed**, or **under investigation**.

## What's left out

- Advisories the distro marks as unimportant (Debian) or negligible (Ubuntu), and Chainguard's false positives.
- Kernel advisories: a container runs on the host's kernel, whatever headers the image carries.
- Advisories ruled out by [VEX](../guides/vex.md).

These are counted as `ignored` and `vexSuppressed` in the JSON, so nothing disappears silently.

## Severity

From the CVSS 3.x vector when there is one, then CVSS 4.0 (scored with a port of FIRST's reference calculator), then the distro's or GitHub's own label, then the upstream CVE record.
