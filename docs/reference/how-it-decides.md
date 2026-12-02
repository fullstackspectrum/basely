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

The **recommendation** prefers hardened images: Docker Hardened Images, Chainguard and distroless, plus any image you add with `--with`. Among the candidates that won't break the stage and beat the current image, Basely takes the best from the most preferred group: `drop-in` before `minor changes`, then lower risk, then smaller size. A less preferred image (an official one, say) takes over only when it's **clearly safer**: fewer critical and high advisories, and at most three quarters of the risk. It must be clearly safer than the safest preferred image too; if it isn't, that safest preferred image is recommended, even if it needs minor changes. A hardened image that moves the runtime to another version (Chainguard's `latest` Python for a 3.12 stage) loses its preference and ranks below official images, so it's recommended only when it's clearly safer than them. A candidate that breaks the stage is never the recommendation.

`--prefer` sets the groups:

| `--prefer` | Most preferred first |
| --- | --- |
| `auto` (default) | any hardened image; then official images and newer runtimes |
| `dhi`, `chainguard`, `distroless` | that vendor; then the other hardened images; then the rest |
| `none` | no groups: the best `drop-in`, or failing that the best with `minor changes` |

When the vendor you prefer has nothing to offer for a stage, Basely says so under the headline: it may have no image for that family (distroless has no nginx), `--only` may leave it out, or its images may not be readable (a missing `docker login dhi.io`). The pick then comes from the other hardened images. When the vendor's images were checked but lost on fit or safety, the table shows why.

A candidate that needs more work is offered as **worth the changes** when it at least halves the risk of the recommendation. When the recommendation isn't a hardened image because the hardened ones would break the stage, the best of those that beats the current image is offered instead.

### Images Basely can't fully check

Some images have no package database Basely can read: `busybox` ships none, and Oracle Linux (the `mysql` image) and Photon OS use rpm. Their counts would only show what Basely couldn't see, so:

- An image with nothing checked shows `–` in the table. One whose language packages were checked but not its OS packages shows its counts as a floor, such as `12+`.
- Neither is ever recommended.
- When the **current** image had nothing checked, there's nothing to beat, so Basely recommends the best fully checked candidate, ranked as above. When only its OS packages went unchecked, its counts are a floor: a candidate must beat even those to be recommended.

## What's counted

- **OS packages** from the image's package database (dpkg, including distroless's `status.d`, and apk), looked up in OSV under the distro's own ecosystem: Debian, Ubuntu, Alpine, Wolfi and Chainguard. Docker Hardened Images that identify as `dhi` are looked up under the distro they're built from. Backported fixes therefore count as fixed.
- **Language packages:** Python `site-packages` (dist-info and egg-info), `node_modules`, the build info embedded in Go binaries (modules and the Go standard library), `pom.properties` in JARs (nested Spring Boot and WAR JARs too) and RubyGems specifications. Anything the distro's package manager installed is skipped, because its advisories already cover it. `--os-only` turns this off.

Each advisory is **fixable** (a fixed version exists that the image doesn't have), **unfixed**, or **under investigation**.

## What's left out

- Advisories the distro marks as unimportant (Debian) or negligible (Ubuntu), and Chainguard's false positives.
- Kernel advisories: a container runs on the host's kernel, whatever headers the image carries.
- Advisories ruled out by [VEX](../guides/vex.md).

These are counted as `ignored` and `vexSuppressed` in the JSON, so nothing disappears silently.

## Severity

From the CVSS 3.x vector when there is one, then CVSS 4.0 (scored with a port of FIRST's reference calculator), then the distro's or GitHub's own label, then the upstream CVE record.
