---
title: Images and sources
description: The image families Basely knows, and the candidates each source suggests.
---

# Images and sources

## Families

Basely suggests alternatives for these base images. `{v}` is the current runtime version, to the family's precision: `3.12` for Python, `22` for Node.js.

| Family | Recognised images |
| --- | --- |
| Python | `python`, `python3` |
| Node.js | `node`, `nodejs` |
| Go | `golang`, `go` |
| Java | `eclipse-temurin`, `temurin`, `openjdk`, `amazoncorretto`, `jre`, `jdk` |
| Debian | `debian`, `debian-base` |
| Ubuntu | `ubuntu` |
| Alpine | `alpine`, `alpine-base` |

For any other image, Basely still scans the current image and compares it with the images you add with `--with`, but has no suggestions of its own.

## Sources

`--only` picks which sources to suggest from. All four are on by default.

| Source | Suggests |
| --- | --- |
| `official` | Docker Official Images: `-slim`, `-alpine` and, for build stages, the full image |
| `hardened` | Docker Hardened Images on `dhi.io` (needs `docker login dhi.io`) |
| `chainguard` | Chainguard's free images on `cgr.dev` (`latest` and `latest-dev` only) |
| `upgrade` | the newest release of the same runtime, for example Python 3.12 → 3.14 |

## Candidates by family

Runtime stages get the minimal images; build stages get images with a shell and package manager.

### official

| Family | Runtime stage | Build stage |
| --- | --- | --- |
| Python | `python:{v}-slim`, `python:{v}-alpine` | the same, and `python:{v}` |
| Node.js | `node:{v}-slim`, `node:{v}-alpine` | the same, and `node:{v}` |
| Go | `golang:{v}`, `golang:{v}-alpine` | the same |
| Java | `eclipse-temurin:{v}-jre`, `-jre-alpine` | `eclipse-temurin:{v}-jdk`, `-jdk-alpine` |
| Debian | `debian:{v}-slim` | the same, and `debian:{v}` |
| Ubuntu | `ubuntu:{v}`, `debian:stable-slim` | the same |
| Alpine | `alpine:{v}` | the same |

### hardened

All on `dhi.io`; build stages get the `-dev` variant of each.

| Family | Runtime stage |
| --- | --- |
| Python | `python:{v}`, `python:{v}-alpine` |
| Node.js | `node:{v}`, `node:{v}-alpine` |
| Go | `golang:{v}`, `golang:{v}-alpine` |
| Java | `eclipse-temurin:{v}`, `eclipse-temurin:{v}-alpine` |
| Debian | `debian-base:{codename}`, e.g. `trixie` |
| Ubuntu | `debian-base:trixie` |
| Alpine | `alpine-base:{v}` |

### chainguard

All under `cgr.dev/chainguard/`.

| Family | Runtime stage | Build stage |
| --- | --- | --- |
| Python | `python:latest` | `python:latest-dev` |
| Node.js | `node:latest` | `node:latest-dev` |
| Go | `go:latest` | `go:latest-dev` |
| Java | `jre:latest` | `jdk:latest-dev` |
| Debian, Ubuntu | `glibc-dynamic:latest` | `wolfi-base:latest` |
| Alpine | `wolfi-base:latest` | `wolfi-base:latest` |

## Newer runtimes

The `upgrade` source suggests the newest release of the same runtime: the newest minor version for Python and Go, the newest even-numbered (LTS) major for Node.js, and the newest LTS for Java. OS bases (Debian, Ubuntu and Alpine) get no upgrade suggestion.
