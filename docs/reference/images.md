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
| Ruby | `ruby` |
| PHP | `php` (the `-fpm`, `-apache` and `-zts` variants keep their variant) |
| Rust | `rust` |
| ASP.NET Core | `mcr.microsoft.com/dotnet/aspnet`, `aspnetcore`, `aspnet-runtime` |
| .NET | `mcr.microsoft.com/dotnet/runtime`, `dotnet`, `dotnet-runtime` |
| .NET SDK | `mcr.microsoft.com/dotnet/sdk`, `dotnet-sdk` |
| nginx | `nginx`, `nginx-unprivileged` |
| Apache httpd | `httpd` |
| Caddy | `caddy` |
| Redis | `redis` |
| PostgreSQL | `postgres`, `postgresql` |
| MySQL | `mysql` |
| MariaDB | `mariadb` |
| MongoDB | `mongo`, `mongodb` |
| Debian | `debian`, `debian-base` |
| Ubuntu | `ubuntu` |
| Alpine | `alpine`, `alpine-base` |
| BusyBox | `busybox` |
| static | `cgr.dev/chainguard/static`, distroless `static-debianNN` |
| glibc | `cgr.dev/chainguard/glibc-dynamic`, distroless `base-debianNN` and `cc-debianNN` |

For any other image, Basely still scans the current image and compares it with the images you add with `--with`, but has no suggestions of its own.

## Sources

`--only` picks which sources to suggest from. All five are on by default.

| Source | Suggests |
| --- | --- |
| `official` | Docker Official Images: `-slim`, `-alpine` and, for build stages, the full image |
| `hardened` (or `dhi`) | Docker Hardened Images on `dhi.io` (needs `docker login dhi.io`) |
| `chainguard` | Chainguard's free images on `cgr.dev` (`latest` and `latest-dev` only) |
| `distroless` | Google's distroless images on `gcr.io/distroless` (`nonroot` tags; runtime stages only) |
| `upgrade` | the newest release of the same runtime, for example Python 3.12 → 3.14 |

`hardened`, `chainguard` and `distroless` are the hardened sources, which the recommendation prefers. `--prefer` picks one of them to favour; see [How Basely decides](how-it-decides.md#ranking).

Some hardened images aren't suggested because Basely can't check them: Ubuntu's chiselled images record their packages in a chisel manifest, Bitnami Secure Images use Photon OS's rpm database, and Minimus needs an account. Compare them with `--with` if you use them; Basely marks their counts as incomplete.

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
| Ruby | `ruby:{v}-slim`, `ruby:{v}-alpine` | the same, and `ruby:{v}` |
| PHP | `php:{v}-{variant}`, `php:{v}-{variant}-alpine` (`cli` by default) | the same |
| Rust | `rust:{v}-slim` | `rust:{v}-slim`, `rust:{v}-alpine`, `rust:{v}` |
| ASP.NET Core, .NET | `mcr.microsoft.com/dotnet/aspnet:{v}` or `runtime:{v}`, and `-alpine` | the same |
| .NET SDK | `mcr.microsoft.com/dotnet/sdk:{v}`, and `-alpine` | the same |
| nginx | `nginx:{v}`, `nginx:{v}-alpine-slim` | `nginx:{v}`, `nginx:{v}-alpine` |
| httpd, Caddy, Redis, PostgreSQL | `{name}:{v}`, `{name}:{v}-alpine` | the same |
| MySQL, MariaDB, MongoDB | `{name}:{v}` | the same |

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
| Ruby | `ruby:{v}`, `ruby:{v}-alpine` |
| PHP | `php:{v}`, `php:{v}-alpine`; `php:{v}-fpm` for FPM (build stages: `php:{v}-dev`) |
| Rust | `rust:{v}` |
| ASP.NET Core | `aspnetcore:{v}`, `aspnetcore:{v}-alpine` (build stages: `aspnetcore:{v}-dev`) |
| .NET | `dotnet:{v}`, `dotnet:{v}-alpine` (none for build stages) |
| .NET SDK | `dotnet:{v}-sdk`, `dotnet:{v}-sdk-alpine` (both roles) |
| nginx, httpd, Caddy, Redis, MySQL, MariaDB | `{name}:{v}` |
| PostgreSQL | `postgres:{v}`, `postgres:{v}-alpine` |
| MongoDB | `mongodb:{v}` |
| BusyBox | `busybox:1` |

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
| Ruby, PHP, nginx, Redis, PostgreSQL, MariaDB, MongoDB | `{name}:latest` (`php:latest-fpm` for FPM) | `{name}:latest-dev` |
| Rust | `glibc-dynamic:latest` | `rust:latest-dev` |
| ASP.NET Core | `aspnet-runtime:latest` | `aspnet-runtime:latest-dev` |
| .NET | `dotnet-runtime:latest` | `dotnet-runtime:latest-dev` |
| .NET SDK | `dotnet-sdk:latest` | the same |
| BusyBox, static, glibc | `busybox:latest`, `static:latest`, `glibc-dynamic:latest` | the same |

### distroless

All under `gcr.io/distroless/`, on Debian 13 with the `nonroot` tag. Distroless images have no shell, so they're suggested for runtime stages only.

| Family | Runtime stage |
| --- | --- |
| Python | `python3-debian13`, for a Python 3.13 stage only (it ships Debian's Python) |
| Node.js | `nodejs{v}-debian13` |
| Java | `java{v}-debian13` |
| Go | `static-debian13` |
| Rust, Debian, Ubuntu, glibc | `cc-debian13` |
| static | `static-debian13` |

## Newer runtimes

The `upgrade` source suggests the newest release of the same runtime: the newest minor version for Python, Go, Ruby, PHP and Rust, the newest even-numbered (LTS) major for Node.js, the newest LTS for Java, and the newest major for PostgreSQL and .NET. OS bases, web servers and the other datastores get no upgrade suggestion.
