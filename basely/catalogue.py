"""Which images to suggest in place of a given base image.

Each family lists its alternatives as tag templates, split by stage role: a
build stage runs commands, so it needs a shell and package manager (Docker
Hardened Images' and Chainguard's -dev variants); a runtime stage doesn't, so
it gets the minimal variants. {v} is the current runtime version, cut to the
family's precision (3.12 for Python, 22 for Node). A role can be narrowed by
variant ("runtime:fpm" for php:8.4-fpm); a variant with no entry of its own
uses the role's.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import Image
from .refs import ImageRef

_TAG = re.compile(r"^(\d+(?:\.\d+){0,2})(?:-(.+))?$")

# Sources that ship hardened images: minimal, non-root, rebuilt for fixes.
HARDENED_SOURCES = ("hardened", "chainguard", "distroless")

_DISTROLESS = "gcr.io/distroless"
_CC = f"{_DISTROLESS}/cc-debian13:nonroot"
_STATIC = f"{_DISTROLESS}/static-debian13:nonroot"


@dataclass(frozen=True)
class Family:
    key: str
    label: str
    names: tuple[str, ...]       # repository basenames (or paths, like dotnet/aspnet) in this family
    precision: int               # version parts kept: 2 → 3.12, 1 → 22
    env: str = ""                # where official images record the runtime version (comma-separated)
    package: str = ""            # ...and the package that carries it elsewhere (group 1: the version
                                 # in the name, php-8.4; no group when the name has none, caddy)
    official: dict[str, tuple[str, ...]] = field(default_factory=dict)
    hardened: dict[str, tuple[str, ...]] = field(default_factory=dict)
    chainguard: dict[str, tuple[str, ...]] = field(default_factory=dict)
    distroless: dict[str, tuple[str, ...]] = field(default_factory=dict)
    next_versions: str = "minor"  # minor, major, even-major, lts:<list>, ubuntu-lts, dotnet or ""
    os: bool = False             # an OS or minimal base rather than a runtime or app
    compiled: bool = False       # ships a binary, so a minimal OS base is a fair runtime
    variants: tuple[str, ...] = ()  # tag variants that change what the image is (fpm, apache)
    kin: str = ""                # families that are parts of one platform (ASP.NET, .NET, its SDK)
    pinned: dict[str, str] = field(default_factory=dict)  # template → the only version it ships


_DEBIAN_CODENAMES = {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}


def _same(*refs: str) -> dict[str, tuple[str, ...]]:
    """One set of templates for both roles: app images are run, not built on."""
    return {"build": refs, "runtime": refs}


FAMILIES: tuple[Family, ...] = (
    # ── Language runtimes ──
    Family(
        "python", "Python", ("python", "python3"), 2, env="PYTHON_VERSION", package=r"(?:lib)?python-?(3\.\d+)",
        official={"build": ("python:{v}-slim", "python:{v}-alpine", "python:{v}"),
                  "runtime": ("python:{v}-slim", "python:{v}-alpine")},
        hardened={"build": ("dhi.io/python:{v}-dev", "dhi.io/python:{v}-alpine-dev"),
                  "runtime": ("dhi.io/python:{v}", "dhi.io/python:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/python:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/python:latest",)},
        # Distroless ships the Debian release's Python only, 3.13 on Debian 13,
        # so it's offered only to a 3.13 stage.
        distroless={"runtime": (f"{_DISTROLESS}/python3-debian13:nonroot",)},
        pinned={f"{_DISTROLESS}/python3-debian13:nonroot": "3.13"},
    ),
    Family(
        "node", "Node.js", ("node", "nodejs"), 1, env="NODE_VERSION", package=r"nodejs-?(\d+)",
        official={"build": ("node:{v}-slim", "node:{v}-alpine", "node:{v}"),
                  "runtime": ("node:{v}-slim", "node:{v}-alpine")},
        hardened={"build": ("dhi.io/node:{v}-dev", "dhi.io/node:{v}-alpine-dev"),
                  "runtime": ("dhi.io/node:{v}", "dhi.io/node:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/node:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/node:latest",)},
        distroless={"runtime": (f"{_DISTROLESS}/nodejs{{v}}-debian13:nonroot",)},
        next_versions="even-major",
    ),
    Family(
        "golang", "Go", ("golang", "go"), 2, env="GOLANG_VERSION", package=r"go-?(1\.\d+)",
        official={"build": ("golang:{v}", "golang:{v}-alpine"), "runtime": ("golang:{v}", "golang:{v}-alpine")},
        hardened={"build": ("dhi.io/golang:{v}-dev", "dhi.io/golang:{v}-alpine-dev"),
                  "runtime": ("dhi.io/golang:{v}", "dhi.io/golang:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/go:latest-dev",), "runtime": ("cgr.dev/chainguard/go:latest",)},
        distroless={"runtime": (_STATIC,)},
        compiled=True,
    ),
    Family(
        "java", "Java", ("eclipse-temurin", "temurin", "openjdk", "amazoncorretto", "jre", "jdk"), 1,
        env="JAVA_VERSION", package=r"openjdk-(\d+)",
        official={"build": ("eclipse-temurin:{v}-jdk", "eclipse-temurin:{v}-jdk-alpine"),
                  "runtime": ("eclipse-temurin:{v}-jre", "eclipse-temurin:{v}-jre-alpine")},
        hardened={"build": ("dhi.io/eclipse-temurin:{v}-dev", "dhi.io/eclipse-temurin:{v}-alpine-dev"),
                  "runtime": ("dhi.io/eclipse-temurin:{v}", "dhi.io/eclipse-temurin:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/jdk:latest-dev",), "runtime": ("cgr.dev/chainguard/jre:latest",)},
        distroless={"runtime": (f"{_DISTROLESS}/java{{v}}-debian13:nonroot",)},
        next_versions="lts:8,11,17,21,25,29",
    ),
    Family(
        "ruby", "Ruby", ("ruby",), 2, env="RUBY_VERSION", package=r"ruby-?(\d\.\d+)",
        official={"build": ("ruby:{v}-slim", "ruby:{v}-alpine", "ruby:{v}"),
                  "runtime": ("ruby:{v}-slim", "ruby:{v}-alpine")},
        hardened={"build": ("dhi.io/ruby:{v}-dev", "dhi.io/ruby:{v}-alpine-dev"),
                  "runtime": ("dhi.io/ruby:{v}", "dhi.io/ruby:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/ruby:latest-dev",), "runtime": ("cgr.dev/chainguard/ruby:latest",)},
    ),
    Family(
        "php", "PHP", ("php",), 2, env="PHP_VERSION", package=r"php-?(\d\.\d+)", variants=("fpm", "apache", "cli", "zts"),
        official={"build": ("php:{v}-cli", "php:{v}-cli-alpine"), "runtime": ("php:{v}-cli", "php:{v}-cli-alpine"),
                  "build:fpm": ("php:{v}-fpm", "php:{v}-fpm-alpine"),
                  "runtime:fpm": ("php:{v}-fpm", "php:{v}-fpm-alpine"),
                  "build:apache": ("php:{v}-apache",), "runtime:apache": ("php:{v}-apache",),
                  "build:zts": ("php:{v}-zts", "php:{v}-zts-alpine"),
                  "runtime:zts": ("php:{v}-zts", "php:{v}-zts-alpine")},
        # DHI and Chainguard have no Apache variant.
        hardened={"build": ("dhi.io/php:{v}-dev",), "runtime": ("dhi.io/php:{v}", "dhi.io/php:{v}-alpine"),
                  "build:fpm": ("dhi.io/php:{v}-dev",), "runtime:fpm": ("dhi.io/php:{v}-fpm",),
                  "build:apache": (), "runtime:apache": ()},
        chainguard={"build": ("cgr.dev/chainguard/php:latest-dev",), "runtime": ("cgr.dev/chainguard/php:latest",),
                    "build:fpm": ("cgr.dev/chainguard/php:latest-fpm-dev",),
                    "runtime:fpm": ("cgr.dev/chainguard/php:latest-fpm",),
                    "build:apache": (), "runtime:apache": ()},
    ),
    Family(
        "rust", "Rust", ("rust",), 2, env="RUST_VERSION", package=r"rust-?(1\.\d+)",
        official={"build": ("rust:{v}-slim", "rust:{v}-alpine", "rust:{v}"), "runtime": ("rust:{v}-slim",)},
        hardened={"build": ("dhi.io/rust:{v}-dev",), "runtime": ("dhi.io/rust:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/rust:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/glibc-dynamic:latest",)},
        distroless={"runtime": (_CC,)},
        compiled=True,
    ),
    # A final ASP.NET or .NET stage with RUN steps still ships that runtime, so
    # its build role gets runtime images with a shell, not the SDK. The SDK is
    # its own family, related to both for fit checks and build-stage pairing.
    Family(
        "aspnet", "ASP.NET Core", ("dotnet/aspnet", "aspnetcore", "aspnet-runtime"), 2,
        env="ASPNET_VERSION,DOTNET_VERSION", kin="dotnet",
        official=_same("mcr.microsoft.com/dotnet/aspnet:{v}", "mcr.microsoft.com/dotnet/aspnet:{v}-alpine"),
        hardened={"build": ("dhi.io/aspnetcore:{v}-dev",),
                  "runtime": ("dhi.io/aspnetcore:{v}", "dhi.io/aspnetcore:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/aspnet-runtime:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/aspnet-runtime:latest",)},
        next_versions="dotnet",
    ),
    Family(
        "dotnet", ".NET", ("dotnet/runtime", "dotnet", "dotnet-runtime"), 2,
        env="DOTNET_VERSION", kin="dotnet",
        official=_same("mcr.microsoft.com/dotnet/runtime:{v}", "mcr.microsoft.com/dotnet/runtime:{v}-alpine"),
        hardened={"runtime": ("dhi.io/dotnet:{v}", "dhi.io/dotnet:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/dotnet-runtime:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/dotnet-runtime:latest",)},
        next_versions="dotnet",
    ),
    Family(
        "dotnet-sdk", ".NET SDK", ("dotnet/sdk", "dotnet-sdk"), 2,
        env="DOTNET_SDK_VERSION,DOTNET_VERSION", kin="dotnet",
        official=_same("mcr.microsoft.com/dotnet/sdk:{v}", "mcr.microsoft.com/dotnet/sdk:{v}-alpine"),
        hardened=_same("dhi.io/dotnet:{v}-sdk", "dhi.io/dotnet:{v}-sdk-alpine"),
        chainguard=_same("cgr.dev/chainguard/dotnet-sdk:latest",),
        next_versions="dotnet",
    ),
    # ── Web servers ──
    Family(
        "nginx", "nginx", ("nginx", "nginx-unprivileged"), 2, env="NGINX_VERSION",
        package=r"nginx(?:-mainline|-stable)?",
        official={"build": ("nginx:{v}", "nginx:{v}-alpine"), "runtime": ("nginx:{v}", "nginx:{v}-alpine-slim")},
        hardened={"build": ("dhi.io/nginx:{v}-dev",), "runtime": ("dhi.io/nginx:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/nginx:latest-dev",), "runtime": ("cgr.dev/chainguard/nginx:latest",)},
        next_versions="",
    ),
    Family(
        "httpd", "Apache httpd", ("httpd",), 2, env="HTTPD_VERSION", package=r"(?:httpd|apache2)",
        official=_same("httpd:{v}", "httpd:{v}-alpine"),
        hardened={"build": ("dhi.io/httpd:{v}-dev",), "runtime": ("dhi.io/httpd:{v}",)},
        next_versions="",
    ),
    Family(
        "caddy", "Caddy", ("caddy",), 1, env="CADDY_VERSION", package=r"caddy",
        official=_same("caddy:{v}", "caddy:{v}-alpine"),
        hardened={"build": ("dhi.io/caddy:{v}-dev",), "runtime": ("dhi.io/caddy:{v}",)},
        next_versions="",
    ),
    # ── Datastores ──
    Family(
        "redis", "Redis", ("redis",), 2, env="REDIS_VERSION", package=r"redis-?(\d+\.\d+)",
        official=_same("redis:{v}", "redis:{v}-alpine"),
        hardened={"build": ("dhi.io/redis:{v}-dev",), "runtime": ("dhi.io/redis:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/redis:latest-dev",), "runtime": ("cgr.dev/chainguard/redis:latest",)},
        next_versions="",
    ),
    Family(
        "postgres", "PostgreSQL", ("postgres", "postgresql"), 1, env="PG_MAJOR,PG_VERSION",
        package=r"postgresql-?(\d+)",
        official=_same("postgres:{v}", "postgres:{v}-alpine"),
        hardened={"build": ("dhi.io/postgres:{v}-dev", "dhi.io/postgres:{v}-alpine-dev"),
                  "runtime": ("dhi.io/postgres:{v}", "dhi.io/postgres:{v}-alpine")},
        chainguard={"build": ("cgr.dev/chainguard/postgres:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/postgres:latest",)},
        next_versions="major",
    ),
    Family(
        "mysql", "MySQL", ("mysql",), 2, env="MYSQL_VERSION", package=r"mysql(?:-server)?-?(\d+\.\d+)",
        official=_same("mysql:{v}",),
        hardened={"build": ("dhi.io/mysql:{v}-dev",), "runtime": ("dhi.io/mysql:{v}",)},
        next_versions="",
    ),
    Family(
        "mariadb", "MariaDB", ("mariadb",), 2, env="MARIADB_VERSION", package=r"mariadb-?(\d+\.\d+)",
        official=_same("mariadb:{v}",),
        hardened={"build": ("dhi.io/mariadb:{v}-dev",), "runtime": ("dhi.io/mariadb:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/mariadb:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/mariadb:latest",)},
        next_versions="",
    ),
    Family(
        "mongo", "MongoDB", ("mongo", "mongodb"), 2, env="MONGO_VERSION", package=r"mongod?-?(\d+\.\d+)",
        official=_same("mongo:{v}",),
        hardened={"build": ("dhi.io/mongodb:{v}-dev",), "runtime": ("dhi.io/mongodb:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/mongodb:latest-dev",),
                    "runtime": ("cgr.dev/chainguard/mongodb:latest",)},
        next_versions="",
    ),
    # ── OS and minimal bases ──
    Family(
        "debian", "Debian", ("debian", "debian-base"), 1, os=True,
        official={"build": ("debian:{v}-slim", "debian:{v}"), "runtime": ("debian:{v}-slim",)},
        hardened={"build": ("dhi.io/debian-base:{codename}-dev",), "runtime": ("dhi.io/debian-base:{codename}",)},
        chainguard={"build": ("cgr.dev/chainguard/wolfi-base:latest",),
                    "runtime": ("cgr.dev/chainguard/glibc-dynamic:latest",)},
        distroless={"runtime": (_CC,)},
        next_versions="",
    ),
    Family(
        "ubuntu", "Ubuntu", ("ubuntu",), 2, os=True,
        official={"build": ("ubuntu:{v}", "debian:stable-slim"), "runtime": ("ubuntu:{v}", "debian:stable-slim")},
        hardened={"build": ("dhi.io/debian-base:trixie-dev",), "runtime": ("dhi.io/debian-base:trixie",)},
        chainguard={"build": ("cgr.dev/chainguard/wolfi-base:latest",),
                    "runtime": ("cgr.dev/chainguard/glibc-dynamic:latest",)},
        distroless={"runtime": (_CC,)},
        next_versions="ubuntu-lts",
    ),
    Family(
        "alpine", "Alpine", ("alpine", "alpine-base"), 2, os=True,
        official={"build": ("alpine:{v}",), "runtime": ("alpine:{v}",)},
        hardened={"build": ("dhi.io/alpine-base:{v}-dev",), "runtime": ("dhi.io/alpine-base:{v}",)},
        chainguard={"build": ("cgr.dev/chainguard/wolfi-base:latest",), "runtime": ("cgr.dev/chainguard/wolfi-base:latest",)},
    ),
    # busybox has no package database, so Basely can't check it at all; the
    # hardened builds have one.
    Family(
        "busybox", "BusyBox", ("busybox",), 2, os=True,
        hardened={"build": ("dhi.io/busybox:1-dev",), "runtime": ("dhi.io/busybox:1",)},
        chainguard=_same("cgr.dev/chainguard/busybox:latest",),
        next_versions="",
    ),
    Family(
        "static", "static", ("chainguard/static",), 1, os=True,
        chainguard=_same("cgr.dev/chainguard/static:latest",),
        distroless={"runtime": (_STATIC,)},
        next_versions="",
    ),
    Family(
        "glibc", "glibc", ("chainguard/glibc-dynamic",), 1, os=True,
        chainguard=_same("cgr.dev/chainguard/glibc-dynamic:latest",),
        distroless={"runtime": (_CC,)},
        next_versions="",
    ),
)

_BY_NAME = {name: f for f in FAMILIES for name in f.names}


def family_for(ref: ImageRef) -> Family | None:
    # A path first: mcr.microsoft.com/dotnet/runtime, where "runtime" alone says
    # nothing, and chainguard/static, where "static" alone could be anyone's image.
    path = "/".join(ref.repo.split("/")[-2:])
    if path in _BY_NAME:
        return _BY_NAME[path]
    base = ref.basename
    if base in _BY_NAME:
        return _BY_NAME[base]
    # distroless names its images python3-debian12, nodejs22-debian12, java21-debian12,
    # static-debian12, and base- or cc-debian12 for dynamically linked binaries.
    m = re.match(r"(python3|nodejs|java|static|base|cc)\d*(?:-nossl)?-debian", base)
    if m:
        return _BY_NAME.get({"java": "jre", "static": "chainguard/static", "base": "chainguard/glibc-dynamic",
                             "cc": "chainguard/glibc-dynamic"}.get(m.group(1), m.group(1)))
    return None


def related(a: Family, b: Family) -> bool:
    """The same family, or parts of one platform: an SDK build stage for an ASP.NET runtime."""
    return a is b or bool(a.kin and a.kin == b.kin)


def split_tag(tag: str) -> tuple[str, str]:
    """python:3.12.7-slim-bookworm → ("3.12.7", "slim-bookworm")."""
    m = _TAG.match(tag)
    return (m.group(1), m.group(2) or "") if m else ("", tag)


def variant(family: Family, tag: str) -> str:
    """The variant a tag names, php:8.4-fpm-alpine → fpm, or "" for the default."""
    _, rest = split_tag(tag)
    return next((part for part in re.split(r"[-_.]", rest) if part in family.variants), "")


def runtime_version(family: Family, image: Image) -> str:
    """The full runtime version an image ships, e.g. 3.12.7, or "" if unknown."""
    if family.os:
        return image.distro.version_id
    for name in filter(None, family.env.split(",")):
        value = image.env.get(name)
        if value:
            # JAVA_VERSION is jdk-21.0.5+11; MARIADB_VERSION is 1:11.8.3+maria~ubu2404.
            m = re.search(r"\d+(?:\.\d+)*", re.sub(r"^\d+:", "", value))
            if m:
                return m.group(0)
    if family.package:
        rx = re.compile(family.package + r"(?:-[a-z]+)*$")
        for p in image.packages:
            m = rx.fullmatch(p.name)
            if m:
                full = re.match(r"\d+(?:\.\d+)*", p.version.split(":")[-1])
                version = full.group(0) if full else ""
                named = m.group(1) if m.lastindex else ""
                return version if version.startswith(named) else named
    return ""


def cut(version: str, precision: int) -> str:
    return ".".join(version.split(".")[:precision])


@dataclass(frozen=True)
class Suggestion:
    ref: str
    source: str     # official, hardened, chainguard, distroless, upgrade
    note: str = ""


def templates(family: Family, source: str, role: str, var: str = "") -> tuple[str, ...]:
    table = getattr(family, source)
    if var and f"{role}:{var}" in table:
        return table[f"{role}:{var}"]
    return table.get(role, ())


def suggestions(family: Family, version: str, role: str, var: str = "") -> list[Suggestion]:
    v = cut(version, family.precision) if version else ""
    out: list[Suggestion] = []
    for source in ("official", *HARDENED_SOURCES):
        for template in templates(family, source, role, var):
            if "{v}" in template and not v:
                continue
            if template in family.pinned and family.pinned[template] != v:
                continue
            if "{codename}" in template:
                codename = _DEBIAN_CODENAMES.get(v)
                if not codename:
                    continue
                template = template.replace("{codename}", codename)
            out.append(Suggestion(template.replace("{v}", v), source))
    return out


def next_version_candidates(family: Family, version: str) -> list[str]:
    """Newer runtime versions worth probing for, nearest first."""
    v = cut(version, family.precision) if version else ""
    if not v or not family.next_versions:
        return []
    parts = [int(p) for p in v.split(".") if p.isdigit()]
    if not parts:
        return []
    if family.next_versions == "minor" and len(parts) >= 2:
        return [f"{parts[0]}.{parts[1] + n}" for n in range(1, 5)]
    if family.next_versions == "major":
        return [str(parts[0] + n) for n in range(1, 5)]
    if family.next_versions == "dotnet":
        return [f"{parts[0] + n}.0" for n in range(1, 4)]
    if family.next_versions == "even-major":
        start = parts[0] + (2 if parts[0] % 2 == 0 else 1)
        return [str(start + 2 * n) for n in range(4)]
    if family.next_versions.startswith("lts:"):
        lts = [int(x) for x in family.next_versions[4:].split(",")]
        return [str(x) for x in lts if x > parts[0]]
    if family.next_versions == "ubuntu-lts" and len(parts) == 2:
        return [f"{parts[0] + 2 * n}.04" for n in range(1, 4)]
    return []
