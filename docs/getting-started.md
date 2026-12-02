---
title: Getting started
description: Install Basely, run it on a Dockerfile, and read the advice.
---

# Get advice on your first Dockerfile

Basely reads a Dockerfile, compares each stage's base image with safer and smaller alternatives, and tells you which `FROM` line to change.

## Install

```bash
pipx install basely
```

Needs Python 3.10 or newer, or 3.14 to read Docker Hardened Images. Homebrew, pip and Docker work too: see [Install](install.md).

## Run it

From the directory that holds your Dockerfile:

```console
$ basely advise
```

Basely reads each image's manifest and package database from its registry, and looks every package up in OSV. The first run over a set of images takes a minute or so; later runs reuse the cache and take a second or two.

> [!NOTE]
> Docker Hardened Images on `dhi.io` need a login. Without one, run `docker login dhi.io` first, or skip them with `--only official,chainguard,distroless,upgrade`. See [Registries and logins](guides/registries.md).

## Read the advice

Here is Basely on a two-stage Python Dockerfile, a build stage on `python:3.12` and a final stage on `python:3.12-slim`, run with `--only official,chainguard,upgrade`:

```console
$ basely advise --only official,chainguard,upgrade
// basely  Dockerfile · linux/amd64

// build stage · build  python:${PY}  (line 3)
  image                                   source            size  crit high  med  low   fix  verdict
    python:3.12                           current         412 MB    12   92  149   37     8  current
  → python:3.12-slim                      official         43 MB     0   28   37    7     8  drop-in
  ◦ cgr.dev/chainguard/python:latest-dev  chainguard      256 MB     0    1    3   14     0  needs changes
    python:3.15-slim                      newer runtime    44 MB     0   27   33    6     2  minor changes
    python:3.12-alpine                    official         18 MB     1   20   12    1    35  needs changes

  python:3.12-slim cuts critical and high advisories from 104 to 28 and shrinks the download from 412 MB to 43 MB.
  - FROM python:${PY} AS build
  + FROM python:3.12-slim AS build

  cgr.dev/chainguard/python:latest-dev (worth the changes)
    breaking RUN installs packages with apt, but this image has apk
    caution  Python 3.15 instead of 3.12
    caution  runs as user 65532, so add USER root before installing packages

// final stage  python:${PY}-slim  (line 9)
  image                               source            size  crit high  med  low   fix  verdict
    python:3.12-slim                  current          43 MB     0   28   37    7     8  current
  → cgr.dev/chainguard/python:latest  chainguard       28 MB     0    1    1    1     0  minor changes
    python:3.12-alpine                official         18 MB     1   20   12    1    35  minor changes
    python:3.15-slim                  newer runtime    44 MB     0   27   33    6     2  minor changes

  cgr.dev/chainguard/python:latest cuts critical and high advisories from 28 to 1 and shrinks the download from 43 MB to 28 MB.
  - FROM python:${PY}-slim
  + FROM cgr.dev/chainguard/python:latest

  cgr.dev/chainguard/python:latest (recommended)
    caution  Python 3.15 instead of 3.12
    good     runs as non-root user 65532
    good     no shell or package manager for an attacker to use
    caution  pair it with cgr.dev/chainguard/python:latest-dev in the build stage, so paths and runtime match
```

The output is trimmed slightly; advisory counts change from day to day. For each stage:

1. **The table** lists the current image first, then the candidates, best first. `→` marks the recommendation and `◦` a stronger option that needs some changes. `fix` counts advisories with a fix available.
2. **The verdict** says whether a candidate fits the stage: `drop-in`, `minor changes`, `needs changes` or `unavailable`. See [How Basely decides](reference/how-it-decides.md).
3. **The `FROM` diff** is the change to make.
4. **The notes** explain what's wrong with the current image and what to watch for in the pick. `breaking` means the stage wouldn't build.

Here the build stage can move from the full 412 MB `python:3.12` to `-slim` with no other changes, since its `RUN apt-get` still works; Chainguard's `-dev` image is the hardened option, but needs the `apt-get` steps rewritten for apk. The final stage moves to Chainguard's image: Basely prefers hardened images, and this one cuts critical and high advisories to 1, at the cost of a newer Python and pairing the build stage with its `-dev` variant. With a `dhi.io` login, Docker Hardened Images join the comparison and `--prefer` picks which vendor to favour.

## Get a report to share

```console
$ basely advise --html advice.html
```

The HTML report is one file that works offline, with every advisory listed per image.

## Without a Dockerfile

```console
$ basely advise --image node:22
$ basely compare python:3.12 python:3.12-slim cgr.dev/chainguard/python
```

`--image` treats the image as a shipped runtime image; add `--role build` if you `RUN` commands on it. `compare` judges the images you name against the first one.

## Next

- Put it on pull requests: [GitHub Action](guides/github-action.md).
- Fail a build on a root user or a critical advisory: [Fail a build](guides/ci-gating.md).
