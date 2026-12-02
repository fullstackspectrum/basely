---
title: Install
description: Install Basely with pipx, pip, uvx, Homebrew or Docker.
---

# Install

Basely is one Python package with no runtime dependencies. It needs Python 3.10 or later. Python 3.14 is needed to read the zstd-compressed layers Docker Hardened Images use; on older versions those images are shown as not scanned, with a warning.

## pipx or pip

```bash
pipx install basely
# or
pip install basely
```

## uvx

Run it without installing:

```bash
uvx basely advise
```

## Homebrew

```bash
brew install fullstackspectrum/basely/basely
```

## Docker

Run the container from the directory that holds your Dockerfile:

```bash
docker run --rm -t -v "$PWD:/data" fullstackspectrum/basely advise
```

The container can only use registry logins stored in `~/.docker/config.json` itself, not ones kept in a credential helper such as Docker Desktop's. Mount the config to use them:

```bash
docker run --rm -t -v "$PWD:/data" -v ~/.docker:/docker:ro fullstackspectrum/basely advise
```

Without a login, add `--only official,chainguard,distroless,upgrade` to skip Docker Hardened Images. See [Registries and logins](guides/registries.md).

## GitHub Action

No install needed: the Action installs Basely from PyPI on the runner, with Python 3.14. See [GitHub Action](guides/github-action.md).

## Check it works

```console
$ basely --version
basely 1.0.0
```
