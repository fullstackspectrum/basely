---
title: Registries and logins
description: How Basely reads images, which logins it uses, what it contacts, and caching.
---

# Registries and logins

Basely reads each image straight from its registry: the manifest, the config, and the package databases inside the layers, streamed without writing them to disk. It never pulls an image and needs no Docker daemon.

## Logins

Basely uses the credentials `docker login` stored in `~/.docker/config.json`: inline `auths` entries, `credHelpers` and `credsStore`, so Docker Desktop's keychain works too. Public images on Docker Hub and `cgr.dev` need no login.

| Registry | Needs |
| --- | --- |
| Docker Hub | nothing, though a login raises Docker Hub's rate limit |
| `dhi.io` (Docker Hardened Images) | `docker login dhi.io` with a Docker account |
| `cgr.dev` (Chainguard) | nothing for the free `latest` images |
| your own registry | a `docker login` to it, for `--with` images |

A candidate that can't be read is shown as `unavailable`, with the reason, and the rest of the advice still runs.

> [!TIP]
> The container image can't reach a host credential helper. Mount `~/.docker` read-only (`-v ~/.docker:/docker:ro`) to use logins stored in the config file itself.

## Compare your own images

Add a golden base image from your own registry as a candidate:

```console
$ basely advise --with registry.example.com/base/python:3.12
```

`--with` can be repeated. To compare only the images you name, use `basely compare`.

## What is contacted

| Service | For |
| --- | --- |
| each image's registry | manifests, configs, layers, and VEX attestations through the referrers API |
| [OSV](https://osv.dev) | advisories for every package found |

## Caching

Image facts are cached by digest in `~/.cache/basely` (or `$XDG_CACHE_HOME/basely`, or `$BASELY_CACHE_DIR`) and never go stale, since a digest's contents never change. OSV advisories and VEX attestations are cached for a day. `--no-cache` skips the cache.

## Platforms

Basely compares `linux/amd64` by default. Use `--platform linux/arm64` for Arm. A candidate that doesn't publish the platform gets a `minor changes` note.
