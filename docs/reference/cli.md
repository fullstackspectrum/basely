---
title: CLI flags
description: Every basely advise and basely compare option, with defaults.
---

# CLI flags

```text
basely advise [DOCKERFILE] [options]
basely compare IMAGE IMAGE... [options]
```

## advise: arguments

| Flag | Default | |
| --- | --- | --- |
| `DOCKERFILE` | `./Dockerfile` | the Dockerfile to read |
| `-i`, `--image REF` | | advise on an image instead of a Dockerfile |
| `--role ROLE` | `runtime` | with `--image`: `runtime` for a shipped image, `build` if you `RUN` on it |

## advise: candidates

| Flag | Default | |
| --- | --- | --- |
| `--only LIST` | all | comma-separated sources: `official`, `hardened` (or `dhi`), `chainguard`, `distroless`, `upgrade` ([Images and sources](images.md)) |
| `--prefer VENDOR` | `auto` | hardened vendor to favour: `auto`, `dhi`, `chainguard`, `distroless`, or `none` to rank on risk alone ([How Basely decides](how-it-decides.md#ranking)) |
| `-w`, `--with REF` | | also compare this image, e.g. your own golden base (repeatable) |

## compare: arguments

| Flag | |
| --- | --- |
| `IMAGE IMAGE...` | two or more image references; the first is the baseline the others are judged against |

## Scanning (both commands)

| Flag | Default | |
| --- | --- | --- |
| `-p`, `--platform P` | `linux/amd64` | platform to compare |
| `--os-only` | off | skip language packages (pip, npm, Go, Maven, gems) |
| `--vex FILE` | | apply your own OpenVEX document to every image (repeatable) |
| `--no-vex` | off | ignore the VEX attestations images publish |
| `--no-cache` | off | don't read or write the cache in `~/.cache/basely` |

## Output (both commands)

| Flag | Default | |
| --- | --- | --- |
| `-f`, `--format FORMAT` | `text` | what to print: `text`, `markdown` or `json` |
| `--html FILE` | | write a self-contained HTML report that works offline |
| `--markdown FILE` | | write a Markdown summary for a PR comment |
| `--json FILE` | | write everything, every advisory included, as [JSON](json.md) |
| `-v`, `--verbose` | off | list every candidate's fit notes in the terminal |
| `-q`, `--quiet` | off | print nothing to stdout |

## CI gating (advise only)

| Flag | Default | |
| --- | --- | --- |
| `--fail-on LIST` | | exit `1` if any of these comma-separated categories occur: `fixable`, `critical`, `better`, `root` ([Fail a build](../guides/ci-gating.md)) |

## Display (both commands)

| Flag | Default | |
| --- | --- | --- |
| `--title TEXT` | | title for the HTML and Markdown reports |
| `--theme THEME` | `dark` | HTML report theme: `dark` or `light` |
| `--no-color` | off | plain terminal output; `NO_COLOR` and `FORCE_COLOR` are respected too |

## Environment

| Variable | |
| --- | --- |
| `BASELY_CACHE_DIR` | where to cache, instead of `~/.cache/basely` |
| `XDG_CACHE_HOME` | used as `$XDG_CACHE_HOME/basely` when set |
| `NO_COLOR`, `FORCE_COLOR` | turn terminal colour off or on |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed, or nothing in `--fail-on` occurred |
| `1` | a `--fail-on` category occurred |
| `2` | bad usage, or a Dockerfile or current image that can't be read |
