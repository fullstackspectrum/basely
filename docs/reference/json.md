---
title: JSON output
description: The shape of basely advise --json, for scripts and dashboards.
---

# JSON output

`--json FILE` writes, and `--format json` prints, one object with a stage per `FROM`. Every advisory is included, so this is the place to start for a dashboard or your own policy.

```json
{
  "tool": {"name": "basely", "version": "1.1.0"},
  "source": "Dockerfile",
  "platform": "linux/amd64",
  "generated": "2026-12-01T20:37:23Z",
  "stages": [
    {
      "index": 0, "name": "build", "line": 3, "role": "build", "final": false,
      "from": "python:${PY}", "image": "python:3.12",
      "family": "python", "version": "3.12",
      "headline": "python:3.12-slim cuts critical and high advisories from 103 to 28 …",
      "notes": [],
      "recommended": "python:3.12-slim",
      "alternative": "cgr.dev/chainguard/python:latest-dev",
      "current": { "ref": "python:3.12", "source": "current", "verdict": "current", "…": "…" },
      "candidates": [ { "ref": "python:3.12-slim", "source": "official", "verdict": "drop-in", "…": "…" } ]
    }
  ],
  "failOn": {"categories": ["critical"], "triggered": {"critical": 1}}
}
```

## Stage fields

| Field | |
| --- | --- |
| `from`, `image` | the `FROM` as written, and the image after `ARG` substitution |
| `role` | `build` or `runtime` ([stage roles](how-it-decides.md)) |
| `family`, `version` | the [image family](images.md) and runtime version, or `null` |
| `notes` | notes about the choice rather than one image, such as a `--prefer` vendor with nothing to offer |
| `recommended`, `alternative` | the pick and the "worth the changes" option, or `null` |
| `current`, `candidates` | the current image and the candidates, best first |

## Image fields

`current` and each candidate have the same shape:

| Field | |
| --- | --- |
| `ref`, `source`, `verdict` | the image, where it came from, and its fit with the stage |
| `digest`, `platform`, `platforms` | what was read, and every platform the image publishes |
| `size`, `layers`, `created` | compressed size in bytes, layer count, build time |
| `user`, `runsAsRoot` | the configured user |
| `shell`, `packageManager`, `libc` | what `RUN` steps would have |
| `distro` | `id`, `versionId` and OSV `ecosystem` |
| `runtime` | e.g. `Python 3.12.16` |
| `packages`, `languagePackages` | how many were found |
| `scanned` | `false` when nothing could be looked up: no package database, or the layers couldn't be read |
| `partial` | `true` when the OS packages weren't checked (an rpm distro, no OSV feed, or zstd layers on Python < 3.14), so the counts are a floor |
| `risk` | the severity-weighted score used for ranking, or `null` when `scanned` is `false` or `partial` is `true` |
| `vulnerabilities` | counts: `critical`, `high`, `medium`, `low`, `unknown`, `fixable`, `unfixed`, `investigating`, `total`, `inLanguagePackages`, `ignored`, `vexSuppressed` |
| `vexSources` | where applied VEX came from |
| `advisories` | each with `id`, `advisory`, `ecosystem`, `package`, `version`, `severity`, `score`, `status` and `fixedVersion` |
| `issues` | fit notes, each with `level` (`breaking`, `caution`, `note`, `good`) and `text` |

`failOn` appears only with `--fail-on`.
