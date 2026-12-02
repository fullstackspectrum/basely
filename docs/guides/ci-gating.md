---
title: Fail a build
description: Use --fail-on to turn Basely's advice into a CI gate.
---

# Fail a build

By default Basely advises and never fails. `--fail-on` (or the Action's `fail-on` input) takes a comma-separated list of categories; if any occur, Basely exits with code `1` after printing and writing the full advice.

```console
$ basely advise --fail-on critical,root
```

## Categories

| Category | Fails when |
| --- | --- |
| `fixable` | the current image has advisories a rebuild or pull would fix |
| `critical` | the current image has a critical advisory |
| `better` | Basely recommends a different image |
| `root` | the final image runs as root and the Dockerfile doesn't set `USER` |

Categories apply to the current images, not to the candidates. `basely compare` has no `--fail-on`.

## Which to use

- **`root`** is cheap to fix and rarely noisy: add a `USER` line to the final stage.
- **`fixable`** catches stale base images: the fix is usually a rebuild with `--pull`, or a newer digest.
- **`critical`** can fail on advisories nobody can fix yet, since distros don't always ship fixes quickly. Pair it with a schedule rather than every pull request if that becomes noise.
- **`better`** fails whenever any candidate beats the current image, which is useful in a weekly job, and noisy on pull requests. It only counts a recommendation measured against the current image's own counts: one for an image Basely couldn't fully check, such as `busybox`, is shown but doesn't fail the step.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed, or nothing in `--fail-on` occurred |
| `1` | a `--fail-on` category occurred |
| `2` | bad usage, or a Dockerfile or current image that can't be read |

A candidate that can't be read (not found, or needing a login) doesn't change the exit code; it's shown as `unavailable`.
