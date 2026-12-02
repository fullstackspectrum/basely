---
title: GitHub Action
description: Run Basely in a workflow, write the advice to the job page, and gate on it.
---

# Run Basely in GitHub Actions

Basely ships as a composite action. It writes the Markdown advice to the job page, exposes the report paths for a PR comment or an artifact upload, and fails the step when a `fail-on` category occurs.

## Add the workflow

Save this as `.github/workflows/basely.yml`:

```yaml
name: Base image advice
on:
  pull_request:
    paths: ["**/Dockerfile*"]

permissions:
  contents: read

jobs:
  basely:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@v3       # optional: lets Basely read dhi.io images
        with:
          registry: dhi.io
          username: ${{ secrets.DOCKERHUB_USERNAME }}
          password: ${{ secrets.DOCKERHUB_TOKEN }}
      - uses: fullstackspectrum/basely@v1
        with:
          dockerfile: Dockerfile
          fail-on: critical,root
```

Without the login step, leave Docker Hardened Images out with `only: official,chainguard,distroless,upgrade`.

## Inputs

| Input | Default | |
| --- | --- | --- |
| `dockerfile` | `Dockerfile` | path to the Dockerfile |
| `image` | | advise on this image instead of a Dockerfile |
| `only` | all | comma-separated [sources](../reference/images.md) to suggest from |
| `prefer` | `auto` | hardened vendor to favour: `auto`, `dhi`, `chainguard`, `distroless`, or `none` ([how](../reference/how-it-decides.md#ranking)) |
| `platform` | `linux/amd64` | platform to compare |
| `fail-on` | | comma-separated [categories](ci-gating.md) that fail the step |
| `vex` | | path to your own OpenVEX document |
| `os-only` | `false` | `true` counts OS packages only |
| `title` | | title for the reports |
| `html` | `basely-report.html` | where to write the HTML report |
| `markdown` | `basely-advice.md` | where to write the Markdown summary |
| `json` | `basely-advice.json` | where to write the JSON results |
| `version` | latest | Basely version to install from PyPI |

## Outputs

| Output | |
| --- | --- |
| `html`, `markdown`, `json` | paths to the reports |

## Keep the HTML report

```yaml
      - uses: fullstackspectrum/basely@v1
        id: basely
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: basely-report
          path: ${{ steps.basely.outputs.html }}
```

## Several Dockerfiles

Use a matrix, one job per Dockerfile:

```yaml
    strategy:
      matrix:
        dockerfile: [services/api/Dockerfile, services/web/Dockerfile]
    steps:
      - uses: actions/checkout@v4
      - uses: fullstackspectrum/basely@v1
        with:
          dockerfile: ${{ matrix.dockerfile }}
```
