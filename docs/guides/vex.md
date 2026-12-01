---
title: VEX
description: How Basely applies the VEX images publish, and how to add your own.
---

# VEX

A VEX (Vulnerability Exploitability eXchange) statement says whether a product is actually affected by a vulnerability. Image vendors publish them to rule out advisories that a scanner matches but that can't be exploited in their image.

## Images' own VEX

Basely fetches OpenVEX attestations attached to each image through the OCI referrers API, as Docker Hardened Images publish them, and applies them:

| Status | Effect |
| --- | --- |
| `not_affected` | the advisory leaves the counts |
| `fixed` | the advisory leaves the counts |
| `under_investigation` | the advisory stays, marked as under investigation |
| `affected` | no change |

Advisories taken out by VEX are counted as `vexSuppressed` in the [JSON output](../reference/json.md), and the report names the VEX sources it used.

To ignore images' VEX and see the raw matches:

```console
$ basely advise --no-vex
```

## Your own VEX

Apply your own OpenVEX documents to every image, for example the exceptions your security team has signed off:

```console
$ basely advise --vex our-exceptions.openvex.json
```

`--vex` can be repeated, and the Action takes a `vex` input. Your statements apply on top of the images' own, and `--no-vex` doesn't turn them off.
