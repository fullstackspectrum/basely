"""Compare each stage's base image with its alternatives and pick a better one.

A candidate is judged on two things: risk (severity-weighted advisories from
OSV) and fit (would this stage still build and run on it). Fit problems come in
two strengths. Breaking ones, like a stage with RUN steps on an image with no
shell, rule a candidate out of the recommendation. Cautions, like musl instead
of glibc, are listed but don't.

Hardened images (Docker Hardened Images, Chainguard, distroless) are preferred:
one that fits the stage is recommended over an official image unless the
official one is clearly safer. --prefer picks a vendor to favour, or none to
rank on risk alone.
"""

from __future__ import annotations

import datetime
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import catalogue, vex
from .cache import Cache
from .catalogue import Family
from .dockerfile import Stage
from .errors import BaselyError
from .model import Image, is_language
from .osv import Client
from .refs import parse
from .registry import Registry

STALE_DAYS = 90
FAIL_ON_CHOICES = ("fixable", "critical", "better", "root")
PREFER_CHOICES = ("auto", "dhi", "chainguard", "distroless", "none")
_PREFER_SOURCE = {"dhi": "hardened", "chainguard": "chainguard", "distroless": "distroless"}
_VERDICT_ORDER = {"drop-in": 0, "minor changes": 1, "needs changes": 2}
_MAIN_PLATFORMS = ("linux/amd64", "linux/arm64")


@dataclass
class Issue:
    level: str  # breaking, caution, note, good
    text: str


@dataclass
class Candidate:
    ref: str
    source: str  # current, official, hardened, chainguard, distroless, upgrade, given
    image: Image | None = None
    error: str = ""
    issues: list[Issue] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.image is None:
            return "unavailable"
        if any(i.level == "breaking" for i in self.issues):
            return "needs changes"
        if any(i.level == "caution" for i in self.issues):
            return "minor changes"
        return "drop-in"


@dataclass
class StageAdvice:
    stage: Stage
    current: Candidate
    family: Family | None = None
    version: str = ""
    candidates: list[Candidate] = field(default_factory=list)
    recommended: Candidate | None = None
    alternative: Candidate | None = None
    notes: list[Issue] = field(default_factory=list)  # about the choice, not any one image

    @property
    def ranked(self) -> list[Candidate]:
        """Current image, then the pick and the alternative, then the rest best
        first, then what couldn't be read."""
        picks = [c for c in (self.recommended, self.alternative) if c]
        rest = sorted((c for c in self.candidates if c.image and c not in picks),
                      key=lambda c: (_VERDICT_ORDER[c.verdict], *_key(c)[1:]))
        return [self.current, *picks, *rest] + [c for c in self.candidates if not c.image]


@dataclass
class Advice:
    source: str
    platform: str
    stages: list[StageAdvice]
    generated: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
                           .strftime("%Y-%m-%dT%H:%M:%SZ"))

    def triggered(self, kinds: set[str]) -> dict[str, int]:
        hits: dict[str, int] = {}
        for sa in self.stages:
            img = sa.current.image
            if img is None:
                continue
            counts = {
                "fixable": img.count(status="fixable"),
                "critical": img.count("critical"),
                # Only a pick measured against the current image's counts gates CI:
                # busybox gets advice, but "better" isn't proven.
                "better": 1 if sa.recommended and img.verified else 0,
                "root": 1 if sa.stage.final and img.runs_as_root and not _sets_user(sa.stage) else 0,
            }
            for kind in kinds:
                if counts.get(kind):
                    hits[kind] = hits.get(kind, 0) + counts[kind]
        return hits


def _sets_user(stage: Stage) -> bool:
    return bool(stage.users) and not stage.users[-1].split(":")[0] in ("root", "0")


def _key(c: Candidate) -> tuple:
    img = c.image
    assert img is not None
    breaking = any(i.level == "breaking" for i in c.issues)
    return (breaking, img.risk if img.verified else float("inf"), img.size)


def _age_days(created: str) -> int | None:
    # Seconds are enough, and Python 3.10's fromisoformat can't read the
    # nanoseconds and Z suffix registries use.
    try:
        when = datetime.datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return (now - when).days


def _runtime(family: Family | None, image: Image) -> str:
    if family is None:
        return ""
    return catalogue.runtime_version(family, image)


def assess(stage: Stage, family: Family | None, current: Image, cand: Candidate) -> list[Issue]:
    img = cand.image
    assert img is not None
    issues: list[Issue] = []

    if stage.needs_shell and not img.shell:
        issues.append(Issue("breaking", "no shell, so this stage's RUN steps can't run"))
    pm = stage.package_manager
    if pm and img.package_manager != pm and (pm != "dnf" or img.package_manager not in ("dnf", "microdnf", "yum")):
        has = f"has {img.package_manager}" if img.package_manager else "has no package manager"
        issues.append(Issue("breaking", f"RUN installs packages with {pm}, but this image {has}"))

    other = catalogue.family_for(parse(cand.ref))
    if (family is not None and other is not None and not catalogue.related(family, other)
            and not (family.os and other.os) and not (family.compiled and other.os)):
        # A Go image offered for a Python stage: comparing runtimes means nothing. A
        # minimal base for a compiled binary (distroless static for Go) is the point.
        issues.append(Issue("caution", f"a {other.label} image, not a {family.label} one"))
    elif family is not None:
        if family.os:
            if current.distro.id and img.distro.id and current.distro.id != img.distro.id:
                issues.append(Issue("caution", f"{img.distro.label} instead of {current.distro.label}"))
        else:
            before = catalogue.cut(_runtime(family, current), family.precision)
            after = catalogue.cut(_runtime(family, img), family.precision)
            if before and after and before != after:
                issues.append(Issue("caution", f"{family.label} {after} instead of {before}"))

    if current.libc and img.libc and current.libc != img.libc:
        issues.append(Issue("caution", f"{img.libc} instead of {current.libc}: native code and wheels "
                                       f"built for {current.libc} won't load"))

    if pm and not img.runs_as_root and not stage.switches_to_root:
        issues.append(Issue("caution", f"runs as user {img.user}, so add USER root before installing packages"))
    if stage.final and img.runs_as_root and not current.runs_as_root:
        issues.append(Issue("caution", "runs as root"))

    for p in _MAIN_PLATFORMS:
        if p in current.platforms and p not in img.platforms:
            issues.append(Issue("caution", f"no {p} image"))

    age = _age_days(img.created)
    if age is not None and age > STALE_DAYS:
        issues.append(Issue("caution", f"last built {age} days ago"))

    if stage.final and not img.runs_as_root:
        issues.append(Issue("good", f"runs as non-root user {img.user}"))
    if stage.role == "runtime" and not img.shell:
        issues.append(Issue("good", "no shell or package manager for an attacker to use"))

    if img.needs_login:
        host = parse(cand.ref).host
        issues.append(Issue("note", f"needs a login: docker login {host}"))
    issues += _vex_issues(cand)
    if cand.source == "chainguard":
        issues.append(Issue("note", "free tier tracks latest only; pinning a version needs a Chainguard subscription"))
    for w in img.warnings:
        issues.append(Issue("note", w))
    return issues


def _vex_issues(cand: Candidate) -> list[Issue]:
    img = cand.image
    assert img is not None
    if img.vex_suppressed:
        sources = " and ".join(img.vex_sources)
        n = img.vex_suppressed
        return [Issue("good", f"{sources} rules out {n} advisor{'y' if n == 1 else 'ies'}, left out of the counts")]
    if cand.source == "hardened" and img.scanned:
        return [Issue("note", "no VEX attestation found, so the counts may be higher than Docker's own")]
    return []


def _language_note(img: Image) -> list[Issue]:
    n = img.count(language=True)
    if not n:
        return []
    names = sorted({v.package for v in img.vulns if is_language(v.ecosystem)})
    shown = ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")
    return [Issue("note", f"{n} of these advisories are in language packages the image ships ({shown})")]


def current_issues(stage: Stage, family: Family | None, cand: Candidate) -> list[Issue]:
    img = cand.image
    if img is None:
        return []
    issues: list[Issue] = []
    fixable = img.count(status="fixable")
    if fixable:
        issues.append(Issue("caution", f"{fixable} advisor{'y has' if fixable == 1 else 'ies have'} a fix "
                                       "the image hasn't picked up: rebuild or pull a newer digest"))
    issues += _language_note(img)
    issues += _vex_issues(cand)
    age = _age_days(img.created)
    if age is not None and age > STALE_DAYS:
        issues.append(Issue("caution", f"last built {age} days ago"))
    if parse(cand.ref).basename == "openjdk" and parse(cand.ref).host == "docker.io":
        issues.append(Issue("caution", "the openjdk images are deprecated and no longer updated"))
    if stage.final and img.runs_as_root and not _sets_user(stage):
        issues.append(Issue("caution", "the final image runs as root"))
    if not stage.final:
        issues.append(Issue("note", "a build stage isn't shipped, so its advisories matter less than the final stage's"))
    for w in img.warnings:
        issues.append(Issue("note", w))
    return issues


class Advisor:
    def __init__(self, registry: Registry, osv: Client, platform: str = "linux/amd64",
                 include: tuple[str, ...] = ("official", "hardened", "chainguard", "distroless", "upgrade"),
                 progress=None, vendor_vex: bool = True,
                 user_vex: list[vex.Statement] | None = None, prefer: str = "auto") -> None:
        self.registry = registry
        self.prefer = prefer
        self.osv = osv
        self.platform = platform
        self.include = include
        self.progress = progress or (lambda msg: None)
        self.vendor_vex = vendor_vex
        self.user_vex = user_vex or []
        self._images: dict[str, Image | BaselyError] = {}
        self._vex: dict[str, list[vex.Statement]] = {}

    def _inspect(self, ref: str, platform: str) -> Image:
        key = f"{ref}|{platform}"
        if key not in self._images:
            try:
                self._images[key] = self.registry.inspect(parse(ref), platform)
            except BaselyError as exc:
                self._images[key] = exc
        found = self._images[key]
        if isinstance(found, BaselyError):
            raise found
        # Each stage gets its own copy, since issues and warnings are per stage.
        return Image(**{**found.__dict__, "warnings": list(found.warnings)})

    def _candidate(self, ref: str, source: str, platform: str) -> Candidate:
        try:
            return Candidate(ref, source, self._inspect(ref, platform))
        except BaselyError as exc:
            return Candidate(ref, source, error=str(exc).removeprefix(f"{ref}: "))

    def _vendor_statements(self, ref: str, digest: str) -> list[vex.Statement]:
        key = f"{ref}@{digest}"
        if key not in self._vex:
            try:
                cache = getattr(self.registry, "cache", None) or Cache(enabled=False)
                self._vex[key] = vex.fetch(self.registry, parse(ref), digest, cache)
            except BaselyError:
                self._vex[key] = []
        return self._vex[key]

    def _apply_vex(self, candidates: list[Candidate]) -> None:
        scanned = [c for c in candidates if c.image and c.image.scanned]
        if self.vendor_vex:
            wanted = {(c.ref, c.image.manifest_digest) for c in scanned if c.image.manifest_digest}  # type: ignore[union-attr]
            if wanted:
                self.progress(f"checking {len(wanted)} images for VEX attestations")
                with ThreadPoolExecutor(6) as pool:
                    list(pool.map(lambda w: self._vendor_statements(*w), wanted))
        for c in scanned:
            img = c.image
            assert img is not None
            if self.vendor_vex and img.manifest_digest:
                vex.apply(img, self._vendor_statements(c.ref, img.manifest_digest), "the image's own VEX")
            vex.apply(img, self.user_vex, "your VEX")

    def _upgrade(self, family: Family, version: str, role: str, var: str, current_ref: str) -> str:
        """The newest higher runtime version, as the first official suggestion for it."""
        templates = catalogue.templates(family, "official", role, var)
        if not templates:
            return ""
        found = ""
        for v in catalogue.next_version_candidates(family, version):
            ref = templates[0].replace("{v}", v)
            try:
                if not self.registry.exists(parse(ref)):
                    break
            except BaselyError:
                break
            found = ref
        return found if found and found != current_ref else ""

    def advise(self, stages: list[Stage], extra: list[str] | None = None) -> Advice:
        """Advise on each stage. extra are images to compare against every stage."""
        plans: list[tuple[StageAdvice, list[tuple[str, str]], str]] = []
        for stage in stages:
            if not stage.is_image:
                continue
            platform = stage.platform if stage.platform and "$" not in stage.platform else self.platform
            self.progress(f"reading {stage.image}")
            current = self._candidate(stage.image, "current", platform)
            ref = parse(stage.image)
            family = catalogue.family_for(ref)
            sa = StageAdvice(stage, current, family)
            plan: list[tuple[str, str]] = [(e, "given") for e in extra or []]
            if family is not None and current.image is not None:
                tag_version, _ = catalogue.split_tag(ref.tag)
                runtime = catalogue.runtime_version(family, current.image)
                version = runtime if family.os or not tag_version else tag_version
                sa.version = catalogue.cut(version, family.precision) if version else ""
                var = catalogue.variant(family, ref.tag)
                for s in catalogue.suggestions(family, version, stage.role, var):
                    if s.source in self.include:
                        plan.append((s.ref, s.source))
                if "upgrade" in self.include and not family.os:
                    up = self._upgrade(family, version, stage.role, var, stage.image)
                    if up:
                        plan.append((up, "upgrade"))
            seen = {str(ref)}
            unique = []
            for r, src in plan:
                norm = str(parse(r))
                if norm not in seen:
                    seen.add(norm)
                    unique.append((r, src))
            plans.append((sa, unique, platform))

        jobs = [(r, src, platform) for _, plan, platform in plans for r, src in plan]
        self.progress(f"reading {len(jobs)} candidate images")
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda j: self._candidate(*j), jobs))
        it = iter(results)
        for sa, plan, _ in plans:
            sa.candidates = [next(it) for _ in plan]

        images = [c.image for sa, _, _ in plans for c in [sa.current, *sa.candidates] if c.image]
        unique_images = list({id(i): i for i in images}.values())
        self.progress(f"looking up {sum(len(i.packages) for i in unique_images)} packages in OSV")
        self.osv.scan(unique_images)
        self._apply_vex([c for sa, _, _ in plans for c in [sa.current, *sa.candidates] if c.image])

        for sa, _, _ in plans:
            for c in [sa.current, *sa.candidates]:
                if c.image and sa.family:
                    c.image.runtime = _runtime(sa.family, c.image)
            sa.current.issues = current_issues(sa.stage, sa.family, sa.current)
            if sa.current.image is None:
                continue
            for c in sa.candidates:
                if c.image:
                    c.issues = assess(sa.stage, sa.family, sa.current.image, c)
            _recommend(sa, self.prefer)
            _prefer_note(sa, self.prefer, self.include)
        _pair_build_stages([sa for sa, _, _ in plans])

        return Advice(source="", platform=self.platform, stages=[sa for sa, _, _ in plans])


_VENDOR_LABELS = {"hardened": "Docker Hardened Images", "chainguard": "Chainguard", "distroless": "distroless"}


def _prefer_note(sa: StageAdvice, prefer: str, include: tuple[str, ...]) -> None:
    """Say so when --prefer had nothing to favour, so a pick from another vendor
    doesn't look like the flag was ignored. When the vendor's images were read
    and lost on fit or safety, the table already shows why."""
    source = _PREFER_SOURCE.get(prefer)
    if source is None or sa.family is None:
        return
    label = _VENDOR_LABELS[source]
    ours = [c for c in sa.candidates if c.source == source]
    if source not in include:
        text = f"--prefer {prefer} had nothing to favour: --only leaves {label} out"
    elif not ours:
        text = f"--prefer {prefer} had nothing to favour: {label} has no {sa.family.label} image for a {sa.stage.role} stage"
    elif not any(c.image and c.image.verified for c in ours):
        text = f"--prefer {prefer} had nothing to favour: the {label} candidates couldn't be read and checked"
    else:
        return
    sa.notes.append(Issue("note", text))


def _pair_build_stages(stages: list[StageAdvice]) -> None:
    """Hardened and Chainguard images lay files out their own way, so a build
    stage that copies into one should use the same vendor's -dev variant."""
    final = next((sa for sa in stages if sa.stage.final), None)
    if final is None or final.family is None:
        return
    # A .NET build stage runs the SDK while the final stage runs ASP.NET: related
    # families, so pair on the builder's own family, with the final stage's variant.
    builder = next((sa.family for sa in stages if not sa.stage.final and sa.family is not None
                    and catalogue.related(sa.family, final.family)), None)
    if builder is None:
        return
    var = catalogue.variant(builder, parse(final.stage.image).tag)
    for pick in (final.recommended, final.alternative):
        if pick is None or pick.source not in ("hardened", "chainguard"):
            continue
        dev = next((s.ref for s in catalogue.suggestions(builder, final.version, "build", var)
                    if s.source == pick.source and _same_variant(s.ref, pick.ref)), "")
        if dev:
            pick.issues.append(Issue("caution", f"pair it with {dev} in the build stage, so paths and runtime match"))


def _same_variant(dev: str, runtime: str) -> bool:
    return ("alpine" in dev) == ("alpine" in runtime)


def _better(img: Image, than: Image) -> bool:
    return img.risk < than.risk or (img.risk == than.risk and img.size < than.size * 0.8)


def _serious(img: Image) -> int:
    return img.count("critical") + img.count("high")


def _clearly_safer(img: Image, than: Image) -> bool:
    """Enough to pass over a preferred image: fewer critical and high
    advisories, and at most three quarters of the risk."""
    return _serious(img) < _serious(than) and img.risk <= than.risk * 0.75


def _tier(c: Candidate, prefer: str, moves_runtime: bool = False) -> int:
    """0 is the most preferred. Images you name with --with count as preferred:
    a golden base is the organisation's own hardened image. A hardened image
    that moves the runtime (Chainguard's latest Python for a 3.12 stage) loses
    its preference: being hardened shouldn't carry a version change that
    native extensions may not survive. It can still win by being clearly safer."""
    if prefer == "none" or c.source == "given":
        return 0
    unhardened = 2 if prefer in _PREFER_SOURCE else 1
    if c.source not in catalogue.HARDENED_SOURCES:
        return unhardened
    if moves_runtime:
        return unhardened + 1  # below official images, which it passes only by being clearly safer
    if prefer in _PREFER_SOURCE:
        return 0 if c.source == _PREFER_SOURCE[prefer] else 1
    return 0


def _order(c: Candidate) -> tuple:
    img = c.image
    assert img is not None
    return (_VERDICT_ORDER[c.verdict], img.risk, img.size)


def _recommend(sa: StageAdvice, prefer: str = "auto") -> None:
    """Recommend the best candidate that doesn't break the stage, from the most
    preferred tier that has one. Within a tier, drop-ins beat minor changes,
    then lower risk, then smaller size. A less preferred tier wins only with a
    clearly safer image, and only if it's clearly safer than the safest
    preferred one too: otherwise that one, though it needs minor changes, is
    the better answer than leaving the preferred tier.

    Only fully checked candidates qualify. A current image with no package
    data at all (busybox) sets no bar, so the best of them is recommended.
    One Basely only partly read (an rpm distro, or zstd layers it couldn't
    open) has counts that are a floor: a candidate must beat even those to be
    known better, since the image itself may well be fine.
    """
    cur = sa.current.image
    assert cur is not None
    no_bar = not cur.scanned and not cur.partial
    checked = [c for c in sa.candidates if c.image and c.image.verified]

    def beats_current(c: Candidate) -> bool:
        return no_bar or _better(c.image, cur)  # type: ignore[arg-type]

    def tier(c: Candidate) -> int:
        return _tier(c, prefer, _moves_runtime(sa, c))

    unhardened = _tier(Candidate("", "official"), prefer)
    fits = [c for c in checked if c.verdict != "needs changes" and beats_current(c)]
    tiers = sorted({tier(c) for c in fits})
    for t in tiers:
        best = min((c for c in fits if tier(c) == t), key=_order)
        if sa.recommended is None:
            sa.recommended = best
        elif _moves_runtime(sa, best) and tier(sa.recommended) < unhardened:
            # A version change can pass an official pick by being clearly safer,
            # never a hardened image that keeps the stage's runtime.
            continue
        elif _clearly_safer(best.image, sa.recommended.image):  # type: ignore[arg-type]
            preferred = [c for c in fits if tier(c) < t]
            safest = min(preferred, key=lambda c: (c.image.risk, c.image.size))  # type: ignore[union-attr]
            sa.recommended = best if _clearly_safer(best.image, safest.image) else safest  # type: ignore[arg-type]

    # The alternative is something that needs more work but pays for it: at
    # least half the risk of the pick (or of the current image).
    floor = sa.recommended.image if sa.recommended else cur
    assert floor is not None
    no_pick_bar = no_bar and sa.recommended is None

    def beats_floor(c: Candidate) -> bool:
        return no_pick_bar or (beats_current(c) and _better(c.image, floor))  # type: ignore[arg-type]

    others = [c for c in checked if c is not sa.recommended and c.verdict != "drop-in" and beats_floor(c)
              and (no_pick_bar or c.image.risk <= floor.risk * 0.5)]  # type: ignore[union-attr]
    # When the pick isn't a preferred image because the hardened ones break the
    # stage, the best of those is the alternative worth showing, if it beats the pick.
    if prefer != "none" and (sa.recommended is None or tier(sa.recommended) > 0):
        hardened = [c for c in checked if c.verdict == "needs changes" and c.source in catalogue.HARDENED_SOURCES
                    and beats_floor(c)]
        others = hardened or others
    if others:
        sa.alternative = min(others, key=lambda c: (c.verdict == "needs changes", tier(c),
                                                    c.image.risk, c.image.size))  # type: ignore[union-attr]


def _moves_runtime(sa: StageAdvice, c: Candidate) -> bool:
    """The candidate ships another runtime version than the current image: Python
    3.15 for 3.12. OS bases have no runtime to move."""
    family, cur, img = sa.family, sa.current.image, c.image
    if family is None or family.os or cur is None or img is None:
        return False
    before = catalogue.cut(catalogue.runtime_version(family, cur), family.precision)
    after = catalogue.cut(catalogue.runtime_version(family, img), family.precision)
    return bool(before and after and before != after)
