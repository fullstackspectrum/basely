"""Preferring hardened images, new catalogue families, and images Basely can't
fully check (busybox, rpm-based distros)."""

import pytest

from basely import catalogue, cli, dockerfile
from basely.advise import Advisor, Candidate, StageAdvice, _recommend, assess
from basely.model import Distro, Image, Package
from basely.osv import Client
from basely.packages import read
from basely.refs import parse
from basely.render import count_label, headline
from helpers import image, layer, vulns
from test_advise import FakeOSV, FakeRegistry
from test_parsing import _fs

PYTHON = catalogue.family_for(parse("python:3.12"))
RUNTIME = "FROM python:3.12-slim\nCOPY . /app\n"


def _advise(current, cands, prefer="auto", text=RUNTIME, family=PYTHON):
    stage = dockerfile.parse(text)[-1]
    sa = StageAdvice(stage, Candidate(current.ref, "current", current), family)
    for img, src in cands:
        c = Candidate(img.ref, src, img)
        c.issues = assess(stage, family, current, c)
        sa.candidates.append(c)
    _recommend(sa, prefer)
    return sa


def _hardened(ref="dhi.io/python:3.12", **kw):
    return image(ref, shell=False, pm="", user="65532", **kw)


# ── Ranking ──────────────────────────────────────────────────────────

def test_hardened_wins_a_tie_and_needing_minor_changes():
    current = image(vulns=vulns(high=10))
    slim = image("python:3.12-slim", size=40_000_000)
    dhi = _hardened(size=45_000_000, vulns=vulns(medium=1))
    sa = _advise(current, [(slim, "official"), (dhi, "hardened")])
    assert sa.recommended.ref == "dhi.io/python:3.12"
    # With no preference the cleaner, smaller official image wins, as before.
    assert _advise(current, [(slim, "official"), (dhi, "hardened")], prefer="none").recommended.ref == \
        "python:3.12-slim"


def test_official_wins_only_when_clearly_safer():
    current = image(vulns=vulns(critical=2, high=10))
    slim = image("python:3.12-slim", vulns=vulns(high=1))
    dhi = _hardened(vulns=vulns(high=4))
    sa = _advise(current, [(slim, "official"), (dhi, "hardened")])
    assert sa.recommended.ref == "python:3.12-slim"
    assert sa.alternative is None


def test_safest_hardened_beats_an_official_image_that_beats_the_hardened_drop_in():
    # php:8.4-fpm, live: DHI's drop-in carries 45 critical and high, Chainguard's
    # (a newer PHP, so minor changes) 1, and the official Alpine image 13.
    php = catalogue.family_for(parse("php:8.4-fpm"))
    env = {"PHP_VERSION": "8.4.28"}
    current = image("php:8.4-fpm", env=env, vulns=vulns(critical=9, high=58))
    dhi = image("dhi.io/php:8.4-fpm", user="65532", env=env, vulns=vulns(critical=9, high=36))
    cg = image("cgr.dev/chainguard/php:latest-fpm", user="65532", env={"PHP_VERSION": "8.6.0"}, vulns=vulns(high=1))
    alpine = image("php:8.4-fpm-alpine", distro="alpine", pm="apk", libc="musl", env=env, vulns=vulns(high=13))
    sa = _advise(current, [(dhi, "hardened"), (cg, "chainguard"), (alpine, "official")],
                 text="FROM php:8.4-fpm\nCOPY . /var/www/html\n", family=php)
    assert sa.recommended.ref == "cgr.dev/chainguard/php:latest-fpm"


def test_prefer_a_vendor():
    current = image(vulns=vulns(high=10))
    dhi = _hardened(vulns=vulns(medium=1))
    cg = _hardened("cgr.dev/chainguard/python:latest", vulns=vulns(medium=2))
    cands = [(dhi, "hardened"), (cg, "chainguard")]
    assert _advise(current, cands).recommended.ref == "dhi.io/python:3.12"
    assert _advise(current, cands, prefer="chainguard").recommended.ref == "cgr.dev/chainguard/python:latest"
    # The preferred vendor still gives way to a clearly safer hardened image.
    worse = _hardened("cgr.dev/chainguard/python:latest", vulns=vulns(critical=1, high=3))
    assert _advise(current, [(dhi, "hardened"), (worse, "chainguard")], prefer="chainguard").recommended.ref == \
        "dhi.io/python:3.12"


def test_hardened_never_breaks_the_stage():
    current = image(vulns=vulns(high=10))
    slim = image("python:3.12-slim", vulns=vulns(high=2))
    dhi = _hardened()
    alpine = image("python:3.12-alpine", distro="alpine", pm="apk", libc="musl")
    sa = _advise(current, [(slim, "official"), (alpine, "official"), (dhi, "hardened")],
                 text="FROM python:3.12\nRUN pip install x\n")
    assert sa.recommended.ref == "python:3.12-slim"
    # Offered over the musl image that halves the risk too: it's the hardened one.
    assert sa.alternative.ref == "dhi.io/python:3.12"


def test_given_images_count_as_preferred():
    current = image(vulns=vulns(high=10))
    golden = image("registry.example.com/base/python:3.12", size=90_000_000, vulns=vulns(medium=1))
    slim = image("python:3.12-slim", size=40_000_000)
    assert _advise(current, [(golden, "given"), (slim, "official")]).recommended.ref == \
        "registry.example.com/base/python:3.12"


# ── Images Basely can't fully check ──────────────────────────────────

def test_unscanned_current_still_gets_a_checked_recommendation():
    busybox = catalogue.family_for(parse("busybox"))
    current = image("busybox:latest", distro="", version_id="", pm="", env={}, scanned=False, packages=[])
    dhi = image("dhi.io/busybox:1", distro="debian", pm="", user="65532", env={}, vulns=vulns(medium=1))
    cg = image("cgr.dev/chainguard/busybox:latest", distro="chainguard", pm="", user="65532", env={},
               vulns=vulns(high=1))
    sa = _advise(current, [(dhi, "hardened"), (cg, "chainguard")], text="FROM busybox\n", family=busybox)
    assert sa.recommended.ref == "dhi.io/busybox:1"
    assert headline(sa) == ("Vulnerabilities couldn't be checked for this image; dhi.io/busybox:1 can be, "
                            "and has 0 critical or high advisories.")


def test_partial_images_are_never_recommended_and_their_counts_are_a_floor():
    current = image("mysql:8.4", vulns=vulns(high=3))
    current.partial = True
    dhi = _hardened("dhi.io/mysql:8.4", vulns=vulns(high=2))
    bitnami = _hardened("bitnamisecure/mysql:latest")
    bitnami.partial = True
    sa = _advise(current, [(dhi, "hardened"), (bitnami, "given")], text="FROM mysql:8.4\n")
    assert sa.recommended.ref == "dhi.io/mysql:8.4"
    assert headline(sa).startswith("This image's OS packages couldn't be checked; dhi.io/mysql:8.4 can be")
    assert count_label(current, 1) == "1+" and count_label(dhi, 2) == "2"
    # Worse than what Basely could see of the current image: not known to be better.
    worse = _hardened("dhi.io/mysql:8.4", vulns=vulns(critical=1, high=5))
    sa = _advise(current, [(worse, "hardened")], text="FROM mysql:8.4\n")
    assert sa.recommended is None and sa.alternative is None
    assert headline(sa) == "This image's OS packages couldn't be checked, so there's no recommendation."


def test_nothing_checked_means_no_recommendation():
    current = image("busybox:latest", scanned=False, packages=[])
    other = image("busybox:musl", scanned=False, packages=[])
    sa = _advise(current, [(other, "official")], text="FROM busybox\n")
    assert sa.recommended is None
    assert headline(sa) == "Vulnerabilities couldn't be checked for this image, so there's no recommendation."


class _NoAdvisories(Client):
    def affected(self, ecosystem, packages):
        return [[] for _ in packages]

    def records(self, ids):
        return {}


def test_scan_marks_unreadable_os_packages_as_partial():
    rpm = Image("mysql:8.4", distro=Distro("ol", "9.6"), packages=[Package("pyyaml", "6.0", ecosystem="PyPI")])
    photon = Image("x", distro=Distro("photon", "5.0"), packages=[Package("openssl", "3.0")])
    debian = Image("y", distro=Distro("debian", "13"), packages=[Package("libc6", "2.41-12", "glibc")])
    nothing = Image("busybox", packages=[])
    _NoAdvisories().scan([rpm, photon, debian, nothing])
    assert rpm.scanned and rpm.partial and "no Ol 9.6 package database" in rpm.warnings[0]
    assert photon.partial and "OSV has no advisories for Photon 5.0" in photon.warnings[0]
    assert debian.verified
    assert not nothing.scanned and not nothing.partial


def test_newer_dhi_os_release_maps_to_its_base():
    fs = _fs(layer({"etc/os-release": 'ID="dhi"\nID_LIKE="debian"\nVERSION_ID="13"\n'}))
    assert read(fs).distro.ecosystem == "Debian:13"


# ── Catalogue ────────────────────────────────────────────────────────

def test_variants_pick_the_right_templates():
    php = catalogue.family_for(parse("php:8.4-fpm"))
    assert catalogue.variant(php, "8.4-fpm-alpine") == "fpm"
    assert catalogue.variant(php, "8.4") == ""
    fpm = [s.ref for s in catalogue.suggestions(php, "8.4.3", "runtime", "fpm")]
    assert fpm == ["php:8.4-fpm", "php:8.4-fpm-alpine", "dhi.io/php:8.4-fpm", "cgr.dev/chainguard/php:latest-fpm"]
    apache = [s.ref for s in catalogue.suggestions(php, "8.4.3", "runtime", "apache")]
    assert apache == ["php:8.4-apache"]


@pytest.mark.parametrize("ref, env, version", [
    ("mariadb:11.8", {"MARIADB_VERSION": "1:11.8.3+maria~ubu2404"}, "11.8.3"),
    ("postgres:17", {"PG_MAJOR": "17", "PG_VERSION": "17.6-1.pgdg13+1"}, "17"),
    ("mcr.microsoft.com/dotnet/sdk:8.0", {"DOTNET_SDK_VERSION": "8.0.416"}, "8.0.416"),
    ("nginx:latest", {"NGINX_VERSION": "1.29.3"}, "1.29.3"),
])
def test_runtime_versions_for_new_families(ref, env, version):
    family = catalogue.family_for(parse(ref))
    assert catalogue.runtime_version(family, image(ref, env=env)) == version


@pytest.mark.parametrize("ref, package, version", [
    ("cgr.dev/chainguard/php:latest-fpm", Package("php-8.6-fpm", "8.6.0-r0"), "8.6.0"),
    ("cgr.dev/chainguard/redis:latest", Package("redis-8.12", "8.12.0-r2"), "8.12.0"),
    ("cgr.dev/chainguard/postgres:latest", Package("postgresql-19-base", "19.0-r0"), "19.0"),
    ("cgr.dev/chainguard/nginx:latest", Package("nginx-mainline", "1.31.10-r1"), "1.31.10"),
    ("dhi.io/caddy:2", Package("caddy", "2.11.9-6"), "2.11.9"),
    ("cgr.dev/chainguard/mongodb:latest", Package("mongod-9.0", "9.0.8-r4"), "9.0.8"),
])
def test_runtime_versions_from_hardened_packages(ref, package, version):
    family = catalogue.family_for(parse(ref))
    assert catalogue.runtime_version(family, image(ref, env={}, packages=[package])) == version


def test_distroless_for_compiled_runtimes_is_no_family_mismatch():
    golang = catalogue.family_for(parse("golang:1.25"))
    stage = dockerfile.parse("FROM golang:1.25\nCOPY app /app\n")[-1]
    static = image("gcr.io/distroless/static-debian13:nonroot", shell=False, pm="", user="65532", libc="", env={})
    issues = assess(stage, golang, image("golang:1.25", env={"GOLANG_VERSION": "1.25.1"}),
                    Candidate(static.ref, "distroless", static))
    assert not any("image, not a" in i.text for i in issues)


def test_advisor_recommends_hardened_for_nginx():
    images = {
        "nginx:latest": image("nginx:latest", env={"NGINX_VERSION": "1.29.3"}, vulns=vulns(critical=1, high=20)),
        "nginx:1.29": image("nginx:1.29", env={"NGINX_VERSION": "1.29.3"}, vulns=vulns(critical=1, high=20)),
        "nginx:1.29-alpine-slim": image("nginx:1.29-alpine-slim", distro="alpine", pm="apk", libc="musl",
                                        env={"NGINX_VERSION": "1.29.3"}, vulns=vulns(high=1)),
        "dhi.io/nginx:1.29": _hardened("dhi.io/nginx:1.29", env={"NGINX_VERSION": "1.29.3"}),
        "cgr.dev/chainguard/nginx:latest": _hardened("cgr.dev/chainguard/nginx:latest", distro="chainguard"),
    }
    stages = dockerfile.parse("FROM nginx:latest\nCOPY site /usr/share/nginx/html\n")
    (sa,) = Advisor(FakeRegistry(images), FakeOSV()).advise(stages).stages
    assert sa.family.key == "nginx" and sa.version == "1.29"
    assert sa.recommended.ref == "dhi.io/nginx:1.29"
    (sa,) = Advisor(FakeRegistry(images), FakeOSV(), prefer="chainguard").advise(stages).stages
    assert sa.recommended.ref == "cgr.dev/chainguard/nginx:latest"


def test_cli_prefer_and_dhi_alias(monkeypatch):
    seen = {}

    class Spy(Advisor):
        def __init__(self, *a, **kw):
            seen.update(kw)
            super().__init__(*a, **kw)

    monkeypatch.setattr(cli, "Advisor", Spy)
    monkeypatch.setattr(cli, "Registry", lambda cache, **kw: FakeRegistry({}))
    monkeypatch.setattr(cli, "Client", lambda cache, **kw: FakeOSV())
    with pytest.raises(SystemExit):
        cli.main(["advise", "-i", "python:3.12", "--no-cache", "-q", "--prefer", "distroless", "--only", "dhi,official"])
    assert seen["prefer"] == "distroless" and seen["include"] == ("hardened", "official")
    with pytest.raises(SystemExit) as exit_:
        cli.main(["advise", "-i", "python:3.12", "--prefer", "acme"])
    assert exit_.value.code == 2


def test_unreadable_layers_set_a_bar_and_never_gate_ci():
    # dhi.io/python on Python < 3.14: every layer zstd, so nothing read, but the
    # image may be fine. Nothing is recommended in its place.
    current = _hardened(packages=[], scanned=False)
    current.partial = True
    cg = _hardened("cgr.dev/chainguard/python:latest", vulns=vulns(medium=1))
    sa = _advise(current, [(cg, "chainguard")])
    assert sa.recommended is None and sa.alternative is None

    # busybox gets its advice, but the CI gate only fires on a measured win.
    stages = dockerfile.parse("FROM busybox:latest\n")
    images = {
        "busybox:latest": image("busybox:latest", distro="", version_id="", pm="", env={}, packages=[]),
        "cgr.dev/chainguard/busybox:latest": _hardened("cgr.dev/chainguard/busybox:latest", env={}),
    }

    class PartialOSV(FakeOSV):
        def scan(self, imgs):
            for img in imgs:
                img.scanned = img.ref != "busybox:latest"

    advice = Advisor(FakeRegistry(images), PartialOSV()).advise(stages)
    assert advice.stages[0].recommended.ref == "cgr.dev/chainguard/busybox:latest"
    assert advice.triggered({"better"}) == {}


def test_hardened_alternative_must_beat_the_pick():
    current = image(vulns=vulns(critical=2, high=8))
    slim = image("python:3.12-slim", vulns=vulns(medium=1))
    alpine = image("python:3.12-alpine", distro="alpine", pm="apk", libc="musl")
    worse = _hardened(vulns=vulns(high=3))
    sa = _advise(current, [(slim, "official"), (alpine, "official"), (worse, "hardened")],
                 text="FROM python:3.12\nRUN pip install x\n")
    assert sa.recommended.ref == "python:3.12-slim"
    # Not the hardened image, riskier than the pick: the musl one that halves it.
    assert sa.alternative.ref == "python:3.12-alpine"

    # A golden base you named is preferred too, so no hardened alternative is forced on it.
    golden = image("registry.example.com/base/python:3.12", vulns=vulns(medium=1))
    same = _hardened(vulns=vulns(medium=1))
    sa = _advise(current, [(golden, "given"), (same, "hardened")], text="FROM python:3.12\nRUN pip install x\n")
    assert sa.recommended.ref == "registry.example.com/base/python:3.12" and sa.alternative is None


def test_pairing_uses_the_builders_family_and_variant():
    php = "FROM php:8.4-fpm AS build\nRUN composer install\nFROM php:8.4-fpm\nCOPY --from=build /app /app\n"
    env = {"PHP_VERSION": "8.4.28"}
    images = {
        "php:8.4-fpm": image("php:8.4-fpm", env=env, vulns=vulns(critical=5, high=20)),
        "cgr.dev/chainguard/php:latest-fpm": _hardened("cgr.dev/chainguard/php:latest-fpm", env=env),
    }
    (_, final) = Advisor(FakeRegistry(images), FakeOSV()).advise(dockerfile.parse(php)).stages
    assert final.recommended.ref == "cgr.dev/chainguard/php:latest-fpm"
    assert any("pair it with cgr.dev/chainguard/php:latest-fpm-dev" in i.text for i in final.recommended.issues)

    dotnet = ("FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build\nRUN dotnet publish\n"
              "FROM mcr.microsoft.com/dotnet/aspnet:8.0\nCOPY --from=build /out /app\n")
    env = {"ASPNET_VERSION": "8.0.11", "DOTNET_VERSION": "8.0.11", "DOTNET_SDK_VERSION": "8.0.416"}
    images = {
        "mcr.microsoft.com/dotnet/sdk:8.0": image("mcr.microsoft.com/dotnet/sdk:8.0", env=env),
        "mcr.microsoft.com/dotnet/aspnet:8.0": image("mcr.microsoft.com/dotnet/aspnet:8.0", env=env,
                                                     vulns=vulns(high=10)),
        "dhi.io/aspnetcore:8.0": _hardened("dhi.io/aspnetcore:8.0", env=env),
    }
    (_, final) = Advisor(FakeRegistry(images), FakeOSV()).advise(dockerfile.parse(dotnet)).stages
    assert final.recommended.ref == "dhi.io/aspnetcore:8.0"
    assert any("pair it with dhi.io/dotnet:8.0-sdk in the build stage" in i.text for i in final.recommended.issues)


def test_aspnet_stage_with_run_gets_runtime_images_not_the_sdk():
    aspnet = catalogue.family_for(parse("mcr.microsoft.com/dotnet/aspnet:8.0"))
    build = [s.ref for s in catalogue.suggestions(aspnet, "8.0.11", "build")]
    assert "mcr.microsoft.com/dotnet/aspnet:8.0" in build and "dhi.io/aspnetcore:8.0-dev" in build
    assert not any("sdk" in ref for ref in build)
    sdk = catalogue.family_for(parse("mcr.microsoft.com/dotnet/sdk:8.0"))
    assert sdk.key == "dotnet-sdk" and catalogue.related(sdk, aspnet)


def test_static_is_matched_by_vendor_path_only():
    assert catalogue.family_for(parse("ghcr.io/acme/static:1.4")) is None
    assert catalogue.family_for(parse("cgr.dev/chainguard/static")).key == "static"
    assert catalogue.family_for(parse("example.com/glibc-dynamic")) is None


def test_a_hardened_image_that_moves_the_runtime_loses_its_preference():
    current = image(vulns=vulns(high=10))
    slim = image("python:3.12-slim", vulns=vulns(high=1))
    cg = _hardened("cgr.dev/chainguard/python:latest", env={"PYTHON_VERSION": "3.15.2"}, vulns=vulns(high=1))
    sa = _advise(current, [(slim, "official"), (cg, "chainguard")])
    assert sa.recommended.ref == "python:3.12-slim"
    # Clearly safer still wins, version change and all.
    clean = _hardened("cgr.dev/chainguard/python:latest", env={"PYTHON_VERSION": "3.15.2"})
    assert _advise(current, [(slim, "official"), (clean, "chainguard")]).recommended.ref == \
        "cgr.dev/chainguard/python:latest"

    # The README example: a hardened drop-in that keeps 3.12 isn't passed over for
    # a version change, even a safer one, nor for its own musl variant.
    current = image("python:3.12-slim", vulns=vulns(high=28))
    dhi = _hardened(vulns=vulns(high=19))
    dhi_alpine = _hardened("dhi.io/python:3.12-alpine", distro="alpine", libc="musl", vulns=vulns(high=3))
    alpine = image("python:3.12-alpine", distro="alpine", pm="apk", libc="musl", vulns=vulns(critical=1, high=20))
    sa = _advise(current, [(dhi, "hardened"), (dhi_alpine, "hardened"), (alpine, "official"), (cg, "chainguard")])
    assert sa.recommended.ref == "dhi.io/python:3.12"


def test_distroless_python_only_for_its_own_version():
    refs = lambda v: [s.ref for s in catalogue.suggestions(PYTHON, v, "runtime")]  # noqa: E731
    assert "gcr.io/distroless/python3-debian13:nonroot" not in refs("3.12.7")
    assert "gcr.io/distroless/python3-debian13:nonroot" in refs("3.13.5")


def test_html_header_shows_a_floor_for_partial_images():
    from basely.html import to_html

    current = image("mysql:8.4", vulns=vulns(critical=1, high=2))
    current.partial = True
    sa = _advise(current, [], text="FROM mysql:8.4\n")
    from basely.advise import Advice

    page = to_html(Advice("Dockerfile", "linux/amd64", [sa]))
    assert "3+" in page and "OS packages not checked" in page


def _nginx_images():
    env = {"NGINX_VERSION": "1.29.3"}
    return {
        "nginx:latest": image("nginx:latest", env=env, vulns=vulns(critical=1, high=20)),
        "dhi.io/nginx:1.29": _hardened("dhi.io/nginx:1.29", env=env, vulns=vulns(high=2)),
        "cgr.dev/chainguard/nginx:latest": _hardened("cgr.dev/chainguard/nginx:latest", distro="chainguard", env=env),
    }


@pytest.mark.parametrize("prefer, include, note", [
    ("distroless", None, "--prefer distroless had nothing to favour: distroless has no nginx image for a runtime stage"),
    ("dhi", ("official", "chainguard"), "--prefer dhi had nothing to favour: --only leaves Docker Hardened Images out"),
    ("chainguard", None, None),  # it has one, and it won
])
def test_prefer_says_when_the_vendor_had_nothing(prefer, include, note):
    stages = dockerfile.parse("FROM nginx:latest\nCOPY site /usr/share/nginx/html\n")
    kw = {"include": include} if include else {}
    (sa,) = Advisor(FakeRegistry(_nginx_images()), FakeOSV(), prefer=prefer, **kw).advise(stages).stages
    assert sa.recommended.ref == "cgr.dev/chainguard/nginx:latest"
    assert [n.text for n in sa.notes] == ([note] if note else [])


def test_prefer_note_shows_in_every_format():
    from basely.advise import Advice
    from basely.html import to_html
    from basely.render import to_json, to_markdown, to_text

    stages = dockerfile.parse("FROM nginx:latest\nCOPY site /usr/share/nginx/html\n")
    advice = Advisor(FakeRegistry(_nginx_images()), FakeOSV(), prefer="distroless").advise(stages)
    advice.source = "Dockerfile"
    note = "distroless has no nginx image for a runtime stage"
    assert note in to_text(advice) and note in to_markdown(advice) and note in to_html(advice)
    import json
    assert note in json.loads(to_json(advice))["stages"][0]["notes"][0]


def test_prefer_says_when_the_vendors_images_couldnt_be_read():
    images = _nginx_images()
    del images["dhi.io/nginx:1.29"]  # not found, or no login
    stages = dockerfile.parse("FROM nginx:latest\nCOPY site /usr/share/nginx/html\n")
    (sa,) = Advisor(FakeRegistry(images), FakeOSV(), prefer="dhi").advise(stages).stages
    assert [n.text for n in sa.notes] == [
        "--prefer dhi had nothing to favour: the Docker Hardened Images candidates couldn't be read and checked"]


def test_partial_survives_the_image_cache():
    from basely.registry import _image_from_cache, _image_to_cache

    img = image("dhi.io/python:3.12")
    img.partial = True  # zstd layers skipped on Python < 3.14
    assert _image_from_cache(_image_to_cache(img)).partial
    data = _image_to_cache(image())
    del data["partial"]  # written before the flag existed
    assert not _image_from_cache(data).partial
