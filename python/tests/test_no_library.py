"""A server with no library (SPEC.md § 6): it serves homebrew and keeps saves, and holds no game."""

from __future__ import annotations

from demo import build_library, make_lantern
from lantern.server import LanternApp, MemoryLibrary
from test_server import BASE, body, call, problem


def without_games(**options: object) -> tuple[LanternApp, MemoryLibrary]:
    library = build_library()
    library.families = library.families - {"library"}
    return make_lantern(library, **options), library


# L-6-1, L-6-2, L-6-3
def test_its_parts_are_not_offered() -> None:
    app, _ = without_games()
    doc = body(call(app, "GET", "/.well-known/lantern"))
    assert "library" in doc["account"]["scopes"]
    assert [doc["features"][f] for f in ("library", "changes", "sections", "pickups")] == [0, 0, 0, 0]
    assert doc["features"]["homebrew"] == 1
    for path in ("/apps", "/changes", "/sections"):
        problem(call(app, "GET", BASE + path), 404, "not_found")
    problem(call(app, "POST", BASE + "/apps/missing", body={"schema": 1, "installed": []}), 404, "not_found")


# L-6-4
def test_the_files_of_homebrew_are_still_served() -> None:
    app, _ = without_games()
    entry = body(call(app, "GET", BASE + "/homebrew/org.example.starjar", Lantern_Platform="switch"))
    url = entry["package"]["file"]
    got = call(app, "GET", url)
    assert got.status == 200, (got.status, got.body)
    assert len(b"".join(got.iter_body())) == entry["package"]["size"]
    assert call(app, "HEAD", url).status == 200


def test_no_file_without_a_family_that_names_one() -> None:
    library = build_library()
    library.families = library.families - {"library", "homebrew"}
    app = make_lantern(library)
    problem(call(app, "GET", BASE + "/files/f_nothing"), 404, "not_found")
    assert body(call(app, "GET", "/.well-known/lantern"))["features"]["homebrew"] == 0


def test_the_line_and_the_grants_still_serve_homebrew() -> None:
    app, _ = without_games()
    features = body(call(app, "GET", "/.well-known/lantern"))["features"]
    assert (features["queue"], features["peers"]) == (1, 1)
    entry = body(call(app, "GET", BASE + "/homebrew/org.example.starjar", Lantern_Platform="switch"))
    grant = body(call(app, "GET", BASE + "/grants/sha256/" + entry["package"]["sha256"]))
    assert grant["size"] == entry["package"]["size"]
